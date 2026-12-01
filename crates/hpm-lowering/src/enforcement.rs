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
//! **What "native argument" checks.** A [`BoundCall`] carries exact calldata but no ABI, so the
//! argument an [`ArgPath`] names cannot be located here. A `NativeArg` mode is assigned when the
//! bound is non-vacuous (a minimum of zero, a maximum of `U256::MAX`, a deadline after the round
//! deadline and a recipient other than the holder are vacuous) and its value appears as a
//! 32-byte ABI word of the calldata. The word check is a necessary condition only: it catches a
//! bound that disagrees with the bytes, not a value that sits in another argument, so a
//! vacuous argument (a min-out of zero, a deadline of `2²⁵⁶ − 1`, a foreign recipient) passes
//! when the declared value happens to equal another word. The gate simulation measures what
//! each step actually does (§5.9).

#![deny(clippy::arithmetic_side_effects)]

use std::cmp::Ordering;
use std::fmt;

use alloy_primitives::{Address, U256};
use hpm_domain::{AccountStack, AssetId, AssetKind};
use hpm_execution_ir::model::{
    ApprovalSpec, ArgPath, BalanceCheckSpec, BoundCall, BoundKind, BoundSource, CodeIdentity,
    DeclaredBound, EnforcementMode, RateKind, SimOnlyReason, StepBound, YieldClass, YieldClassMap,
};

use crate::approval_allowance;
use crate::guard::DecodedGuardDetails;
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
}

impl fmt::Display for Unenforceable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::SourceMismatch => "its source cannot carry this bound",
            Self::TxValueMode => "native value has no transaction-value enforcement mode",
            Self::Vacuous => "the bound is vacuous",
            Self::DeadlineMismatch => "the deadline is not the approval's expiry",
            Self::ForeignRecipient => "the recipient is not the holder",
            Self::NotInCalldata => "the bound's value is not in the calldata",
            Self::RateNotFixed => "the protocol rate is not declared fixed",
            Self::TargetNotManifestPinned => "the target is not manifest-pinned",
            Self::MarketNeedsArgument => "a market step needs a native argument",
            Self::MissingMinimum => "the step declares no minimum for this yield",
            Self::IdentityConflict => "the code identity disagrees with the call's pin",
            Self::ApprovalMissing => "no exact ERC-20 approval precedes the call",
            Self::ApprovalExceedsBound => "the approval exceeds the bound",
            Self::AllowanceMayChange => "a call to the token may change the allowance first",
            Self::FloorBelowBound => "the balance floor does not guarantee the minimum",
        })
    }
}

/// Assigns one enforcement mode to every bound of `call` (§6.1).
///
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
    classes: &YieldClassMap,
    guard: Option<&DecodedGuardDetails>,
    deadline: u64,
) -> Result<Vec<StepBound>, RoundLoweringError> {
    match (stack, guard) {
        (AccountStack::Eoa(eoa), None) => assign_eoa(eoa.address, call, classes, deadline),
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
    classes: &YieldClassMap,
    round_deadline: u64,
) -> Result<Vec<StepBound>, RoundLoweringError> {
    EoaStep {
        holder,
        call,
        classes,
        round_deadline,
    }
    .assign()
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
/// token cap the approval. A revocation (zero) always passes. Allowances set by an earlier plan
/// are outside the round and stay with flow and the gate.
///
/// # Errors
///
/// Returns [`RoundLoweringError::UnenforceableBound`] (`E7100`, `ApprovalExceedsBound`) on the
/// first approval above its consumers' total, with that total as the bound.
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
        let later = calls.get(position.saturating_add(1)..).unwrap_or_default();
        let consumed = consumed_under(later, spec, asset);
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
fn consumed_under(later: &[BoundCall], spec: &ApprovalSpec, asset: AssetId) -> U256 {
    later
        .iter()
        .take_while(|call| {
            !call
                .approval
                .as_ref()
                .is_some_and(|next| next.token == spec.token && next.spender == spec.spender)
        })
        .filter(|call| call.target == spec.spender)
        .flat_map(|call| &call.bounds)
        .filter_map(|declared| match declared.kind {
            BoundKind::MaxSpent {
                asset: spent,
                amount,
            } if spent == asset => Some(amount),
            _ => None,
        })
        .fold(U256::ZERO, U256::saturating_add)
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

/// One step of a sequential holder, being assigned.
struct EoaStep<'a> {
    holder: Address,
    call: &'a BoundCall,
    classes: &'a YieldClassMap,
    round_deadline: u64,
}

impl EoaStep<'_> {
    /// The step's bounds with their modes, in the order [`assign_enforcement`] documents.
    fn assign(&self) -> Result<Vec<StepBound>, RoundLoweringError> {
        if !self.call.pins.iter().any(|(at, _)| *at == self.call.target) {
            return Err(RoundLoweringError::UnpinnedTarget {
                call: self.call.index,
                target: self.call.target,
            });
        }
        let pricing = self.pricing();
        let mut bounds = Vec::with_capacity(
            self.call
                .bounds
                .len()
                .saturating_add(self.call.pins.len())
                .saturating_add(1),
        );
        for declared in &self.call.bounds {
            let mode = self
                .declared_mode(declared, pricing)
                .map_err(|reason| refuse(self.call.index, declared.kind.clone(), reason))?;
            if let Some(mode) = mode {
                bounds.push(StepBound {
                    bound: declared.kind.clone(),
                    mode,
                });
            }
        }
        self.refuse_native_value()?;
        if !bounds
            .iter()
            .any(|b| matches!(b.bound, BoundKind::Deadline { .. }))
        {
            bounds.push(self.engine_deadline(pricing)?);
        }
        for (address, pin) in &self.call.pins {
            self.refuse_conflicting_pin(*address, pin)?;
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
        self.require_minimums(&bounds)?;
        Ok(bounds)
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
            (AssetKind::Erc20(_), BoundSource::Arg { path }) => self.native_arg(path, amount),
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
            BoundSource::Arg { path } => self.native_arg(path, amount),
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
            BoundSource::Arg { path } => self.native_arg(path, U256::from(unix)),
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
            BoundSource::Arg { path } => {
                self.native_arg(path, U256::from_be_bytes(address.into_word().0))
            }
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
    ) -> Result<(), RoundLoweringError> {
        self.code_identity_mode(address, pin)
            .map(drop)
            .map_err(|reason| {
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

    /// `NativeArg` when `value` is an ABI word of the calldata (a necessary condition).
    fn native_arg(&self, path: &ArgPath, value: U256) -> Result<EnforcementMode, Unenforceable> {
        if carries_word(&self.call.calldata, value) {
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

/// Whether `bounds` already hold the code identity `pin` of `address`.
fn declares_identity(bounds: &[StepBound], address: Address, pin: &CodeIdentity) -> bool {
    bounds.iter().any(|b| {
        matches!(&b.bound, BoundKind::CodeIdentity { address: at, pin: held } if *at == address && held == pin)
    })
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

/// Whether `value` is one of the 32-byte ABI words after the selector of `calldata`.
///
/// Every head word, tuple member and word of a dynamic array sits at a 32-byte boundary after
/// the selector. Calldata nested in a `bytes` argument (a multicall's inner call) starts with
/// its own 4-byte selector, so its words sit off that grid and are not found: such a bound is
/// refused (`NotInCalldata`), which fails closed.
fn carries_word(calldata: &[u8], value: U256) -> bool {
    let word = value.to_be_bytes::<32>();
    calldata
        .get(4..)
        .is_some_and(|args| args.as_chunks::<32>().0.contains(&word))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforcement_word_search_is_word_aligned() {
        let mut calldata = vec![0xaa, 0xbb, 0xcc, 0xdd];
        calldata.extend_from_slice(&U256::from(7_u8).to_be_bytes::<32>());
        calldata.extend_from_slice(&U256::from(9_u8).to_be_bytes::<32>());
        assert!(carries_word(&calldata, U256::from(7_u8)), "first word");
        assert!(carries_word(&calldata, U256::from(9_u8)), "second word");
        assert!(!carries_word(&calldata, U256::from(8_u8)), "absent value");
        let shifted = calldata.get(1..).unwrap_or_default();
        assert!(
            !carries_word(shifted, U256::from(9_u8)),
            "a value off the word grid is not an argument"
        );
        assert!(!carries_word(&[0x01], U256::ZERO), "no selector, no words");
    }
}
