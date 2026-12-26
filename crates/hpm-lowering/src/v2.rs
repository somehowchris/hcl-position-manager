//! Lowering of the schema 2.0.0 path: one round of bound calls becomes the sealed executables a
//! plan approves (design §5.8).
//!
//! [`lower_round`] dispatches on the holder's [`AccountStack`]. A sequential holder (an EOA) gets
//! one executable per call ([`crate::eoa`]); every bound of every step gets exactly one
//! inclusion-time mode ([`crate::enforcement`]) or the round is refused. Authorized Safe and
//! delegated EOA accounts can also settle the whole round in one transaction.
//!
//! The executable id and the plan approval digest live in [`crate::seal::v2`]; they, the
//! enforcement assignment and the cancel builder are re-exported here, so the whole v2 surface
//! is `hpm_lowering::v2::*`.

#![deny(clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;
use std::fmt;

use alloy_primitives::{Address, B256, U256};
use hpm_domain::{AccountStack, AssetId, BlockRef, Chain, DiagCode};
use hpm_execution_ir::model::{
    AbiShape, BoundCall, BoundKind, SealedExecutable, SwapBatchSpec, YieldClassMap,
};

use crate::enforcement::bound_label;
use crate::eoa::lower_eoa_round;

mod ordered;

use crate::spec::LoweringPolicy;
pub use ordered::{AtomicRoundContext, RoundSwapContext, RoundUnit};

pub use crate::approval_allowance;
pub use crate::enforcement::{Unenforceable, assign_balance_check, assign_enforcement};
pub use crate::eoa::build_cancel;
pub use crate::seal::v2::{compute_approval_digest, compute_executable_id};

/// Everything one round of lowering reads (design §5.8).
///
/// The order contains the call and swap-batch indices emitted by the binder.
#[derive(Clone, Copy, Debug)]
pub struct RoundLoweringRequest<'a> {
    /// The holder's account layers at the plan block.
    pub stack: &'a AccountStack,
    /// Chain every call of the round runs on.
    pub chain: Chain,
    /// The pinned plan block; its number and hash enter every executable id.
    pub plan_block: &'a BlockRef,
    /// The bound calls in execution order; `calls[k].index == k`.
    pub calls: &'a [BoundCall],
    /// Parameter ABI shapes (`AbiShape::Tuple`) keyed by `call.index` for exact `NativeArg`
    /// `ArgPath` decoding. Any call declaring a `BoundSource::Arg` bound without a matching
    /// entry fails closed with `E7100` (`NotInCalldata`).
    pub call_shapes: &'a BTreeMap<u16, AbiShape>,
    /// Packed routed swaps of the round.
    pub swap_batches: &'a [SwapBatchSpec],
    /// Binder execution order, required when swap batches are present. An empty order for a
    /// calls-only round uses ascending call indices.
    pub order: &'a [RoundUnit],
    /// Code observations, balances and intent coverage for packed swap units.
    pub swap_context: Option<RoundSwapContext<'a>>,
    /// Verified Safe or holder-context private executor, when submitting one atomic transaction.
    pub atomic: Option<AtomicRoundContext<'a>>,
    /// The approval's expiry (`plan block timestamp + validity`, §7.2): every declared deadline
    /// must equal it, and a step without a deadline argument is cancelled at it.
    pub deadline: u64,
    /// The EOA's account nonce at the plan block; step `k` is sent at `first_nonce + k`.
    pub first_nonce: u64,
    /// Canonical hash of the risk mandate the round is planned under; not read on the EOA path
    /// (reserved for the Safe lowering).
    pub mandate_hash: B256,
    /// Lowering policy. The EOA path enforces its allowlists when set (selectors, approval
    /// spenders, recipient bounds; `E5005`); its zero-reset tokens are read by flow when it
    /// plans approvals (§5.4.3), and its other fields belong to the schema 1.x path.
    pub policy: &'a LoweringPolicy,
    /// Yield class and rate per `(call, asset)`, from the resolved transitions: every asset a
    /// call yields, and every asset a call spends at a protocol rate (for example a receipt
    /// token redeemed 1:1).
    pub classes: &'a YieldClassMap,
    /// Native credits produced earlier in a Safe batch (DD-32); unused on a sequential holder.
    pub projected_native: U256,
}

/// The executables of one lowered round.
#[expect(
    clippy::exhaustive_enums,
    reason = "one envelope shape per holder layer (design §5.8)"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoweredRound {
    /// One transaction per call, in nonce order.
    Eoa(Vec<SealedExecutable>),
    /// One Safe transaction holding the whole round (boxed: the large variant).
    Safe(Box<SealedExecutable>),
}

/// Lowers one round of bound calls into sealed executables.
///
/// # Errors
///
/// Returns [`RoundLoweringError`]: `E7100` when a mandatory bound has no inclusion-time
/// enforcement, `E7101` when a step spends an unenforced credit of an earlier step, `E1208` for
/// an unauthorized account layering, and the input-shape errors listed on the enum.
pub fn lower_round(req: &RoundLoweringRequest<'_>) -> Result<LoweredRound, RoundLoweringError> {
    if req.swap_batches.is_empty() && req.order.is_empty() && req.atomic.is_none() {
        return match req.stack {
            AccountStack::Eoa(eoa) => lower_eoa_round(req, eoa.address).map(LoweredRound::Eoa),
            AccountStack::Safe(_) => Err(RoundLoweringError::UnsupportedLayering(
                Layering::SafeHolder,
            )),
        };
    }
    ordered::lower_ordered(req)
}

/// An account layering lowering cannot handle (`E1208`).
#[expect(clippy::exhaustive_enums, reason = "closed layering refusals")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Layering {
    /// A Safe holder without authorized atomic execution metadata.
    SafeHolder,
    /// A post-condition guard offered for a sequential holder, which has none (§6.1).
    GuardOnSequentialHolder,
    /// An executor cannot preserve the observed holder's caller context.
    UnauthorizedExecutor,
}

impl fmt::Display for Layering {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::SafeHolder => "Safe lowering requires verified batch authorization",
            Self::UnauthorizedExecutor => "the atomic executor is not authorized for the holder",
            Self::GuardOnSequentialHolder => {
                "a sequential holder has no post-condition guard; its bounds are native or gate-checked"
            }
        })
    }
}

/// Why a round cannot be lowered.
///
/// The design names `LoweringError::UnenforceableBound`; this crate's v1 `LoweringError` carries
/// no diagnostic code per variant, so the v2 path has its own typed error.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed lowering refusals; each maps to one diagnostic code"
)]
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RoundLoweringError {
    /// A mandatory bound has no inclusion-time enforcement on this holder (`E7100`).
    #[error(
        "call {call}: its {} bound has no inclusion-time enforcement on this holder: {reason}",
        bound_label(.bound)
    )]
    UnenforceableBound {
        /// Round index of the call.
        call: u16,
        /// The bound (boxed: a code-identity bound carries a manifest id).
        bound: Box<BoundKind>,
        /// Why no §6.1 mode applies.
        reason: Unenforceable,
    },
    /// A call reaches a target without a code pin, so its code identity is unchecked (`E7100`).
    #[error("call {call}: target {target} has no code pin")]
    UnpinnedTarget {
        /// Round index of the call.
        call: u16,
        /// The unpinned target.
        target: Address,
    },
    /// A step spends an asset an earlier step of the round yields without an enforced amount
    /// (`E7101`).
    #[error(
        "call {call} spends {asset}, which call {producer} yields without an enforced amount in the same round"
    )]
    UnenforcedCreditSpent {
        /// Round index of the spending call.
        call: u16,
        /// Round index of the call whose yield is unenforced.
        producer: u16,
        /// The asset.
        asset: AssetId,
    },
    /// The account layering is not supported (`E1208`).
    #[error("{0}")]
    UnsupportedLayering(Layering),
    /// The sequence is not a permutation of the round's bound units.
    #[error("invalid bound round execution order")]
    InvalidUnitOrder,
    /// The batch conflicts with its venue layout, authorization, or settlement constraints.
    #[error("swap batch {batch}: {reason}")]
    InvalidSwapBatch {
        /// Index in the round's packed batches.
        batch: u16,
        /// Reason the batch cannot be lowered.
        reason: &'static str,
    },
    /// A call is not at its position in the round (`E8103`).
    #[error("the call at position {position} has round index {index}")]
    OutOfOrder {
        /// Position in `calls`.
        position: usize,
        /// The call's own index.
        index: u16,
    },
    /// A call, an asset it bounds, or the plan block is on another chain than the round
    /// (`E2109`, reused: the holder does not operate there in this round; design §3.7 assigns
    /// lowering no code of its own).
    #[error("{subject} is on {found}, the round on {expected}")]
    WrongChain {
        /// The call, or the plan block.
        subject: ChainSubject,
        /// The round's chain.
        expected: Chain,
        /// The chain found.
        found: Chain,
    },
    /// A call's approval spec and its calldata disagree, or an `approve` carries no spec
    /// (`E3004`, reused: the bound call's encoded arguments do not match its declared ABI
    /// meaning).
    #[error("call {call}: its calldata is not the approval it declares")]
    ApprovalMismatch {
        /// Round index of the call.
        call: u16,
    },
    /// A step's nonce does not fit in a `u64` (`E8020`, reused: the holder's nonce domain cannot
    /// host the step).
    #[error("nonce {first_nonce} + step {step} overflows")]
    NonceOverflow {
        /// The account nonce at the plan block.
        first_nonce: u64,
        /// The step.
        step: u16,
    },
    /// A call falls outside an allowlist of the lowering policy (`E5005`, the code the schema
    /// 1.x path gives the same allowlists).
    #[error("call {call}: {rule} is not in the lowering policy's allowlist")]
    PolicyRefused {
        /// Round index of the call.
        call: u16,
        /// The allowlist it falls outside.
        rule: PolicyRule,
    },
}

impl RoundLoweringError {
    /// Stable diagnostic code of this refusal.
    #[must_use]
    pub const fn diag_code(&self) -> DiagCode {
        match self {
            Self::UnenforceableBound { .. } | Self::UnpinnedTarget { .. } => DiagCode::E7100,
            Self::UnenforcedCreditSpent { .. } => DiagCode::E7101,
            Self::UnsupportedLayering(_) => DiagCode::E1208,
            Self::InvalidUnitOrder | Self::OutOfOrder { .. } => DiagCode::E8103,
            Self::InvalidSwapBatch { .. } | Self::ApprovalMismatch { .. } => DiagCode::E3004,
            Self::WrongChain { .. } => DiagCode::E2109,
            Self::NonceOverflow { .. } => DiagCode::E8020,
            Self::PolicyRefused { .. } => DiagCode::E5005,
        }
    }
}

/// What a [`RoundLoweringError::WrongChain`] is about.
#[expect(
    clippy::exhaustive_enums,
    reason = "a round's chain is checked on its calls, their bounds and its plan block"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ChainSubject {
    /// The call with this round index.
    Call(u16),
    /// An asset a bound of the call with this round index is about.
    Bound(u16),
    /// The plan block.
    PlanBlock,
}

impl fmt::Display for ChainSubject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Call(index) => write!(f, "call {index}"),
            Self::Bound(index) => write!(f, "a bound of call {index}"),
            Self::PlanBlock => f.write_str("the plan block"),
        }
    }
}

/// A [`LoweringPolicy`] allowlist a call can fall outside.
#[expect(
    clippy::exhaustive_enums,
    reason = "the policy's three allowlists the EOA path reads"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PolicyRule {
    /// `allowed_selectors`: the call's selector.
    Selector,
    /// `allowed_spenders`: the spender of the call's approval.
    Spender,
    /// `allowed_recipients`: a recipient the call bounds.
    Recipient,
}

impl fmt::Display for PolicyRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Selector => "its selector",
            Self::Spender => "its approval's spender",
            Self::Recipient => "a recipient it bounds",
        })
    }
}
