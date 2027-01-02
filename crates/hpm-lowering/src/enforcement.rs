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
use std::collections::btree_map;
use std::fmt;

use alloy_primitives::{Address, U256};
use hpm_domain::{AccountStack, AssetId, AssetKind, Chain};
use hpm_execution_ir::model::{
    AbiScalar, AbiShape, ApprovalSpec, ArgPath, ArgStep, BalanceCheckSpec, BoundCall, BoundKind,
    BoundSource, CodeIdentity, DeclaredBound, EnforcementMode, GuardCheckRef, GuardSection,
    RateKind, SimOnlyReason, StepBound, YieldClass, YieldClassMap,
};
use smallvec::SmallVec;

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

/// Minimum possible [`AssetId`] under its derived `Ord`: `Chain::EthereumMainnet` is the first
/// variant of [`Chain`] and `AssetKind::Native` is the first variant of [`AssetKind`].
const MIN_ASSET_ID: AssetId = AssetId::native(Chain::EthereumMainnet);

/// Iterates all `classes.by_call` entries belonging to `call_index` in ascending `AssetId` order
/// via `BTreeMap::range` in `O(log M + k)` time instead of scanning the entire map (`O(M)`).
pub(crate) fn yields_for_call(
    classes: &YieldClassMap,
    call_index: u16,
) -> btree_map::Range<'_, (u16, AssetId), (YieldClass, RateKind)> {
    let start = (call_index, MIN_ASSET_ID);
    call_index.checked_add(1).map_or_else(
        || classes.by_call.range(start..),
        |next| classes.by_call.range(start..(next, MIN_ASSET_ID)),
    )
}

/// Below this call count, direct slice scans stay in L1 cache with zero heap allocations.
/// Maximum call count for the zero-allocation direct allowance/approval scan when bound work is
/// also small.
const SMALL_ROUND_SCAN_THRESHOLD: usize = 32;

/// Maximum `calls.len() * allowance_bounds` product before switching `verify_allowance_caps` from
/// direct scan to the zero-SipHash packed table.
const ALLOWANCE_DIRECT_WORK_THRESHOLD: usize = 256;

/// Maximum `approvals * max(total_bounds, calls.len())` product before switching
/// `verify_exact_approvals` from direct scan to the zero-SipHash packed table.
const EXACT_APPROVAL_DIRECT_WORK_THRESHOLD: usize = 256;

const BUCKET_INDEX_MASK: u32 = 0x00FF_FFFF;
const BUCKET_INDEX_MAX_USIZE: usize = 0x00FF_FFFF;

#[inline]
const fn pack_bucket(tag: u8, idx: u32) -> u32 {
    u32::from_le_bytes([0, 0, 0, tag]) | (idx & BUCKET_INDEX_MASK)
}

#[inline]
const fn unpack_bucket_tag(slot: u32) -> u8 {
    let [_, _, _, tag] = slot.to_le_bytes();
    tag
}

#[inline]
fn unpack_bucket_index(slot: u32) -> usize {
    usize::try_from(slot & BUCKET_INDEX_MASK).unwrap_or(0)
}

#[inline]
const fn open_bucket_cap(count: usize) -> usize {
    if count == 0 {
        return 0;
    }
    let doubled = count.saturating_mul(2);
    let min_cap = if doubled < 4 { 4 } else { doubled };
    match min_cap.checked_next_power_of_two() {
        Some(pow2) => pow2,
        None => 1usize << (usize::BITS.saturating_sub(1)),
    }
}

#[inline]
fn eq_addr(x: Address, y: Address) -> bool {
    let a = x.0.0;
    let b = y.0.0;
    let d0 = u64::from_ne_bytes([a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7]])
        ^ u64::from_ne_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
    let d1 = u64::from_ne_bytes([a[8], a[9], a[10], a[11], a[12], a[13], a[14], a[15]])
        ^ u64::from_ne_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
    let d2 = u64::from(
        u32::from_ne_bytes([a[16], a[17], a[18], a[19]])
            ^ u32::from_ne_bytes([b[16], b[17], b[18], b[19]]),
    );
    (d0 | d1 | d2) == 0
}

#[inline]
fn mix_addr(addr: Address) -> u64 {
    let b = addr.0.0;
    let lo = u64::from_ne_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
    let mid = u64::from_ne_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
    let hi = u64::from(u32::from_ne_bytes([b[16], b[17], b[18], b[19]]));
    lo ^ mid.rotate_left(21) ^ hi.rotate_left(42)
}

#[inline]
fn split_hash(h: u64) -> (usize, u8) {
    let mixed = h ^ (h >> 32);
    let [b0, b1, b2, b3, _, _, _, top] = mixed.to_le_bytes();
    let idx = usize::try_from(u32::from_le_bytes([b0, b1, b2, b3])).unwrap_or(0);
    (idx, top | 1)
}

#[inline]
fn hash_addr(a: Address) -> (usize, u8) {
    split_hash(mix_addr(a).wrapping_mul(0x9e37_79b9_7f4a_7c15))
}

#[inline]
fn hash_addr_pair(a: Address, b: Address) -> (usize, u8) {
    let h = (mix_addr(a).wrapping_mul(0x517c_c1b7_2722_0a95) ^ mix_addr(b))
        .wrapping_mul(0x9e37_79b9_7f4a_7c15);
    split_hash(h)
}

#[inline]
fn hash_asset(asset: AssetId) -> usize {
    let (kind_tag, addr_mix) = match asset.kind {
        AssetKind::Native => (1u64, 0u64),
        AssetKind::Erc20(token) => (2u64, mix_addr(token)),
    };
    let h = (asset.chain.chain_id().0.wrapping_mul(0x517c_c1b7_2722_0a95) ^ kind_tag ^ addr_mix)
        .wrapping_mul(0x9e37_79b9_7f4a_7c15);
    split_hash(h).0
}

#[inline]
fn hash_str(s: &str) -> (usize, u8) {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &byte in s.as_bytes() {
        h ^= u64::from(byte);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    split_hash(h)
}

/// Single-allocation flat open-addressed table mapping approved token addresses to their most
/// recent non-approval call position.
///
/// `encoded_pos == 0` is an empty bucket, `1` means the token was approved with no subsequent
/// non-approval touch yet, and `pos + 2` records a non-approval touch at call index `pos`.
#[derive(Clone, Copy)]
struct TokenTouchSlot {
    token: Address,
    encoded_pos: u32,
}

impl TokenTouchSlot {
    const EMPTY: Self = Self {
        token: Address::ZERO,
        encoded_pos: 0,
    };
}

struct TokenTouchTable {
    slots: Vec<TokenTouchSlot>,
}

impl TokenTouchTable {
    fn with_max_keys(max_keys: usize) -> Self {
        Self {
            slots: vec![TokenTouchSlot::EMPTY; open_bucket_cap(max_keys)],
        }
    }

    #[inline]
    fn register_token(&mut self, token: Address) {
        let len = self.slots.len();
        if len == 0 {
            return;
        }
        let mask = len.saturating_sub(1);
        let mut pos = hash_addr(token).0 & mask;
        for _ in 0..len {
            if let Some(slot) = self.slots.get_mut(pos) {
                if slot.encoded_pos == 0 {
                    *slot = TokenTouchSlot {
                        token,
                        encoded_pos: 1,
                    };
                    return;
                }
                if eq_addr(slot.token, token) {
                    return;
                }
            }
            pos = pos.saturating_add(1) & mask;
        }
    }

    #[inline]
    fn record_touch_if_tracked(&mut self, token: Address, call_pos: usize) {
        let len = self.slots.len();
        if len == 0 {
            return;
        }
        let Some(encoded) = u32::try_from(call_pos).ok().and_then(|p| p.checked_add(2)) else {
            return;
        };
        let mask = len.saturating_sub(1);
        let mut pos = hash_addr(token).0 & mask;
        for _ in 0..len {
            if let Some(slot) = self.slots.get_mut(pos) {
                if slot.encoded_pos == 0 {
                    return;
                }
                if eq_addr(slot.token, token) {
                    slot.encoded_pos = encoded;
                    return;
                }
            }
            pos = pos.saturating_add(1) & mask;
        }
    }

    #[inline]
    fn last_touch(&self, token: Address) -> Option<usize> {
        let len = self.slots.len();
        if len == 0 {
            return None;
        }
        let mask = len.saturating_sub(1);
        let mut pos = hash_addr(token).0 & mask;
        for _ in 0..len {
            let slot = self.slots.get(pos)?;
            if slot.encoded_pos == 0 {
                return None;
            }
            if eq_addr(slot.token, token) {
                return slot
                    .encoded_pos
                    .checked_sub(2)
                    .and_then(|p| usize::try_from(p).ok());
            }
            pos = pos.saturating_add(1) & mask;
        }
        None
    }
}

/// Single-allocation flat 4B-bucket table indexing `(Address, Address)` keys directly into an
/// external slice without copying addresses or storing a second entry vector.
struct PairBucketIndex {
    buckets: Vec<u32>,
}

impl PairBucketIndex {
    fn with_max_keys(max_keys: usize) -> Self {
        Self {
            buckets: vec![0u32; open_bucket_cap(max_keys)],
        }
    }

    #[inline]
    fn get_index(&self, a: Address, b: Address, matches: impl Fn(usize) -> bool) -> Option<usize> {
        let len = self.buckets.len();
        if len == 0 {
            return None;
        }
        let mask = len.saturating_sub(1);
        let (start, tag) = hash_addr_pair(a, b);
        let mut pos = start & mask;
        for _ in 0..len {
            let slot = self.buckets.get(pos).copied().unwrap_or(0);
            if slot == 0 {
                return None;
            }
            if unpack_bucket_tag(slot) == tag {
                let idx = unpack_bucket_index(slot);
                if matches(idx) {
                    return Some(idx);
                }
            }
            pos = pos.saturating_add(1) & mask;
        }
        None
    }

    #[inline]
    fn upsert(&mut self, a: Address, b: Address, new_idx: usize, matches: impl Fn(usize) -> bool) {
        let len = self.buckets.len();
        let Ok(idx_u32) = u32::try_from(new_idx) else {
            return;
        };
        if len == 0 || idx_u32 > BUCKET_INDEX_MASK {
            return;
        }
        let mask = len.saturating_sub(1);
        let (start, tag) = hash_addr_pair(a, b);
        let mut pos = start & mask;
        for _ in 0..len {
            let slot = self.buckets.get(pos).copied().unwrap_or(0);
            if slot == 0 || (unpack_bucket_tag(slot) == tag && matches(unpack_bucket_index(slot))) {
                if let Some(bucket) = self.buckets.get_mut(pos) {
                    *bucket = pack_bucket(tag, idx_u32);
                }
                return;
            }
            pos = pos.saturating_add(1) & mask;
        }
    }
}

/// Single-allocation flat open-addressed bitmask table keyed by `AssetId` (`mask == 0` is empty).
#[derive(Clone, Copy)]
struct AssetMaskSlot {
    asset: AssetId,
    mask: u8,
}

impl AssetMaskSlot {
    const EMPTY: Self = Self {
        asset: MIN_ASSET_ID,
        mask: 0,
    };
}

struct AssetMaskTable {
    slots: Vec<AssetMaskSlot>,
}

impl AssetMaskTable {
    fn with_max_keys(max_keys: usize) -> Self {
        Self {
            slots: vec![AssetMaskSlot::EMPTY; open_bucket_cap(max_keys)],
        }
    }

    #[inline]
    fn or_mask(&mut self, asset: AssetId, bits: u8) {
        let len = self.slots.len();
        if len == 0 || bits == 0 {
            return;
        }
        let mask = len.saturating_sub(1);
        let mut pos = hash_asset(asset) & mask;
        for _ in 0..len {
            if let Some(slot) = self.slots.get_mut(pos) {
                if slot.mask == 0 {
                    *slot = AssetMaskSlot { asset, mask: bits };
                    return;
                }
                if slot.asset == asset {
                    slot.mask |= bits;
                    return;
                }
            }
            pos = pos.saturating_add(1) & mask;
        }
    }

    #[inline]
    fn get(&self, asset: AssetId) -> u8 {
        let len = self.slots.len();
        if len == 0 {
            return 0;
        }
        let mask = len.saturating_sub(1);
        let mut pos = hash_asset(asset) & mask;
        for _ in 0..len {
            let Some(slot) = self.slots.get(pos) else {
                return 0;
            };
            if slot.mask == 0 {
                return 0;
            }
            if slot.asset == asset {
                return slot.mask;
            }
            pos = pos.saturating_add(1) & mask;
        }
        0
    }
}

/// Checks every `Allowance` mode of a round against the approval it names in a single `O(N)` pass.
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
    let outcome = if calls.len() > BUCKET_INDEX_MAX_USIZE {
        verify_allowance_caps_direct(calls, assigned)
    } else if calls.len() <= SMALL_ROUND_SCAN_THRESHOLD {
        let limit = ALLOWANCE_DIRECT_WORK_THRESHOLD
            .checked_div(calls.len())
            .unwrap_or(ALLOWANCE_DIRECT_WORK_THRESHOLD);
        let mut allowance_bounds: usize = 0;
        for bounds in assigned.iter().take(calls.len()) {
            for b in bounds {
                if matches!(
                    (&b.bound, &b.mode),
                    (
                        BoundKind::MaxSpent { .. },
                        EnforcementMode::Allowance { .. }
                    )
                ) {
                    allowance_bounds = allowance_bounds.saturating_add(1);
                    if allowance_bounds > limit {
                        break;
                    }
                }
            }
            if allowance_bounds > limit {
                break;
            }
        }
        if allowance_bounds == 0 {
            Ok(())
        } else if allowance_bounds <= limit {
            verify_allowance_caps_direct(calls, assigned)
        } else {
            verify_allowance_caps_indexed(calls, assigned)
        }
    } else {
        verify_allowance_caps_indexed(calls, assigned)
    };
    outcome.map_err(|(call_idx, bound, reason)| refuse(call_idx, bound.clone(), reason))
}

fn verify_allowance_caps_indexed<'a>(
    calls: &[BoundCall],
    assigned: &'a [Vec<StepBound>],
) -> Result<(), (u16, &'a BoundKind, Unenforceable)> {
    let has_allowance_mode = assigned.iter().take(calls.len()).any(|bounds| {
        bounds.iter().any(|b| {
            matches!(
                (&b.bound, &b.mode),
                (
                    BoundKind::MaxSpent { .. },
                    EnforcementMode::Allowance { .. }
                )
            )
        })
    });
    if !has_allowance_mode {
        return Ok(());
    }

    let approval_count = calls.iter().filter(|call| call.approval.is_some()).count();
    let mut last_approval = PairBucketIndex::with_max_keys(approval_count);
    let mut last_non_approval_touch = TokenTouchTable::with_max_keys(approval_count);

    for (position, (call, bounds)) in calls.iter().zip(assigned).enumerate() {
        for step_bound in bounds {
            if let (
                BoundKind::MaxSpent { asset, amount },
                EnforcementMode::Allowance { approval_call },
            ) = (&step_bound.bound, &step_bound.mode)
            {
                allowance_cap_indexed(
                    calls,
                    &last_approval,
                    &last_non_approval_touch,
                    call.target,
                    *asset,
                    *amount,
                    *approval_call,
                )
                .map_err(|reason| (call.index, &step_bound.bound, reason))?;
            }
        }
        if let Some(spec) = &call.approval {
            last_approval.upsert(spec.token, spec.spender, position, |idx| {
                calls
                    .get(idx)
                    .and_then(|c| c.approval.as_ref())
                    .is_some_and(|s| {
                        eq_addr(s.token, spec.token) && eq_addr(s.spender, spec.spender)
                    })
            });
            last_non_approval_touch.register_token(spec.token);
        } else {
            last_non_approval_touch.record_touch_if_tracked(call.target, position);
        }
    }
    Ok(())
}

/// Zero-allocation direct scan for small rounds (`calls.len() <= SMALL_ROUND_SCAN_THRESHOLD`).
fn verify_allowance_caps_direct<'a>(
    calls: &[BoundCall],
    assigned: &'a [Vec<StepBound>],
) -> Result<(), (u16, &'a BoundKind, Unenforceable)> {
    for (position, (call, bounds)) in calls.iter().zip(assigned).enumerate() {
        let earlier = calls.get(..position).unwrap_or_default();
        for step_bound in bounds {
            if let (
                BoundKind::MaxSpent { asset, amount },
                EnforcementMode::Allowance { approval_call },
            ) = (&step_bound.bound, &step_bound.mode)
            {
                allowance_cap_direct(earlier, call.target, *asset, *amount, *approval_call)
                    .map_err(|reason| (call.index, &step_bound.bound, reason))?;
            }
        }
    }
    Ok(())
}

fn allowance_cap_direct(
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

/// Whether the tracked approval `approval_call` caps a pull of `asset` by `spender` at `max`.
fn allowance_cap_indexed(
    calls: &[BoundCall],
    last_approval: &PairBucketIndex,
    last_non_approval_touch: &TokenTouchTable,
    spender: Address,
    asset: AssetId,
    max: U256,
    approval_call: u16,
) -> Result<(), Unenforceable> {
    let AssetKind::Erc20(token) = asset.kind else {
        return Err(Unenforceable::SourceMismatch);
    };
    let Some(gov_pos) = last_approval.get_index(token, spender, |idx| {
        calls
            .get(idx)
            .and_then(|c| c.approval.as_ref())
            .is_some_and(|s| eq_addr(s.token, token) && eq_addr(s.spender, spender))
    }) else {
        return Err(Unenforceable::ApprovalMissing);
    };
    let Some(governing) = calls.get(gov_pos) else {
        return Err(Unenforceable::ApprovalMissing);
    };
    let allowance = governing
        .approval
        .as_ref()
        .and_then(approval_allowance)
        .filter(|_| governing.index == approval_call)
        .ok_or(Unenforceable::ApprovalMissing)?;
    if allowance == U256::MAX {
        return Err(Unenforceable::Vacuous);
    }
    if last_non_approval_touch
        .last_touch(token)
        .is_some_and(|touch_pos| touch_pos > gov_pos)
    {
        Err(Unenforceable::AllowanceMayChange)
    } else if allowance > max {
        Err(Unenforceable::ApprovalExceedsBound)
    } else {
        Ok(())
    }
}

/// Compact per-approval accumulator for [`verify_exact_approvals`].
struct ExactApprovalState {
    approval_call: u16,
    token: Address,
    spender: Address,
    asset: AssetId,
    allowance: U256,
    total: U256,
    last_consumer_pos: Option<usize>,
    failed: bool,
    closed: bool,
}

fn record_earliest_err(
    earliest_err: &mut Option<(usize, RoundLoweringError)>,
    slot: usize,
    err: RoundLoweringError,
) {
    if earliest_err
        .as_ref()
        .is_none_or(|&(existing_slot, _)| slot < existing_slot)
    {
        *earliest_err = Some((slot, err));
    }
}

impl ExactApprovalState {
    fn record_spend(
        &mut self,
        slot: usize,
        position: usize,
        consumer_call: u16,
        asset: AssetId,
        amount: U256,
        earliest_err: &mut Option<(usize, RoundLoweringError)>,
    ) {
        if self.asset != asset || self.failed {
            return;
        }
        if self.last_consumer_pos == Some(position) {
            self.failed = true;
            record_earliest_err(
                earliest_err,
                slot,
                refuse(
                    consumer_call,
                    BoundKind::MaxSpent { asset, amount },
                    Unenforceable::DuplicateBound,
                ),
            );
            return;
        }
        self.last_consumer_pos = Some(position);
        if let Some(sum) = self.total.checked_add(amount) {
            self.total = sum;
        } else {
            self.failed = true;
            record_earliest_err(
                earliest_err,
                slot,
                refuse(
                    self.approval_call,
                    BoundKind::MaxSpent {
                        asset,
                        amount: U256::MAX,
                    },
                    Unenforceable::ApprovalExceedsBound,
                ),
            );
        }
    }
}

/// Checks that no ERC-20 approval of the round exceeds what its consumers may spend (§6.1 "an
/// exact approval", DD-43) in a single `O(N + B)` pass.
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
    if calls.len() > BUCKET_INDEX_MAX_USIZE {
        return verify_exact_approvals_direct(calls);
    }
    if calls.len() <= SMALL_ROUND_SCAN_THRESHOLD {
        let mut approval_count: usize = 0;
        let mut total_bounds: usize = 0;
        for call in calls {
            if call
                .approval
                .as_ref()
                .and_then(approval_allowance)
                .is_some()
            {
                approval_count = approval_count.saturating_add(1);
            }
            total_bounds = total_bounds.saturating_add(call.bounds.len());
        }
        if approval_count == 0 {
            return Ok(());
        }
        if approval_count.saturating_mul(total_bounds.max(calls.len()))
            <= EXACT_APPROVAL_DIRECT_WORK_THRESHOLD
        {
            return verify_exact_approvals_direct(calls);
        }
    }
    verify_exact_approvals_indexed(calls)
}

fn verify_exact_approvals_indexed(calls: &[BoundCall]) -> Result<(), RoundLoweringError> {
    let approval_count = calls
        .iter()
        .filter(|call| {
            call.approval
                .as_ref()
                .and_then(approval_allowance)
                .is_some()
        })
        .count();
    if approval_count == 0 {
        return Ok(());
    }

    let mut approvals: Vec<ExactApprovalState> = Vec::with_capacity(approval_count);
    let mut active_by_pair = PairBucketIndex::with_max_keys(approval_count);
    let mut active_count: usize = 0;
    let mut earliest_err: Option<(usize, RoundLoweringError)> = None;

    for (position, call) in calls.iter().enumerate() {
        // Any approval (ERC-20 or ERC-721) closes an earlier window for the same `(token, spender)`
        // before this call's own bounds are accumulated.
        if let Some(spec) = &call.approval
            && let Some(slot) = active_by_pair.get_index(spec.token, spec.spender, |idx| {
                approvals.get(idx).is_some_and(|s| {
                    eq_addr(s.token, spec.token) && eq_addr(s.spender, spec.spender)
                })
            })
            && let Some(state) = approvals.get_mut(slot)
            && !state.closed
        {
            state.closed = true;
            active_count = active_count.saturating_sub(1);
        }

        if active_count > 0 {
            accumulate_consumer_bounds(
                position,
                call,
                &active_by_pair,
                &mut approvals,
                &mut earliest_err,
            );
        }

        if let Some(spec) = &call.approval
            && let Some(allowance) = approval_allowance(spec)
        {
            open_exact_approval(
                call,
                spec,
                allowance,
                &mut approvals,
                &mut active_by_pair,
                &mut active_count,
                &mut earliest_err,
            );
        }
    }

    for (slot, state) in approvals.into_iter().enumerate() {
        if let Some((err_slot, _)) = earliest_err
            && err_slot == slot
            && let Some((_, err)) = earliest_err.take()
        {
            return Err(err);
        }
        if !state.failed && state.allowance > state.total {
            return Err(refuse(
                state.approval_call,
                BoundKind::MaxSpent {
                    asset: state.asset,
                    amount: state.total,
                },
                Unenforceable::ApprovalExceedsBound,
            ));
        }
    }
    Ok(())
}

/// Zero-allocation direct scan for small rounds (`calls.len() <= SMALL_ROUND_SCAN_THRESHOLD`).
fn verify_exact_approvals_direct(calls: &[BoundCall]) -> Result<(), RoundLoweringError> {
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
        let consumed = consumed_under_direct(call.index, later, spec, asset)?;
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

fn consumed_under_direct(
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

fn accumulate_consumer_bounds(
    position: usize,
    call: &BoundCall,
    active_by_pair: &PairBucketIndex,
    approvals: &mut [ExactApprovalState],
    earliest_err: &mut Option<(usize, RoundLoweringError)>,
) {
    for declared in &call.bounds {
        if let BoundKind::MaxSpent { asset, amount } = declared.kind
            && let AssetKind::Erc20(token) = asset.kind
            && let Some(slot) = active_by_pair.get_index(token, call.target, |idx| {
                approvals
                    .get(idx)
                    .is_some_and(|s| eq_addr(s.token, token) && eq_addr(s.spender, call.target))
            })
            && let Some(state) = approvals.get_mut(slot)
            && !state.closed
        {
            state.record_spend(slot, position, call.index, asset, amount, earliest_err);
        }
    }
}

fn open_exact_approval(
    call: &BoundCall,
    spec: &ApprovalSpec,
    allowance: U256,
    approvals: &mut Vec<ExactApprovalState>,
    active_by_pair: &mut PairBucketIndex,
    active_count: &mut usize,
    earliest_err: &mut Option<(usize, RoundLoweringError)>,
) {
    let asset = AssetId::erc20(call.chain, spec.token);
    let slot = approvals.len();
    if allowance == U256::MAX {
        approvals.push(ExactApprovalState {
            approval_call: call.index,
            token: spec.token,
            spender: spec.spender,
            asset,
            allowance,
            total: U256::ZERO,
            last_consumer_pos: None,
            failed: true,
            closed: true,
        });
        record_earliest_err(
            earliest_err,
            slot,
            refuse(
                call.index,
                BoundKind::MaxSpent {
                    asset,
                    amount: U256::MAX,
                },
                Unenforceable::Vacuous,
            ),
        );
    } else {
        approvals.push(ExactApprovalState {
            approval_call: call.index,
            token: spec.token,
            spender: spec.spender,
            asset,
            allowance,
            total: U256::ZERO,
            last_consumer_pos: None,
            failed: false,
            closed: false,
        });
        active_by_pair.upsert(spec.token, spec.spender, slot, |idx| {
            approvals
                .get(idx)
                .is_some_and(|s| eq_addr(s.token, spec.token) && eq_addr(s.spender, spec.spender))
        });
        *active_count = active_count.saturating_add(1);
    }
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

/// Whether the call target carries a contracts-manifest pin (DD-42).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TargetPinKind {
    Manifest,
    NonManifest,
}

/// Which slice of `bounds` needs scanning for duplicate `CodeIdentity` entries when `PinIndex` is absent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PinScanRange {
    Full,
    TailOnly,
}

/// Lazy validation/compilation state for a step's [`AbiShape`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AbiCacheState {
    Uninitialized,
    Invalid,
    Ready,
}

/// Per-step scratch state shared across declared-bound checks in [`EoaStep::assign`].
struct StepAssignCtx<'a> {
    target_pin: TargetPinKind,
    abi_state: AbiCacheState,
    abi: CompiledAbiShape<'a>,
}

impl StepAssignCtx<'_> {
    fn new(target_pin: TargetPinKind) -> Self {
        Self {
            target_pin,
            abi_state: AbiCacheState::Uninitialized,
            abi: CompiledAbiShape::empty(),
        }
    }
}

fn scan_target_pin(pins: &[(Address, CodeIdentity)], target: Address) -> (bool, TargetPinKind) {
    let mut pinned = false;
    for (at, pin) in pins {
        if *at == target {
            pinned = true;
            if matches!(pin, CodeIdentity::Manifest { .. }) {
                return (true, TargetPinKind::Manifest);
            }
        }
    }
    (pinned, TargetPinKind::NonManifest)
}

/// One step of a sequential holder, being assigned.
struct EoaStep<'a> {
    holder: Address,
    call: &'a BoundCall,
    abi_shape: Option<&'a AbiShape>,
    classes: &'a YieldClassMap,
    round_deadline: u64,
}

impl<'a> EoaStep<'a> {
    /// The step's bounds with their modes, in the order [`assign_enforcement`] documents.
    fn assign(
        &self,
        mut guard: Option<&mut SnapshotPostConditionBundle>,
    ) -> Result<Vec<StepBound>, RoundLoweringError> {
        let use_pin_index = self.call.pins.len() <= BUCKET_INDEX_MAX_USIZE
            && (self.call.pins.len() > PIN_INDEX_THRESHOLD
                || self.call.pins.len().saturating_mul(self.call.bounds.len())
                    > PIN_INDEX_WORK_THRESHOLD);
        let mut pin_index =
            use_pin_index.then(|| PinIndex::build(&self.call.pins, self.call.target));
        let (target_pinned, target_pin) = pin_index.as_ref().map_or_else(
            || scan_target_pin(&self.call.pins, self.call.target),
            |index| (index.target_pinned(), index.target_pin_kind()),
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
        let mut has_declared_code_identity = false;
        let mut bounds = Vec::with_capacity(
            self.call
                .bounds
                .len()
                .saturating_add(self.call.pins.len())
                .saturating_add(1),
        );
        if !self.call.bounds.is_empty() {
            let mut assign_ctx = StepAssignCtx::new(target_pin);
            for declared in &self.call.bounds {
                let mode_res = match (&declared.kind, pin_index.as_mut()) {
                    (BoundKind::CodeIdentity { address, pin }, Some(index)) => {
                        index.check_and_mark_declared(*address, pin).map(Some)
                    }
                    _ => self.declared_mode_with_guard(
                        declared,
                        pricing,
                        guard.as_deref_mut(),
                        &mut assign_ctx,
                    ),
                };
                let mode = mode_res
                    .map_err(|reason| refuse(self.call.index, declared.kind.clone(), reason))?;
                if let Some(mode) = mode {
                    match declared.kind {
                        BoundKind::MaxSpent { asset, .. } if asset == native => {
                            has_native_max_spent = true;
                        }
                        BoundKind::Deadline { .. } => has_deadline = true,
                        BoundKind::CodeIdentity { .. } => has_declared_code_identity = true,
                        _ => {}
                    }
                    bounds.push(StepBound {
                        bound: declared.kind.clone(),
                        mode,
                    });
                }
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
                        let b = BoundKind::MaxSpent {
                            asset: native,
                            amount: self.call.value,
                        };
                        refuse(self.call.index, b, reason)
                    })?;
                bounds.push(StepBound { bound, mode });
            }
        } else {
            self.refuse_native_value()?;
        }
        if !has_deadline {
            bounds.push(self.engine_deadline(if atomic { Pricing::Other } else { pricing })?);
        }
        let non_pin_bounds_len = bounds.len();
        let scan_range = if has_declared_code_identity {
            PinScanRange::Full
        } else {
            PinScanRange::TailOnly
        };
        self.append_pin_bounds(
            &mut bounds,
            non_pin_bounds_len,
            scan_range,
            pin_index.as_mut(),
        )?;
        self.require_minimums(bounds.get(..non_pin_bounds_len).unwrap_or(&bounds))?;
        Ok(bounds)
    }

    fn append_pin_bounds(
        &self,
        bounds: &mut Vec<StepBound>,
        non_pin_bounds_len: usize,
        scan_range: PinScanRange,
        mut pin_index: Option<&mut PinIndex<'_>>,
    ) -> Result<(), RoundLoweringError> {
        let fast_unique = matches!(scan_range, PinScanRange::TailOnly)
            && pin_index
                .as_deref()
                .is_some_and(PinIndex::is_unique_and_clean);
        for (address, pin) in &self.call.pins {
            let already_declared = if fast_unique {
                false
            } else if let Some(index) = pin_index.as_deref_mut() {
                index
                    .check_and_mark_emitted(*address, pin)
                    .map_err(|reason| self.refuse_pin(*address, pin, reason))?
            } else {
                self.code_identity_mode(*address, pin)
                    .map_err(|reason| self.refuse_pin(*address, pin, reason))?;
                let scan_slice = match scan_range {
                    PinScanRange::Full => bounds.as_slice(),
                    PinScanRange::TailOnly => bounds.get(non_pin_bounds_len..).unwrap_or_default(),
                };
                declares_identity(scan_slice, *address, pin)
            };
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
        Ok(())
    }

    fn declared_mode_with_guard(
        &self,
        declared: &DeclaredBound,
        pricing: Pricing,
        guard: Option<&mut SnapshotPostConditionBundle>,
        ctx: &mut StepAssignCtx<'a>,
    ) -> Result<Option<EnforcementMode>, Unenforceable> {
        let Some(guard) = guard else {
            return self.declared_mode(declared, pricing, ctx);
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
                self.declared_mode(declared, Pricing::Other, ctx)
            }
            _ => self.declared_mode(declared, pricing, ctx),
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
        ctx: &mut StepAssignCtx<'a>,
    ) -> Result<Option<EnforcementMode>, Unenforceable> {
        match &declared.kind {
            BoundKind::MaxSpent { asset, amount } => self
                .max_spent_mode(*asset, *amount, &declared.by, ctx)
                .map(Some),
            BoundKind::MinReceived {
                asset,
                amount,
                class,
            } => self.min_received_mode(*asset, *amount, *class, &declared.by, ctx),
            BoundKind::Deadline { unix } => self
                .declared_deadline_mode(*unix, &declared.by, pricing, ctx)
                .map(Some),
            BoundKind::Recipient { address } => {
                self.recipient_mode(*address, &declared.by, ctx).map(Some)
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
        ctx: &mut StepAssignCtx<'a>,
    ) -> Result<EnforcementMode, Unenforceable> {
        if amount == U256::MAX {
            return Err(Unenforceable::Vacuous);
        }
        match (asset.kind, by) {
            (AssetKind::Native, BoundSource::TxValue) => Err(Unenforceable::TxValueMode),
            (AssetKind::Erc20(_), BoundSource::Arg { path }) => {
                self.native_arg(path, ExpectedArg::Uint(amount), ctx)
            }
            (AssetKind::Erc20(_), BoundSource::Allowance { approval_call }) => {
                Ok(EnforcementMode::Allowance {
                    approval_call: *approval_call,
                })
            }
            (AssetKind::Erc20(_), BoundSource::None) => {
                self.fixed_protocol_rate(asset, ctx.target_pin)
            }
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
        ctx: &mut StepAssignCtx<'a>,
    ) -> Result<Option<EnforcementMode>, Unenforceable> {
        if class == YieldClass::Discovered {
            return Ok(None);
        }
        if amount.is_zero() {
            return Err(Unenforceable::Vacuous);
        }
        match by {
            BoundSource::Arg { path } => self.native_arg(path, ExpectedArg::Uint(amount), ctx),
            BoundSource::None => match class {
                YieldClass::Discovered => return Ok(None),
                YieldClass::Market => Err(Unenforceable::MarketNeedsArgument),
                YieldClass::ProtocolRate => self.fixed_protocol_rate(asset, ctx.target_pin),
            },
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
        ctx: &mut StepAssignCtx<'a>,
    ) -> Result<EnforcementMode, Unenforceable> {
        match unix.cmp(&self.round_deadline) {
            Ordering::Greater => return Err(Unenforceable::Vacuous),
            Ordering::Less => return Err(Unenforceable::DeadlineMismatch),
            Ordering::Equal => {}
        }
        match by {
            BoundSource::Arg { path } => {
                self.native_arg(path, ExpectedArg::Uint(U256::from(unix)), ctx)
            }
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
        ctx: &mut StepAssignCtx<'a>,
    ) -> Result<EnforcementMode, Unenforceable> {
        if address != self.holder {
            return Err(Unenforceable::ForeignRecipient);
        }
        match by {
            BoundSource::Arg { path } => self.native_arg(path, ExpectedArg::Address(address), ctx),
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

    /// Refuses a pin of `address` with `reason`.
    fn refuse_pin(
        &self,
        address: Address,
        pin: &CodeIdentity,
        reason: Unenforceable,
    ) -> RoundLoweringError {
        refuse(
            self.call.index,
            BoundKind::CodeIdentity {
                address,
                pin: pin.clone(),
            },
            reason,
        )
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
    fn require_minimums(&self, non_pin_bounds: &[StepBound]) -> Result<(), RoundLoweringError> {
        const YIELD_COVERAGE_INDEX_THRESHOLD: usize = 16;
        const COVER_MARKET: u8 = 0b01;
        const COVER_PROTOCOL_RATE: u8 = 0b10;

        let mut yields = yields_for_call(self.classes, self.call.index)
            .filter(|&(_, &(class, _))| class != YieldClass::Discovered);
        let Some((&(_, first_asset), &(first_class, _))) = yields.next() else {
            return Ok(());
        };
        if non_pin_bounds.len() <= YIELD_COVERAGE_INDEX_THRESHOLD {
            if !bounds_yield(non_pin_bounds, first_asset, first_class) {
                return Err(refuse(
                    self.call.index,
                    BoundKind::MinReceived {
                        asset: first_asset,
                        amount: U256::ZERO,
                        class: first_class,
                    },
                    Unenforceable::MissingMinimum,
                ));
            }
            if let Some((&(_, asset), &(class, _))) = yields
                .find(|&(&(_, asset), &(class, _))| !bounds_yield(non_pin_bounds, asset, class))
            {
                return Err(refuse(
                    self.call.index,
                    BoundKind::MinReceived {
                        asset,
                        amount: U256::ZERO,
                        class,
                    },
                    Unenforceable::MissingMinimum,
                ));
            }
            return Ok(());
        }

        // Keep single-yield calls zero-allocation even when `non_pin_bounds` is large.
        let Some((&(_, second_asset), &(second_class, _))) = yields.next() else {
            if !bounds_yield(non_pin_bounds, first_asset, first_class) {
                return Err(refuse(
                    self.call.index,
                    BoundKind::MinReceived {
                        asset: first_asset,
                        amount: U256::ZERO,
                        class: first_class,
                    },
                    Unenforceable::MissingMinimum,
                ));
            }
            return Ok(());
        };

        let mut coverage = AssetMaskTable::with_max_keys(non_pin_bounds.len());
        for step_bound in non_pin_bounds {
            match step_bound.bound {
                BoundKind::MinReceived {
                    asset,
                    class: YieldClass::Market,
                    ..
                } => {
                    coverage.or_mask(asset, COVER_MARKET | COVER_PROTOCOL_RATE);
                }
                BoundKind::MinReceived { asset, .. } | BoundKind::MaxSpent { asset, .. } => {
                    coverage.or_mask(asset, COVER_PROTOCOL_RATE);
                }
                BoundKind::Deadline { .. }
                | BoundKind::Recipient { .. }
                | BoundKind::CodeIdentity { .. } => {}
            }
        }
        for (asset, class) in [(first_asset, first_class), (second_asset, second_class)]
            .into_iter()
            .chain(yields.map(|(&(_, asset), &(class, _))| (asset, class)))
        {
            let mask = coverage.get(asset);
            let covered = match class {
                YieldClass::Discovered => true,
                YieldClass::Market => (mask & COVER_MARKET) != 0,
                YieldClass::ProtocolRate => (mask & COVER_PROTOCOL_RATE) != 0,
            };
            if !covered {
                return Err(refuse(
                    self.call.index,
                    BoundKind::MinReceived {
                        asset,
                        amount: U256::ZERO,
                        class,
                    },
                    Unenforceable::MissingMinimum,
                ));
            }
        }
        Ok(())
    }

    /// `NativeArg` when `self.abi_shape` is present and decoding `self.call.calldata[4..]` at the
    /// exact `path` yields `expected` with canonical ABI typing and zero dirty padding bits.
    fn native_arg(
        &self,
        path: &ArgPath,
        expected: ExpectedArg,
        ctx: &mut StepAssignCtx<'a>,
    ) -> Result<EnforcementMode, Unenforceable> {
        if ctx.abi_state == AbiCacheState::Uninitialized {
            let compiled_ok = self
                .abi_shape
                .is_some_and(|shape| ctx.abi.compile_into(shape));
            ctx.abi_state = if compiled_ok {
                AbiCacheState::Ready
            } else {
                AbiCacheState::Invalid
            };
        }
        if ctx.abi_state != AbiCacheState::Ready {
            return Err(Unenforceable::NotInCalldata);
        }
        if ctx
            .abi
            .matches_arg_at_path(&self.call.calldata, path, expected)
        {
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
    fn fixed_protocol_rate(
        &self,
        asset: AssetId,
        target_pin: TargetPinKind,
    ) -> Result<EnforcementMode, Unenforceable> {
        match self.classes.by_call.get(&(self.call.index, asset)) {
            Some((YieldClass::ProtocolRate, RateKind::Fixed))
                if target_pin == TargetPinKind::Manifest =>
            {
                Ok(EnforcementMode::SimulationGateOnly(
                    SimOnlyReason::ProtocolRateOnEoa,
                ))
            }
            Some((YieldClass::ProtocolRate, RateKind::Fixed)) => {
                Err(Unenforceable::TargetNotManifestPinned)
            }
            _ => Err(Unenforceable::RateNotFixed),
        }
    }

    #[cfg(test)]
    /// Whether the call target's pin is a contracts-manifest entry.
    fn target_pin_kind(&self) -> TargetPinKind {
        if self.call.pins.iter().any(|(at, pin)| {
            *at == self.call.target && matches!(pin, CodeIdentity::Manifest { .. })
        }) {
            TargetPinKind::Manifest
        } else {
            TargetPinKind::NonManifest
        }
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
        if declared
            || yields_for_call(self.classes, self.call.index)
                .any(|(_, &(class, _))| class == YieldClass::Market)
        {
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

/// Minimum `pins.len() * bounds.len()` product before indexing pins even when `pins.len() <= 24`.
const PIN_INDEX_WORK_THRESHOLD: usize = 576;

const PIN_STATE_SHIFT: u32 = 30;
const PIN_STATE_PENDING: u32 = 1 << PIN_STATE_SHIFT;
const PIN_STATE_EMITTED: u32 = 2 << PIN_STATE_SHIFT;
const PIN_STATE_CONFLICT: u32 = 3 << PIN_STATE_SHIFT;
const PIN_STATE_MASK: u32 = 3 << PIN_STATE_SHIFT;

#[inline]
const fn pack_tagged_state(state: u32, tag6: u8, idx: u32) -> u32 {
    state | u32::from_le_bytes([0, 0, 0, tag6 & 0x3F]) | (idx & BUCKET_INDEX_MASK)
}

#[inline]
const fn unpack_tag6(slot: u32) -> u8 {
    let [_, _, _, top] = slot.to_le_bytes();
    top & 0x3F
}

/// Zero-SipHash single-buffer packed 4B-bucket `O(P)` index over `BoundCall::pins` preserving
/// exact linear conflict and deduplication semantics. Stays stack-allocated for `<= 64` pins.
struct PinIndex<'a> {
    pins: &'a [(Address, CodeIdentity)],
    buckets: SmallVec<[u32; 128]>,
    target_pinned: bool,
    target_pin: TargetPinKind,
    all_unique: bool,
}

impl<'a> PinIndex<'a> {
    fn build(pins: &'a [(Address, CodeIdentity)], target: Address) -> Self {
        let cap = open_bucket_cap(pins.len());
        let mut buckets: SmallVec<[u32; 128]> = SmallVec::new();
        buckets.resize(cap, 0);
        let mask = cap.saturating_sub(1);
        let mut target_pinned = false;
        let mut target_pin = TargetPinKind::NonManifest;
        let mut all_unique = true;

        for (idx, (address, pin)) in pins.iter().enumerate() {
            if eq_addr(*address, target) {
                target_pinned = true;
                if matches!(pin, CodeIdentity::Manifest { .. }) {
                    target_pin = TargetPinKind::Manifest;
                }
            }
            let Ok(idx_u32) = u32::try_from(idx) else {
                continue;
            };
            if cap == 0 || idx_u32 > BUCKET_INDEX_MASK {
                continue;
            }
            let (start, tag8) = hash_addr(*address);
            let tag6 = tag8 & 0x3F;
            let mut pos = start & mask;
            for _ in 0..cap {
                let slot = buckets.get(pos).copied().unwrap_or(0);
                if slot == 0 {
                    if let Some(bucket) = buckets.get_mut(pos) {
                        *bucket = pack_tagged_state(PIN_STATE_PENDING, tag6, idx_u32);
                    }
                    break;
                }
                if unpack_tag6(slot) == tag6
                    && let Some((held_addr, held_pin)) = pins.get(unpack_bucket_index(slot))
                    && eq_addr(*held_addr, *address)
                {
                    all_unique = false;
                    if (slot & PIN_STATE_MASK) != PIN_STATE_CONFLICT
                        && held_pin != pin
                        && let Some(bucket) = buckets.get_mut(pos)
                    {
                        *bucket = (slot & !PIN_STATE_MASK) | PIN_STATE_CONFLICT;
                    }
                    break;
                }
                pos = pos.saturating_add(1) & mask;
            }
        }
        Self {
            pins,
            buckets,
            target_pinned,
            target_pin,
            all_unique,
        }
    }

    const fn target_pinned(&self) -> bool {
        self.target_pinned
    }

    const fn target_pin_kind(&self) -> TargetPinKind {
        self.target_pin
    }

    const fn is_unique_and_clean(&self) -> bool {
        self.all_unique
    }

    #[inline]
    fn find_bucket(&self, address: Address) -> Option<usize> {
        let len = self.buckets.len();
        if len == 0 {
            return None;
        }
        let mask = len.saturating_sub(1);
        let (start, tag8) = hash_addr(address);
        let tag6 = tag8 & 0x3F;
        let mut pos = start & mask;
        for _ in 0..len {
            let slot = self.buckets.get(pos).copied().unwrap_or(0);
            if slot == 0 {
                return None;
            }
            if unpack_tag6(slot) == tag6
                && let Some((held_addr, _)) = self.pins.get(unpack_bucket_index(slot))
                && eq_addr(*held_addr, address)
            {
                return Some(pos);
            }
            pos = pos.saturating_add(1) & mask;
        }
        None
    }

    fn check_and_mark_declared(
        &mut self,
        address: Address,
        pin: &CodeIdentity,
    ) -> Result<EnforcementMode, Unenforceable> {
        let mode = EnforcementMode::SimulationGateOnly(SimOnlyReason::CodeIdentityOnEoa);
        let Some(pos) = self.find_bucket(address) else {
            return Ok(mode);
        };
        let slot = self.buckets.get(pos).copied().unwrap_or(0);
        let state = slot & PIN_STATE_MASK;
        let held_matches = self
            .pins
            .get(unpack_bucket_index(slot))
            .is_some_and(|(_, held)| held == pin);
        if state == PIN_STATE_CONFLICT || !held_matches {
            return Err(Unenforceable::IdentityConflict);
        }
        if state == PIN_STATE_PENDING
            && let Some(bucket) = self.buckets.get_mut(pos)
        {
            *bucket = (slot & !PIN_STATE_MASK) | PIN_STATE_EMITTED;
        }
        Ok(mode)
    }

    /// Verifies `pin` agrees with all pins for `address` and flips `Pending -> Emitted` in one
    /// probe, returning `true` if `address` was already emitted.
    fn check_and_mark_emitted(
        &mut self,
        address: Address,
        pin: &CodeIdentity,
    ) -> Result<bool, Unenforceable> {
        let Some(pos) = self.find_bucket(address) else {
            return Ok(false);
        };
        let slot = self.buckets.get(pos).copied().unwrap_or(0);
        let state = slot & PIN_STATE_MASK;
        let held_matches = self
            .pins
            .get(unpack_bucket_index(slot))
            .is_some_and(|(_, held)| held == pin);
        if state == PIN_STATE_CONFLICT || !held_matches {
            return Err(Unenforceable::IdentityConflict);
        }
        if state == PIN_STATE_EMITTED {
            return Ok(true);
        }
        if let Some(bucket) = self.buckets.get_mut(pos) {
            *bucket = (slot & !PIN_STATE_MASK) | PIN_STATE_EMITTED;
        }
        Ok(false)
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

    use super::{EoaStep, Pricing, StepAssignCtx, declares_identity, refuse};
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
        let mut oracle_ctx = StepAssignCtx::new(step.target_pin_kind());
        let mut bounds = Vec::new();
        for declared in &step.call.bounds {
            let mode = step
                .declared_mode_with_guard(declared, pricing, guard.as_deref_mut(), &mut oracle_ctx)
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
            step.code_identity_mode(*address, pin)
                .map_err(|reason| step.refuse_pin(*address, pin, reason))?;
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

/// Minimum tuple field count before building a `HashMap` for `O(1)` field-name lookups.
const TUPLE_FIELD_MAP_THRESHOLD: usize = 16;

#[derive(Clone, Copy)]
enum AbiNodeKind {
    Scalar(AbiScalar),
    Tuple {
        fields_start: usize,
        fields_len: usize,
        total_head: Option<usize>,
        buckets_start: usize,
        buckets_len: usize,
    },
    FixedArray {
        inner_idx: usize,
        len: u16,
    },
    Array {
        inner_idx: usize,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ChildLayout {
    Static,
    Dynamic,
}

#[derive(Clone, Copy)]
struct AbiNode {
    layout: ChildLayout,
    head_size: Option<usize>,
    kind: AbiNodeKind,
}

#[derive(Clone, Copy)]
struct TupleFieldEntry<'a> {
    name: Option<&'a str>,
    node_idx: usize,
    rel_head: Option<usize>,
}

/// Validated, precomputed flat ABI layout for a single `BoundCall`'s [`AbiShape`].
///
/// Built lazily once on the first `BoundSource::Arg` bound in a single `O(S)` bottom-up pass,
/// reducing multi-bound argument checks from `O(K * path_len * D * S)` to `O(S + K * path_len)`.
struct CompiledAbiShape<'a> {
    nodes: SmallVec<[AbiNode; 16]>,
    tuple_fields: SmallVec<[TupleFieldEntry<'a>; 16]>,
    tuple_field_buckets: Vec<u32>,
    root_idx: usize,
}

impl<'a> CompiledAbiShape<'a> {
    fn empty() -> Self {
        Self {
            nodes: SmallVec::new(),
            tuple_fields: SmallVec::new(),
            tuple_field_buckets: Vec::new(),
            root_idx: 0,
        }
    }

    fn compile_into(&mut self, root: &'a AbiShape) -> bool {
        if !matches!(root, AbiShape::Tuple(_)) {
            return false;
        }
        self.nodes.clear();
        self.tuple_fields.clear();
        self.tuple_field_buckets.clear();
        let Some(root_idx) = self.compile_node(root, 0) else {
            return false;
        };
        self.root_idx = root_idx;
        true
    }

    #[cfg(test)]
    fn compile(root: &'a AbiShape) -> Option<Self> {
        let mut compiled = Self::empty();
        compiled.compile_into(root).then_some(compiled)
    }

    fn compile_node(&mut self, shape: &'a AbiShape, depth: usize) -> Option<usize> {
        if depth > MAX_ABI_SHAPE_DEPTH {
            return None;
        }
        let next_depth = depth.saturating_add(1);
        let node = match shape {
            AbiShape::Scalar(scalar) => {
                let valid = match scalar {
                    AbiScalar::Bool | AbiScalar::Address | AbiScalar::Bytes | AbiScalar::String => {
                        true
                    }
                    AbiScalar::Uint(bits) | AbiScalar::Int(bits) => {
                        (8..=256).contains(bits) && bits.is_multiple_of(8)
                    }
                    AbiScalar::FixedBytes(bytes) => (1..=32).contains(bytes),
                };
                if !valid {
                    return None;
                }
                let layout = if matches!(scalar, AbiScalar::Bytes | AbiScalar::String) {
                    ChildLayout::Dynamic
                } else {
                    ChildLayout::Static
                };
                AbiNode {
                    layout,
                    head_size: Some(32),
                    kind: AbiNodeKind::Scalar(*scalar),
                }
            }
            AbiShape::Array(inner) => {
                let inner_idx = self.compile_node(inner, next_depth)?;
                AbiNode {
                    layout: ChildLayout::Dynamic,
                    head_size: Some(32),
                    kind: AbiNodeKind::Array { inner_idx },
                }
            }
            AbiShape::FixedArray(inner, len) => {
                let inner_idx = self.compile_node(inner, next_depth)?;
                let inner_node = *self.nodes.get(inner_idx)?;
                let layout = if *len > 0 && inner_node.layout == ChildLayout::Dynamic {
                    ChildLayout::Dynamic
                } else {
                    ChildLayout::Static
                };
                let head_size = if layout == ChildLayout::Dynamic {
                    Some(32)
                } else {
                    inner_node
                        .head_size
                        .and_then(|sz| sz.checked_mul(usize::from(*len)))
                };
                AbiNode {
                    layout,
                    head_size,
                    kind: AbiNodeKind::FixedArray {
                        inner_idx,
                        len: *len,
                    },
                }
            }
            AbiShape::Tuple(fields) => self.compile_tuple(fields, next_depth)?,
        };
        let idx = self.nodes.len();
        self.nodes.push(node);
        Some(idx)
    }

    fn compile_tuple(
        &mut self,
        fields: &'a [(Option<String>, AbiShape)],
        next_depth: usize,
    ) -> Option<AbiNode> {
        self.nodes.reserve(fields.len());
        let mut child_indices: SmallVec<[usize; 16]> = SmallVec::with_capacity(fields.len());
        for (_, field_shape) in fields {
            child_indices.push(self.compile_node(field_shape, next_depth)?);
        }
        let fields_start = self.tuple_fields.len();
        self.tuple_fields.reserve(fields.len());
        let mut layout = ChildLayout::Static;
        let mut running_head: Option<usize> = Some(0);
        let use_bucket_index =
            fields.len() > TUPLE_FIELD_MAP_THRESHOLD && fields.len() <= BUCKET_INDEX_MAX_USIZE;
        let buckets_start = self.tuple_field_buckets.len();
        let buckets_len = if use_bucket_index {
            let cap = open_bucket_cap(fields.len());
            self.tuple_field_buckets
                .resize(buckets_start.saturating_add(cap), 0);
            cap
        } else {
            0
        };
        let bucket_mask = buckets_len.saturating_sub(1);
        for (local_idx, ((field_name, _), child_idx)) in
            fields.iter().zip(child_indices).enumerate()
        {
            let child_node = *self.nodes.get(child_idx)?;
            if child_node.layout == ChildLayout::Dynamic {
                layout = ChildLayout::Dynamic;
            }
            let rel_head = running_head;
            running_head = running_head.and_then(|acc| acc.checked_add(child_node.head_size?));
            let name = field_name.as_deref();
            self.tuple_fields.push(TupleFieldEntry {
                name,
                node_idx: child_idx,
                rel_head,
            });
            if buckets_len > 0
                && let Some(name_str) = name
                && let Ok(local_u32) = u32::try_from(local_idx)
            {
                let (start, tag8) = hash_str(name_str);
                let tag6 = tag8 & 0x3F;
                let mut pos = start & bucket_mask;
                for _ in 0..buckets_len {
                    let b_idx = buckets_start.saturating_add(pos);
                    let slot = self.tuple_field_buckets.get(b_idx).copied().unwrap_or(0);
                    if slot == 0 {
                        if let Some(bucket) = self.tuple_field_buckets.get_mut(b_idx) {
                            *bucket = pack_tagged_state(PIN_STATE_PENDING, tag6, local_u32);
                        }
                        break;
                    }
                    if unpack_tag6(slot) == tag6
                        && self
                            .tuple_fields
                            .get(fields_start.saturating_add(unpack_bucket_index(slot)))
                            .is_some_and(|e| e.name == Some(name_str))
                    {
                        if let Some(bucket) = self.tuple_field_buckets.get_mut(b_idx) {
                            *bucket = (slot & !PIN_STATE_MASK) | PIN_STATE_CONFLICT;
                        }
                        break;
                    }
                    pos = pos.saturating_add(1) & bucket_mask;
                }
            }
        }
        let total_head = running_head;
        let head_size = if layout == ChildLayout::Dynamic {
            Some(32)
        } else {
            total_head
        };
        Some(AbiNode {
            layout,
            head_size,
            kind: AbiNodeKind::Tuple {
                fields_start,
                fields_len: fields.len(),
                total_head,
                buckets_start,
                buckets_len,
            },
        })
    }

    fn lookup_tuple_field(
        &self,
        fields: &[TupleFieldEntry<'_>],
        buckets_start: usize,
        buckets_len: usize,
        name: &str,
    ) -> Option<usize> {
        if buckets_len > 0 {
            let buckets_end = buckets_start.checked_add(buckets_len)?;
            let buckets = self.tuple_field_buckets.get(buckets_start..buckets_end)?;
            let mask = buckets_len.saturating_sub(1);
            let (start, tag8) = hash_str(name);
            let tag6 = tag8 & 0x3F;
            let mut pos = start & mask;
            for _ in 0..buckets_len {
                let slot = buckets.get(pos).copied().unwrap_or(0);
                if slot == 0 {
                    return None;
                }
                if unpack_tag6(slot) == tag6 {
                    let local_idx = unpack_bucket_index(slot);
                    if fields.get(local_idx).is_some_and(|e| e.name == Some(name)) {
                        return ((slot & PIN_STATE_MASK) == PIN_STATE_PENDING).then_some(local_idx);
                    }
                }
                pos = pos.saturating_add(1) & mask;
            }
            return None;
        }
        let mut matched = None;
        for (i, entry) in fields.iter().enumerate() {
            if entry.name == Some(name) {
                if matched.is_some() {
                    return None;
                }
                matched = Some(i);
            }
        }
        matched
    }

    fn step_container(
        &self,
        args: &[u8],
        node_idx: usize,
        body_start: usize,
        step: ArgStep<'_>,
    ) -> Option<(usize, usize)> {
        let node = *self.nodes.get(node_idx)?;
        match node.kind {
            AbiNodeKind::Tuple {
                fields_start,
                fields_len,
                total_head,
                buckets_start,
                buckets_len,
            } => {
                let total_head = total_head?;
                if body_start.checked_add(total_head)? > args.len() {
                    return None;
                }
                let fields_end = fields_start.checked_add(fields_len)?;
                let fields = self.tuple_fields.get(fields_start..fields_end)?;
                let idx = match step {
                    ArgStep::Field(name) => {
                        self.lookup_tuple_field(fields, buckets_start, buckets_len, name)?
                    }
                    ArgStep::Index(i) => {
                        let idx = usize::try_from(i).ok()?;
                        (idx < fields_len).then_some(idx)?
                    }
                };
                let entry = *fields.get(idx)?;
                let child_head = body_start.checked_add(entry.rel_head?)?;
                let child_node = *self.nodes.get(entry.node_idx)?;
                let next_body =
                    resolve_child_body_layout(args, body_start, child_head, child_node.layout)?;
                Some((entry.node_idx, next_body))
            }
            AbiNodeKind::FixedArray { inner_idx, len } => {
                let ArgStep::Index(i) = step else {
                    return None;
                };
                let idx = usize::try_from(i).ok()?;
                let count = usize::from(len);
                if idx >= count {
                    return None;
                }
                let inner_node = *self.nodes.get(inner_idx)?;
                let elem_head_sz = inner_node.head_size?;
                if body_start.checked_add(elem_head_sz.checked_mul(count)?)? > args.len() {
                    return None;
                }
                let child_head = body_start.checked_add(elem_head_sz.checked_mul(idx)?)?;
                let next_body =
                    resolve_child_body_layout(args, body_start, child_head, inner_node.layout)?;
                Some((inner_idx, next_body))
            }
            AbiNodeKind::Array { inner_idx } => {
                let ArgStep::Index(i) = step else {
                    return None;
                };
                let idx = usize::try_from(i).ok()?;
                let array_len = read_abi_usize(args, body_start)?;
                if idx >= array_len {
                    return None;
                }
                let elems_base = body_start.checked_add(32)?;
                let inner_node = *self.nodes.get(inner_idx)?;
                let elem_head_sz = inner_node.head_size?;
                if elems_base.checked_add(elem_head_sz.checked_mul(array_len)?)? > args.len() {
                    return None;
                }
                let child_head = elems_base.checked_add(elem_head_sz.checked_mul(idx)?)?;
                let next_body =
                    resolve_child_body_layout(args, elems_base, child_head, inner_node.layout)?;
                Some((inner_idx, next_body))
            }
            AbiNodeKind::Scalar(_) => None,
        }
    }

    fn matches_arg_at_path(&self, calldata: &[u8], path: &ArgPath, expected: ExpectedArg) -> bool {
        let Some(args) = calldata.get(4..) else {
            return false;
        };
        let mut cur_idx = self.root_idx;
        let mut body_start = 0_usize;
        let mut stepped = false;
        for step in path.steps() {
            let Some((next_idx, next_body)) = self.step_container(args, cur_idx, body_start, step)
            else {
                return false;
            };
            cur_idx = next_idx;
            body_start = next_body;
            stepped = true;
        }
        if !stepped {
            return false;
        }
        let Some(AbiNode {
            kind: AbiNodeKind::Scalar(scalar),
            ..
        }) = self.nodes.get(cur_idx).copied()
        else {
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
fn resolve_child_body_layout(
    args: &[u8],
    base: usize,
    child_head: usize,
    layout: ChildLayout,
) -> Option<usize> {
    match layout {
        ChildLayout::Dynamic => {
            let rel_off = read_abi_usize(args, child_head)?;
            let target = base.checked_add(rel_off)?;
            (target <= args.len()).then_some(target)
        }
        ChildLayout::Static => Some(child_head),
    }
}

#[cfg(test)]
/// Validates `shape` structurally (scalar bit/byte widths and nesting depth) — reference oracle.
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

#[cfg(test)]
/// Whether `shape` is dynamic under the Solidity ABI specification — reference oracle.
fn abi_is_dynamic(shape: &AbiShape) -> bool {
    match shape {
        AbiShape::Scalar(AbiScalar::Bytes | AbiScalar::String) | AbiShape::Array(_) => true,
        AbiShape::Scalar(_) => false,
        AbiShape::FixedArray(inner, len) => *len > 0 && abi_is_dynamic(inner),
        AbiShape::Tuple(fields) => fields.iter().any(|(_, field)| abi_is_dynamic(field)),
    }
}

#[cfg(test)]
/// Byte size of `shape`'s head slot — reference oracle.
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

#[cfg(test)]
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
            let next_body = resolve_child_body_layout(
                args,
                body_start,
                child_head,
                if abi_is_dynamic(child_shape) {
                    ChildLayout::Dynamic
                } else {
                    ChildLayout::Static
                },
            )?;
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
            let next_body = resolve_child_body_layout(
                args,
                body_start,
                child_head,
                if abi_is_dynamic(inner) {
                    ChildLayout::Dynamic
                } else {
                    ChildLayout::Static
                },
            )?;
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
            let next_body = resolve_child_body_layout(
                args,
                elems_base,
                child_head,
                if abi_is_dynamic(inner) {
                    ChildLayout::Dynamic
                } else {
                    ChildLayout::Static
                },
            )?;
            Some((inner.as_ref(), next_body))
        }
        AbiShape::Scalar(_) => None,
    }
}

#[cfg(test)]
fn abi_head_size_tuple(fields: &[(Option<String>, AbiShape)]) -> Option<usize> {
    let mut total = 0_usize;
    for (_, field) in fields {
        total = total.checked_add(abi_head_size(field)?)?;
    }
    Some(total)
}

#[cfg(test)]
/// Reference recursive ABI path matcher for differential parity tests against [`CompiledAbiShape`].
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
    use std::collections::HashMap;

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

    const fn test_addr(tag: u8, id: u16) -> Address {
        let [hi, lo] = id.to_be_bytes();
        Address::new([
            tag, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, hi, lo,
        ])
    }

    fn mk_call(
        index: u16,
        target: Address,
        bounds: Vec<DeclaredBound>,
        approval: Option<ApprovalSpec>,
    ) -> BoundCall {
        BoundCall {
            index,
            chain: Chain::Base,
            intent: hpm_execution_ir::model::IntentIndex(u32::from(index)),
            target,
            value: U256::ZERO,
            calldata: alloy_primitives::Bytes::new(),
            bounds,
            pins: vec![(
                target,
                CodeIdentity::Observed(alloy_primitives::B256::repeat_byte(0x0b)),
            )],
            approval,
            verify: Vec::new(),
        }
    }

    const fn mk_approval(
        token: Address,
        spender: Address,
        standard: hpm_execution_ir::model::TokenStandard,
        amount: U256,
    ) -> ApprovalSpec {
        ApprovalSpec {
            token,
            spender,
            standard,
            amount,
        }
    }

    fn dense_test_classes() -> YieldClassMap {
        let mut classes = YieldClassMap::default();
        let populated_calls: Vec<u16> = (0u16..120)
            .filter(|i| i.checked_rem(3) != Some(1))
            .chain([u16::MAX.saturating_sub(1), u16::MAX])
            .collect();
        for idx in populated_calls {
            let chain_idx = usize::from(idx).checked_rem(Chain::ALL.len()).unwrap_or(0);
            let chain = Chain::ALL.get(chain_idx).copied().expect("chain");
            classes.by_call.insert(
                (idx, AssetId::native(chain)),
                (YieldClass::Discovered, RateKind::Variable),
            );
            classes.by_call.insert(
                (idx, AssetId::erc20(chain, test_addr(0x11, idx))),
                (YieldClass::Market, RateKind::Variable),
            );
            classes.by_call.insert(
                (idx, AssetId::erc20(chain, test_addr(0x22, idx))),
                (YieldClass::ProtocolRate, RateKind::Fixed),
            );
        }
        classes
    }

    #[test]
    fn yields_for_call_matches_full_scan_on_dense_and_boundary_windows() {
        for chain in Chain::ALL {
            assert!(
                MIN_ASSET_ID <= AssetId::native(chain),
                "MIN_ASSET_ID must be <= native asset for {chain:?}"
            );
            assert!(
                MIN_ASSET_ID <= AssetId::erc20(chain, Address::ZERO),
                "MIN_ASSET_ID must be <= zero ERC-20 asset for {chain:?}"
            );
            assert!(
                MIN_ASSET_ID <= AssetId::erc20(chain, Address::repeat_byte(0xff)),
                "MIN_ASSET_ID must be <= max ERC-20 asset for {chain:?}"
            );
        }

        let empty = YieldClassMap::default();
        for idx in [0u16, 1, 42, u16::MAX.saturating_sub(1), u16::MAX] {
            assert_eq!(
                yields_for_call(&empty, idx).count(),
                0,
                "empty YieldClassMap must yield nothing for call {idx}"
            );
        }

        let classes = dense_test_classes();
        for idx in (0u16..125).chain([
            u16::MAX.saturating_sub(2),
            u16::MAX.saturating_sub(1),
            u16::MAX,
        ]) {
            let range_items: Vec<_> = yields_for_call(&classes, idx).collect();
            let scan_items: Vec<_> = classes
                .by_call
                .iter()
                .filter(|&(&(k, _), _)| k == idx)
                .collect();
            assert_eq!(
                range_items, scan_items,
                "yields_for_call diverged from full scan at call {idx}"
            );
        }
    }

    fn require_minimums_oracle(
        classes: &YieldClassMap,
        idx: u16,
        bounds: &[StepBound],
    ) -> Result<(), RoundLoweringError> {
        classes
            .by_call
            .iter()
            .filter(|&(&(k, _), _)| k == idx)
            .find(|&(&(_, asset), &(class, _))| !bounds_yield(bounds, asset, class))
            .map_or(Ok(()), |(&(_, asset), &(class, _))| {
                Err(refuse(
                    idx,
                    BoundKind::MinReceived {
                        asset,
                        amount: U256::ZERO,
                        class,
                    },
                    Unenforceable::MissingMinimum,
                ))
            })
    }

    #[test]
    fn require_minimums_matches_full_scan_on_edge_windows() {
        let classes = dense_test_classes();
        let holder = test_addr(0xaa, 1);
        let router = test_addr(0xcc, 1);
        for &idx in &[0u16, 1, 2, 119, u16::MAX.saturating_sub(1), u16::MAX] {
            let call = mk_call(idx, router, Vec::new(), None);
            let step = EoaStep {
                holder,
                call: &call,
                abi_shape: None,
                classes: &classes,
                round_deadline: 1_800_000_000,
            };
            assert_eq!(
                step.require_minimums(&[]),
                require_minimums_oracle(&classes, idx, &[]),
                "require_minimums(empty) mismatch at call {idx}"
            );

            let chain_idx = usize::from(idx).checked_rem(Chain::ALL.len()).unwrap_or(0);
            let chain = Chain::ALL.get(chain_idx).copied().expect("chain");
            let market_only = vec![StepBound {
                bound: BoundKind::MinReceived {
                    asset: AssetId::erc20(chain, test_addr(0x11, idx)),
                    amount: U256::from(10u64),
                    class: YieldClass::Market,
                },
                mode: EnforcementMode::NativeCheck {
                    call: idx,
                    command: 0,
                },
            }];
            assert_eq!(
                step.require_minimums(&market_only),
                require_minimums_oracle(&classes, idx, &market_only),
                "require_minimums(partial) mismatch at call {idx}"
            );

            let mut full_bounds = market_only;
            full_bounds.push(StepBound {
                bound: BoundKind::MaxSpent {
                    asset: AssetId::erc20(chain, test_addr(0x22, idx)),
                    amount: U256::from(5u64),
                },
                mode: EnforcementMode::SimulationGateOnly(SimOnlyReason::ProtocolRateOnEoa),
            });
            assert_eq!(
                step.require_minimums(&full_bounds),
                Ok(()),
                "require_minimums(full) must succeed at call {idx}"
            );
        }
    }

    const fn allowance_bound(token: Address, amount: U256, approval_call: u16) -> StepBound {
        StepBound {
            bound: BoundKind::MaxSpent {
                asset: AssetId::erc20(Chain::Base, token),
                amount,
            },
            mode: EnforcementMode::Allowance { approval_call },
        }
    }

    fn assert_allowance_cap_parity(label: &str, calls: &[BoundCall], assigned: &[Vec<StepBound>]) {
        assert_eq!(
            verify_allowance_caps_indexed(calls, assigned),
            verify_allowance_caps_direct(calls, assigned),
            "verify_allowance_caps mismatch on `{label}`"
        );
    }

    fn assert_tail_allowance_parity(label: &str, calls: &[BoundCall], tail_bound: StepBound) {
        let mut assigned = vec![Vec::new(); calls.len()];
        if let Some(last) = assigned.last_mut() {
            last.push(tail_bound);
        }
        assert_allowance_cap_parity(label, calls, &assigned);
    }

    #[test]
    fn verify_allowance_caps_indexed_matches_direct_edge_cases() {
        use hpm_execution_ir::model::TokenStandard;

        let (t1, t2) = (test_addr(0x10, 1), test_addr(0x10, 2));
        let (s1, s2) = (test_addr(0x20, 1), test_addr(0x20, 2));
        let appr = |idx, tok, sp, std, amt| {
            mk_call(idx, tok, Vec::new(), Some(mk_approval(tok, sp, std, amt)))
        };
        let noop = |idx, target| mk_call(idx, target, Vec::new(), None);
        let u = U256::from;

        assert_tail_allowance_parity(
            "reset_to_zero_valid",
            &[
                appr(0, t1, s1, TokenStandard::Erc20, U256::ZERO),
                appr(1, t1, s1, TokenStandard::Erc20, u(500u64)),
                noop(2, s1),
            ],
            allowance_bound(t1, u(500u64), 1),
        );
        assert_tail_allowance_parity(
            "interleaved_non_approval_touch_on_token",
            &[
                appr(0, t1, s1, TokenStandard::Erc20, u(100u64)),
                noop(1, t1),
                noop(2, s1),
            ],
            allowance_bound(t1, u(100u64), 0),
        );
        assert_tail_allowance_parity(
            "interleaved_other_spender_approval_allowed",
            &[
                appr(0, t1, s1, TokenStandard::Erc20, u(100u64)),
                appr(1, t1, s2, TokenStandard::Erc20, u(200u64)),
                noop(2, s1),
            ],
            allowance_bound(t1, u(100u64), 0),
        );
        assert_tail_allowance_parity(
            "erc721_overwrites_erc20_approval",
            &[
                appr(0, t1, s1, TokenStandard::Erc20, u(100u64)),
                appr(1, t1, s1, TokenStandard::Erc721, u(7u64)),
                noop(2, s1),
            ],
            allowance_bound(t1, u(100u64), 0),
        );
        assert_tail_allowance_parity(
            "non_approval_touch_before_reapproval_is_cleared",
            &[
                appr(0, t1, s1, TokenStandard::Erc20, u(50u64)),
                noop(1, t1),
                appr(2, t1, s1, TokenStandard::Erc20, u(100u64)),
                noop(3, s1),
            ],
            allowance_bound(t1, u(100u64), 2),
        );
        assert_tail_allowance_parity(
            "unlimited_approval_vacuous_precedes_touch_check",
            &[
                appr(0, t1, s1, TokenStandard::Erc20, U256::MAX),
                noop(1, t1),
                noop(2, s1),
            ],
            allowance_bound(t1, u(100u64), 0),
        );
        assert_tail_allowance_parity(
            "native_asset_source_mismatch",
            &[noop(0, s1)],
            StepBound {
                bound: BoundKind::MaxSpent {
                    asset: AssetId::native(Chain::Base),
                    amount: u(10u64),
                },
                mode: EnforcementMode::Allowance { approval_call: 0 },
            },
        );
        assert_allowance_cap_parity(
            "exceeds_bound_with_multiple_tokens",
            &[
                appr(0, t1, s1, TokenStandard::Erc20, u(200u64)),
                appr(1, t2, s2, TokenStandard::Erc20, u(300u64)),
                noop(2, s2),
                noop(3, s1),
            ],
            &[
                Vec::new(),
                Vec::new(),
                vec![allowance_bound(t2, u(300u64), 1)],
                vec![allowance_bound(t1, u(150u64), 0)],
            ],
        );
    }

    #[test]
    fn verify_allowance_caps_indexed_matches_direct_fuzz() {
        use hpm_execution_ir::model::TokenStandard;

        let tokens = [
            test_addr(0x10, 1),
            test_addr(0x10, 2),
            test_addr(0x10, 3),
            test_addr(0x10, 4),
        ];
        let spenders = [test_addr(0x20, 1), test_addr(0x20, 2), test_addr(0x20, 3)];
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let next_u64 = |s: &mut u64| -> u64 {
            *s = s.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            *s
        };

        for case_id in 0u32..200 {
            let len = usize::try_from(next_u64(&mut seed).checked_rem(72).unwrap_or(0))
                .expect("len fits usize");
            let mut calls = Vec::with_capacity(len);
            let mut assigned = Vec::with_capacity(len);
            let mut latest_ok: HashMap<(Address, Address), u16> = HashMap::new();

            for pos in 0..len {
                let idx = u16::try_from(pos).expect("pos fits u16");
                let r = next_u64(&mut seed);
                let kind = r.checked_rem(6).unwrap_or(0);
                let tok_idx =
                    usize::try_from(r.wrapping_shr(8).checked_rem(4).unwrap_or(0)).expect("idx");
                let sp_idx =
                    usize::try_from(r.wrapping_shr(12).checked_rem(3).unwrap_or(0)).expect("idx");
                let tok = tokens.get(tok_idx).copied().expect("tok");
                let sp = spenders.get(sp_idx).copied().expect("sp");

                if kind <= 1 {
                    let std = if r.wrapping_shr(16).checked_rem(10) == Some(0) {
                        TokenStandard::Erc721
                    } else {
                        TokenStandard::Erc20
                    };
                    let amt = match r.wrapping_shr(20).checked_rem(12).unwrap_or(0) {
                        0 => U256::ZERO,
                        1 => U256::MAX,
                        k => U256::from(k.saturating_mul(50)),
                    };
                    calls.push(mk_call(
                        idx,
                        tok,
                        Vec::new(),
                        Some(mk_approval(tok, sp, std, amt)),
                    ));
                    assigned.push(Vec::new());
                    latest_ok.insert((tok, sp), idx);
                } else if kind == 2 {
                    calls.push(mk_call(idx, tok, Vec::new(), None));
                    assigned.push(Vec::new());
                } else {
                    let bound_len = u64::try_from(len.max(1)).expect("len");
                    let approval_call = if r.wrapping_shr(24).checked_rem(5) == Some(0) {
                        u16::try_from(r.wrapping_shr(28).checked_rem(bound_len).unwrap_or(0))
                            .expect("u16")
                    } else {
                        latest_ok.get(&(tok, sp)).copied().unwrap_or(0)
                    };
                    let max_amt = U256::from(
                        r.wrapping_shr(32)
                            .checked_rem(12)
                            .unwrap_or(0)
                            .saturating_mul(50),
                    );
                    calls.push(mk_call(idx, sp, Vec::new(), None));
                    assigned.push(vec![allowance_bound(tok, max_amt, approval_call)]);
                }
            }

            assert_eq!(
                verify_allowance_caps_indexed(&calls, &assigned),
                verify_allowance_caps_direct(&calls, &assigned),
                "verify_allowance_caps fuzz mismatch on case {case_id} (len={len})"
            );
        }
    }

    const fn max_spent_decl(call: u16, token: Address, amount: U256) -> DeclaredBound {
        DeclaredBound {
            call,
            kind: BoundKind::MaxSpent {
                asset: AssetId::erc20(Chain::Base, token),
                amount,
            },
            by: BoundSource::None,
        }
    }

    fn assert_exact_approval_parity(label: &str, calls: &[BoundCall]) {
        assert_eq!(
            verify_exact_approvals_indexed(calls),
            verify_exact_approvals_direct(calls),
            "verify_exact_approvals mismatch on `{label}`"
        );
    }

    #[test]
    fn verify_exact_approvals_indexed_matches_direct_edge_cases() {
        use hpm_execution_ir::model::TokenStandard;

        let (t1, t2) = (test_addr(0x10, 1), test_addr(0x10, 2));
        let (s1, s2) = (test_addr(0x20, 1), test_addr(0x20, 2));
        let appr = |idx, tok, sp, std, amt| {
            mk_call(idx, tok, Vec::new(), Some(mk_approval(tok, sp, std, amt)))
        };

        assert_exact_approval_parity(
            "earlier_duplicate_bound_wins_over_later_vacuous_approval",
            &[
                appr(0, t1, s1, TokenStandard::Erc20, U256::from(100u64)),
                appr(1, t2, s2, TokenStandard::Erc20, U256::MAX),
                mk_call(
                    2,
                    s1,
                    vec![
                        max_spent_decl(2, t1, U256::from(60u64)),
                        max_spent_decl(2, t1, U256::from(40u64)),
                    ],
                    None,
                ),
            ],
        );
        assert_exact_approval_parity(
            "earlier_exceeds_bound_wins_over_later_vacuous_approval",
            &[
                appr(0, t1, s1, TokenStandard::Erc20, U256::from(100u64)),
                appr(1, t2, s2, TokenStandard::Erc20, U256::MAX),
                mk_call(2, s1, vec![max_spent_decl(2, t1, U256::from(50u64))], None),
            ],
        );
        assert_exact_approval_parity(
            "reset_to_zero_passes_and_splits_window",
            &[
                appr(0, t1, s1, TokenStandard::Erc20, U256::from(100u64)),
                mk_call(1, s1, vec![max_spent_decl(1, t1, U256::from(100u64))], None),
                appr(2, t1, s1, TokenStandard::Erc20, U256::ZERO),
                mk_call(3, s1, Vec::new(), None),
            ],
        );
        assert_exact_approval_parity(
            "reset_to_zero_still_detects_duplicate_bound_in_its_window",
            &[
                appr(0, t1, s1, TokenStandard::Erc20, U256::ZERO),
                mk_call(
                    1,
                    s1,
                    vec![
                        max_spent_decl(1, t1, U256::from(1u64)),
                        max_spent_decl(1, t1, U256::from(2u64)),
                    ],
                    None,
                ),
            ],
        );
        assert_exact_approval_parity(
            "erc721_closes_preceding_erc20_window",
            &[
                appr(0, t1, s1, TokenStandard::Erc20, U256::from(100u64)),
                appr(1, t1, s1, TokenStandard::Erc721, U256::from(9u64)),
                mk_call(2, s1, vec![max_spent_decl(2, t1, U256::from(100u64))], None),
            ],
        );
        assert_exact_approval_parity(
            "u256_overflow_fails_closed_before_later_duplicate",
            &[
                appr(0, t1, s1, TokenStandard::Erc20, U256::from(10u64)),
                mk_call(
                    1,
                    s1,
                    vec![max_spent_decl(
                        1,
                        t1,
                        U256::MAX.saturating_sub(U256::from(5u64)),
                    )],
                    None,
                ),
                mk_call(
                    2,
                    s1,
                    vec![
                        max_spent_decl(2, t1, U256::from(10u64)),
                        max_spent_decl(2, t1, U256::from(1u64)),
                    ],
                    None,
                ),
            ],
        );
    }

    #[test]
    fn verify_exact_approvals_indexed_matches_direct_fuzz() {
        use hpm_execution_ir::model::TokenStandard;

        let tokens = [test_addr(0x10, 1), test_addr(0x10, 2), test_addr(0x10, 3)];
        let spenders = [test_addr(0x20, 1), test_addr(0x20, 2), test_addr(0x20, 3)];
        let mut seed = 0xd1b5_4a32_d192_ed03_u64;
        let next_u64 = |s: &mut u64| -> u64 {
            *s = s.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            *s
        };

        for case_id in 0u32..250 {
            let len = usize::try_from(next_u64(&mut seed).checked_rem(80).unwrap_or(0))
                .expect("len fits usize");
            let mut calls = Vec::with_capacity(len);
            for pos in 0..len {
                let idx = u16::try_from(pos).expect("pos fits u16");
                let r = next_u64(&mut seed);
                let kind = r.checked_rem(5).unwrap_or(0);
                let sp_idx =
                    usize::try_from(r.wrapping_shr(12).checked_rem(3).unwrap_or(0)).expect("idx");
                let sp = spenders.get(sp_idx).copied().expect("sp");

                if kind <= 1 {
                    let tok_idx = usize::try_from(r.wrapping_shr(8).checked_rem(3).unwrap_or(0))
                        .expect("idx");
                    let tok = tokens.get(tok_idx).copied().expect("tok");
                    let std = if r.wrapping_shr(16).checked_rem(8) == Some(0) {
                        TokenStandard::Erc721
                    } else {
                        TokenStandard::Erc20
                    };
                    let amt = match r.wrapping_shr(20).checked_rem(10).unwrap_or(0) {
                        0 => U256::ZERO,
                        1 => U256::MAX,
                        k => U256::from(k.saturating_mul(25)),
                    };
                    calls.push(mk_call(
                        idx,
                        tok,
                        Vec::new(),
                        Some(mk_approval(tok, sp, std, amt)),
                    ));
                } else {
                    let n_bounds = usize::try_from(r.wrapping_shr(16).checked_rem(3).unwrap_or(0))
                        .expect("nb");
                    let mut bounds = Vec::with_capacity(n_bounds);
                    for _ in 0..n_bounds {
                        let rb = next_u64(&mut seed);
                        let tok_idx = usize::try_from(rb.checked_rem(3).unwrap_or(0)).expect("idx");
                        let tok = tokens.get(tok_idx).copied().expect("tok");
                        let amt = match rb.wrapping_shr(8).checked_rem(12).unwrap_or(0) {
                            0 => U256::MAX.saturating_sub(U256::from(10u64)),
                            k => U256::from(k.saturating_mul(20)),
                        };
                        bounds.push(max_spent_decl(idx, tok, amt));
                    }
                    calls.push(mk_call(idx, sp, bounds, None));
                }
            }

            assert_eq!(
                verify_exact_approvals_indexed(&calls),
                verify_exact_approvals_direct(&calls),
                "verify_exact_approvals fuzz mismatch on case {case_id} (len={len})"
            );
        }
    }

    #[test]
    fn compiled_abi_shape_matches_recursive_oracle_wide_tuple_and_duplicates() {
        use hpm_execution_ir::model::ArgPath;

        fn push_u256(buf: &mut Vec<u8>, v: U256) {
            buf.extend_from_slice(&v.to_be_bytes::<32>());
        }
        fn push_addr(buf: &mut Vec<u8>, a: Address) {
            buf.extend_from_slice(&[0u8; 12]);
            buf.extend_from_slice(a.as_slice());
        }

        let assert_abi_parity = |shape: &AbiShape,
                                 calldata: &[u8],
                                 path: &ArgPath,
                                 expected: ExpectedArg,
                                 tag: &str| {
            let oracle = matches_arg_at_path(calldata, shape, path, expected);
            let compiled_res = CompiledAbiShape::compile(shape)
                .is_some_and(|c| c.matches_arg_at_path(calldata, path, expected));
            assert_eq!(compiled_res, oracle, "ABI parity mismatch on {tag}");
        };

        let mut fields = Vec::new();
        let mut calldata = vec![0xaa, 0xbb, 0xcc, 0xdd];
        for i in 0u64..22 {
            let name = match i {
                3 | 17 => Some(String::from("dup")),
                9 => None,
                _ => Some(format!("f{i}")),
            };
            if i == 19 {
                fields.push((name, AbiShape::Scalar(AbiScalar::Address)));
                push_addr(&mut calldata, test_addr(0x77, 19));
            } else {
                fields.push((name, AbiShape::Scalar(AbiScalar::Uint(128))));
                push_u256(&mut calldata, U256::from(i.saturating_add(100)));
            }
        }
        let wide_shape = AbiShape::Tuple(fields.clone());
        for (path, expected, tag) in [
            ("f0", ExpectedArg::Uint(U256::from(100u64)), "wide_f0"),
            ("f21", ExpectedArg::Uint(U256::from(121u64)), "wide_f21"),
            (
                "f19",
                ExpectedArg::Address(test_addr(0x77, 19)),
                "wide_addr",
            ),
            ("dup", ExpectedArg::Uint(U256::from(103u64)), "wide_dup_rej"),
        ] {
            assert_abi_parity(
                &wide_shape,
                &calldata,
                &ArgPath::new(path).expect("path"),
                expected,
                tag,
            );
        }
        // Nested wide tuple also exercises `ArgStep::Index` on duplicate and anonymous fields.
        let nested_wide = AbiShape::Tuple(vec![(Some(String::from("params")), wide_shape)]);
        for (path, expected, tag) in [
            ("params.f0", ExpectedArg::Uint(U256::from(100u64)), "n_f0"),
            ("params.f21", ExpectedArg::Uint(U256::from(121u64)), "n_f21"),
            ("params.dup", ExpectedArg::Uint(U256::from(103u64)), "n_dup"),
            ("params[3]", ExpectedArg::Uint(U256::from(103u64)), "n_idx3"),
            ("params[9]", ExpectedArg::Uint(U256::from(109u64)), "n_idx9"),
            (
                "params[19]",
                ExpectedArg::Address(test_addr(0x77, 19)),
                "n_idx19",
            ),
            (
                "params[22]",
                ExpectedArg::Uint(U256::from(0u64)),
                "n_idx_oob",
            ),
        ] {
            assert_abi_parity(
                &nested_wide,
                &calldata,
                &ArgPath::new(path).expect("path"),
                expected,
                tag,
            );
        }
    }

    #[test]
    fn compiled_abi_shape_matches_recursive_oracle_overflow_depth_and_lazy_validation() {
        use hpm_execution_ir::model::ArgPath;

        fn push_u256(buf: &mut Vec<u8>, v: U256) {
            buf.extend_from_slice(&v.to_be_bytes::<32>());
        }

        let assert_abi_parity = |shape: &AbiShape,
                                 calldata: &[u8],
                                 path: &ArgPath,
                                 expected: ExpectedArg,
                                 tag: &str| {
            let oracle = matches_arg_at_path(calldata, shape, path, expected);
            let compiled_res = CompiledAbiShape::compile(shape)
                .is_some_and(|c| c.matches_arg_at_path(calldata, path, expected));
            assert_eq!(compiled_res, oracle, "ABI parity mismatch on {tag}");
        };

        let mut huge = AbiShape::Scalar(AbiScalar::Uint(256));
        for _ in 0..5 {
            huge = AbiShape::FixedArray(Box::new(huge), u16::MAX);
        }
        let overflow_sibling_shape = AbiShape::Tuple(vec![
            (
                Some(String::from("ok")),
                AbiShape::Scalar(AbiScalar::Uint(256)),
            ),
            (
                Some(String::from("bad_dyn")),
                AbiShape::Array(Box::new(huge)),
            ),
        ]);
        let mut cd_ov = vec![1, 2, 3, 4];
        push_u256(&mut cd_ov, U256::from(42u64));
        push_u256(&mut cd_ov, U256::from(64u64));
        push_u256(&mut cd_ov, U256::from(1u64));
        assert_abi_parity(
            &overflow_sibling_shape,
            &cd_ov,
            &ArgPath::new("ok").expect("path"),
            ExpectedArg::Uint(U256::from(42u64)),
            "overflow_unvisited_dynamic_sibling_ok",
        );
        assert_abi_parity(
            &overflow_sibling_shape,
            &cd_ov,
            &ArgPath::new("bad_dyn[0]").expect("path"),
            ExpectedArg::Uint(U256::from(0u64)),
            "overflow_visited_dynamic_branch_rejected",
        );

        let zero_fa_shape = AbiShape::Tuple(vec![
            (
                Some(String::from("empty")),
                AbiShape::FixedArray(Box::new(AbiShape::Scalar(AbiScalar::Bytes)), 0),
            ),
            (
                Some(String::from("val")),
                AbiShape::Scalar(AbiScalar::Uint(64)),
            ),
        ]);
        let mut cd_zfa = vec![0, 0, 0, 1];
        push_u256(&mut cd_zfa, U256::from(999u64));
        assert_abi_parity(
            &zero_fa_shape,
            &cd_zfa,
            &ArgPath::new("val").expect("path"),
            ExpectedArg::Uint(U256::from(999u64)),
            "zero_len_dynamic_fixed_array_head_0",
        );
    }

    #[test]
    fn compiled_abi_shape_depth_limits_and_lazy_validation() {
        use alloy_primitives::Bytes as AlloyBytes;
        use hpm_execution_ir::model::IntentIndex;

        let mut d32 = AbiShape::Scalar(AbiScalar::Uint(256));
        for _ in 0..32 {
            d32 = AbiShape::Tuple(vec![(Some(String::from("x")), d32)]);
        }
        let d33 = AbiShape::Tuple(vec![(Some(String::from("x")), d32.clone())]);
        let bad_scalar = AbiShape::Tuple(vec![(
            Some(String::from("x")),
            AbiShape::Scalar(AbiScalar::Uint(7)),
        )]);
        assert!(CompiledAbiShape::compile(&d32).is_some());
        assert!(CompiledAbiShape::compile(&d33).is_none());
        assert!(CompiledAbiShape::compile(&bad_scalar).is_none());

        let target = test_addr(0x55, 1);
        let call = BoundCall {
            index: 0,
            intent: IntentIndex(0),
            chain: Chain::Base,
            target,
            value: U256::ZERO,
            calldata: AlloyBytes::new(),
            pins: vec![(
                target,
                CodeIdentity::Manifest {
                    id: String::from("target"),
                    codehash: alloy_primitives::B256::repeat_byte(0x11),
                    proxy: None,
                },
            )],
            bounds: Vec::new(),
            approval: None,
            verify: Vec::new(),
        };
        let classes = YieldClassMap::default();
        let step = EoaStep {
            holder: test_addr(0x55, 9),
            call: &call,
            abi_shape: Some(&bad_scalar),
            classes: &classes,
            round_deadline: 1_700_000_000,
        };
        assert!(
            step.assign(None).is_ok(),
            "malformed abi_shape must remain lazily unvalidated when zero Arg bounds exist"
        );
    }

    #[test]
    fn require_minimums_and_hoisted_manifest_pin_match_linear_oracle() {
        use alloy_primitives::{B256, Bytes as AlloyBytes};
        use hpm_execution_ir::model::{CodeIdentity, IntentIndex, RateKind};

        let target = test_addr(0x88, 1);
        let holder = test_addr(0x88, 2);
        let manifest_pin = CodeIdentity::Manifest {
            id: String::from("vault"),
            codehash: B256::repeat_byte(0x22),
            proxy: None,
        };
        let hash_pin = CodeIdentity::Observed(B256::repeat_byte(0x33));

        // 24 pins x 32 bounds triggers widened `PIN_INDEX_WORK_THRESHOLD` (768 > 576) AND
        // `require_minimums` HashMap coverage (> 16 non-pin bounds, >= 2 non-discovered yields).
        for missing_idx in [None, Some(0usize), Some(15), Some(31)] {
            let mut pins = Vec::with_capacity(24);
            for p in 0u16..23 {
                pins.push((test_addr(0x90, p), hash_pin.clone()));
            }
            pins.push((target, manifest_pin.clone()));

            let mut classes = YieldClassMap::default();
            let mut bounds = Vec::new();
            for i in 0usize..32 {
                let asset = AssetId::erc20(
                    Chain::Base,
                    test_addr(0x91, u16::try_from(i).expect("fits u16")),
                );
                let class = if i % 4 == 0 {
                    YieldClass::Discovered
                } else {
                    YieldClass::ProtocolRate
                };
                classes.by_call.insert((0, asset), (class, RateKind::Fixed));
                if missing_idx != Some(i) {
                    bounds.push(DeclaredBound {
                        call: 0,
                        kind: BoundKind::MinReceived {
                            asset,
                            amount: U256::from(10u64),
                            class,
                        },
                        by: BoundSource::None,
                    });
                }
            }
            let call = BoundCall {
                index: 0,
                intent: IntentIndex(0),
                chain: Chain::Base,
                target,
                value: U256::ZERO,
                calldata: AlloyBytes::new(),
                pins,
                bounds,
                approval: None,
                verify: Vec::new(),
            };
            let step = EoaStep {
                holder,
                call: &call,
                abi_shape: None,
                classes: &classes,
                round_deadline: 1_700_000_000,
            };
            let actual = step.assign(None);
            let expected_missing = missing_idx.filter(|&i| i % 4 != 0).map(|i| {
                AssetId::erc20(
                    Chain::Base,
                    test_addr(0x91, u16::try_from(i).expect("fits u16")),
                )
            });
            match expected_missing {
                None => assert!(
                    actual.is_ok(),
                    "all yields covered (missing={missing_idx:?})"
                ),
                Some(missing_asset) => assert_eq!(
                    actual,
                    Err(refuse(
                        0,
                        BoundKind::MinReceived {
                            asset: missing_asset,
                            amount: U256::ZERO,
                            class: YieldClass::ProtocolRate,
                        },
                        Unenforceable::MissingMinimum,
                    ))
                ),
            }
        }
    }

    #[test]
    fn pin_index_heap_spill_duplicates_and_conflicts_parity() {
        use alloy_primitives::{B256, Bytes as AlloyBytes};
        use hpm_execution_ir::model::IntentIndex;

        let holder = test_addr(0x70, 1);
        let target = test_addr(0x71, 0);
        let classes = YieldClassMap::default();
        let pin_a = CodeIdentity::Observed(B256::repeat_byte(0xaa));
        let pin_b = CodeIdentity::Observed(B256::repeat_byte(0xbb));

        // 1. 96 unique pins (crosses <= 64 inline SmallVec stack threshold -> heap spill + unique fast path).
        let unique_pins: Vec<(Address, CodeIdentity)> = (0u16..96)
            .map(|i| (test_addr(0x71, i), pin_a.clone()))
            .collect();
        let call_unique = BoundCall {
            index: 0,
            intent: IntentIndex(0),
            chain: Chain::Base,
            target,
            value: U256::ZERO,
            calldata: AlloyBytes::new(),
            pins: unique_pins.clone(),
            bounds: Vec::new(),
            approval: None,
            verify: Vec::new(),
        };
        let out_unique = assign_eoa(holder, &call_unique, None, &classes, 1_700_000_000)
            .expect("96 unique pins");
        assert_eq!(out_unique.len(), 97); // 1 engine deadline + 96 pins

        // 2. Duplicate pin + declared CodeIdentity (disables unique fast path, deduplicates).
        let mut dup_pins = unique_pins.clone();
        dup_pins.push((test_addr(0x71, 42), pin_a.clone()));
        let call_dup = BoundCall {
            bounds: vec![DeclaredBound {
                call: 0,
                kind: BoundKind::CodeIdentity {
                    address: test_addr(0x71, 7),
                    pin: pin_a.clone(),
                },
                by: BoundSource::None,
            }],
            pins: dup_pins,
            ..call_unique.clone()
        };
        let out_dup = assign_eoa(holder, &call_dup, None, &classes, 1_700_000_000)
            .expect("96 pins + duplicate + declared");
        assert_eq!(out_dup.len(), 97);

        // 3. Conflicting pin at index 80 must fail with IdentityConflict on the FIRST occurrence (index 10).
        let mut conflict_pins = unique_pins;
        conflict_pins.push((test_addr(0x71, 10), pin_b));
        let call_conflict = BoundCall {
            pins: conflict_pins,
            ..call_unique
        };
        assert_eq!(
            assign_eoa(holder, &call_conflict, None, &classes, 1_700_000_000),
            Err(refuse(
                0,
                BoundKind::CodeIdentity {
                    address: test_addr(0x71, 10),
                    pin: pin_a,
                },
                Unenforceable::IdentityConflict,
            ))
        );
    }

    #[test]
    fn work_gated_small_round_allowance_cliff_matches_direct() {
        use alloy_primitives::Bytes as AlloyBytes;
        use hpm_execution_ir::model::{IntentIndex, TokenStandard};

        let spender = test_addr(0x61, 1);
        let amount = U256::from(1_000u64);
        let mut calls = Vec::with_capacity(32);
        let mut assigned = Vec::with_capacity(32);
        for t in 0u16..16 {
            let token = test_addr(0x60, t);
            calls.push(BoundCall {
                index: t,
                intent: IntentIndex(u32::from(t)),
                chain: Chain::Base,
                target: token,
                value: U256::ZERO,
                calldata: AlloyBytes::new(),
                pins: Vec::new(),
                bounds: Vec::new(),
                approval: Some(ApprovalSpec {
                    token,
                    spender,
                    standard: TokenStandard::Erc20,
                    amount,
                }),
                verify: Vec::new(),
            });
            assigned.push(Vec::new());
        }
        for c in 16u16..32 {
            let mut declared = Vec::with_capacity(16);
            let mut step_bounds = Vec::with_capacity(16);
            for t in 0u16..16 {
                let asset = AssetId::erc20(Chain::Base, test_addr(0x60, t));
                let kind = BoundKind::MaxSpent { asset, amount };
                declared.push(DeclaredBound {
                    call: c,
                    kind: kind.clone(),
                    by: BoundSource::Allowance { approval_call: t },
                });
                step_bounds.push(StepBound {
                    bound: kind,
                    mode: EnforcementMode::Allowance { approval_call: t },
                });
            }
            calls.push(BoundCall {
                index: c,
                intent: IntentIndex(u32::from(c)),
                chain: Chain::Base,
                target: spender,
                value: U256::ZERO,
                calldata: AlloyBytes::new(),
                pins: Vec::new(),
                bounds: declared,
                approval: None,
                verify: Vec::new(),
            });
            assigned.push(step_bounds);
        }
        assert!(calls.len() <= SMALL_ROUND_SCAN_THRESHOLD);
        assert_eq!(
            verify_allowance_caps(&calls, &assigned),
            verify_allowance_caps_direct(&calls, &assigned).map_err(|(idx, b, r)| refuse(
                idx,
                b.clone(),
                r
            ))
        );
        assert_eq!(
            verify_exact_approvals(&calls),
            verify_exact_approvals_direct(&calls)
        );
        // Inject an approval-exceeds-bound error on approval 15 and confirm exact parity.
        if let Some(spec) = calls.get_mut(15).and_then(|c| c.approval.as_mut()) {
            spec.amount = U256::from(100_000u64);
        }
        assert_eq!(
            verify_allowance_caps(&calls, &assigned),
            verify_allowance_caps_direct(&calls, &assigned).map_err(|(idx, b, r)| refuse(
                idx,
                b.clone(),
                r
            ))
        );
        assert_eq!(
            verify_exact_approvals(&calls),
            verify_exact_approvals_direct(&calls)
        );
    }
}
