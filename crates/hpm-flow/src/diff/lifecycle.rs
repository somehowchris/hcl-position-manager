//! The lifecycle table of the typed diff (design §5.4.1; DD-40, DD-45).
//!
//! [`classify`] is one exhaustive `match` over `(desired, binding, present, pending)` whose arms
//! follow the table's rows, so the first matching row wins: a pending position first, then one
//! whose presence is unavailable, then the rest. A desired bound position with no binding is
//! decided by the ids discovery found (DD-40), and so is the create of a replace; a managed
//! position the chain holds goes on to the per-attribute rules (`attr.rs`).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use alloy_primitives::{Address, B256, U256};
use hpm_domain::{Chain, ResourceAddress, ResourceTypeRef, RunId, UnavailableReason};
use hpm_execution_ir::model::{
    ApplyRun, AttrName, BindingIdentity, BindingRecord, BucketDestination, ChainObservation,
    DesiredResource, DestroyMode, Discovery, Fungibility, IdentityKind, IntentKind, Management,
    NftCustody, Observed, ObservedState, PendingKind, PendingRecord, PendingState, RequestQuantity,
    ResourceObservation, ResourceSpec, ResourceSpecs, RunState, StateOp, StateSnapshot,
    TransitionKey,
};

use super::attr::{self, Change, Outcome};
use crate::error::{DiffError, Exposure, ImportReason, Mismatch, Unobserved};

/// What the table decides for one position.
#[derive(Debug)]
pub(super) enum Verdict {
    /// The position cannot be planned.
    Blocked(DiffError),
    /// The position's changes, or the rule that blocks it as a whole, with the custody that
    /// holds back every transition of an exposed position.
    Changes(Result<Outcome, DiffError>, Custody),
    /// Stop managing the position and leave it on chain (`destroy = "unmanage"`).
    Unmanage,
    /// Drop the binding of a managed position the chain no longer holds.
    Forget,
    /// Desired, and nothing to do (converged, or left to a policy leg to create).
    Unchanged,
    /// Neither desired nor managed: the diff says nothing about it.
    Nothing,
}

/// Whether someone besides the holder may move or claim a bound position's NFT (DD-45).
///
/// `Clean` for a derived position. A bound one is `Exposed` while its NFT has an approved
/// address or its holder an approved operator on the collection (`E6113`), and also while
/// either cannot be read or the binding names no collection to read them from (`E6001`):
/// custody that is not known fails closed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Custody {
    /// Only the holder can move or claim it.
    Clean,
    /// Someone else may, or it is not known that no one can.
    Exposed(Exposure),
}

/// The binding of a position, as the table sees it.
#[derive(Clone, Debug)]
enum Binding<'a> {
    /// No binding.
    None,
    /// A managed binding.
    Managed(&'a BindingRecord),
    /// An unmanaged binding.
    Unmanaged,
    /// A binding of another chain or resource type than the desired position declares
    /// (design §5.3.4): the store does not describe this position.
    Mismatched(Mismatch),
}

/// Whether the chain holds the position, with the observation that says so.
#[derive(Clone, Copy, Debug)]
enum Present<'a> {
    /// `present` is known true.
    Yes(&'a ResourceObservation),
    /// `present` is known false.
    No(&'a ResourceObservation),
    /// `present` failed its code pin (`E6101`).
    CodePin,
    /// `present` could not be read (`E6001`).
    Unavailable,
    /// The observation has no entry for the position at all.
    NotObserved,
}

/// Whether an outstanding transaction or an active run touches the position.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Pending {
    /// It does: the position is blocked (`E6106`).
    Yes,
    /// It does not.
    No,
}

const EMPTY_BUCKET: u32 = u32::MAX;
const INDEX_MASK: u32 = 0x00FF_FFFF;
const MAX_PACKED_LEN: usize = 0x00FF_FFFE;
const INLINE_SMALL_CAP: usize = 8;
const CLAIM_STATE_SHIFT: u32 = 2;
const CLAIM_CHAIN_MASK: u32 = 0b11;
const CLAIM_UNMANAGED: u32 = 0;
const CLAIM_MANAGED_ONE: u32 = 1;
const CLAIM_MANAGED_MANY: u32 = 2;

#[inline]
const fn chain_u8(chain: Chain) -> u8 {
    match chain {
        Chain::EthereumMainnet => 0,
        Chain::Base => 1,
        Chain::Optimism => 2,
        Chain::ArbitrumOne => 3,
    }
}

#[inline]
const fn mix64(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[inline]
fn hash_bytes_fast(bytes: &[u8]) -> u64 {
    let mut h = u64::try_from(bytes.len())
        .unwrap_or(0)
        .wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let (chunks, rem) = bytes.as_chunks::<8>();
    for &c in chunks {
        h = (h ^ u64::from_ne_bytes(c)).wrapping_mul(0x517c_c1b7_2722_0a95);
        h = h.rotate_left(27);
    }
    let mut tail = 0u64;
    for (i, &b) in rem.iter().enumerate() {
        tail |= u64::from(b) << i.saturating_mul(8);
    }
    mix64(h ^ tail)
}

#[inline]
fn b256_head_u64(b: B256) -> u64 {
    let (chunks, _) = b.0.as_chunks::<8>();
    chunks.first().copied().map_or(0, u64::from_ne_bytes)
        ^ chunks
            .get(1)
            .copied()
            .map_or(0, u64::from_ne_bytes)
            .rotate_left(19)
}

#[inline]
fn hash_type_ref(tr: &ResourceTypeRef) -> u64 {
    mix64(
        b256_head_u64(tr.module_sha256)
            ^ hash_bytes_fast(tr.resource.as_bytes()).rotate_left(13)
            ^ u64::try_from(tr.module_source.len())
                .unwrap_or(0)
                .wrapping_mul(0x9e37_79b9_7f4a_7c15),
    )
}

#[inline]
fn eq_type_ref(a: &ResourceTypeRef, b: &ResourceTypeRef) -> bool {
    core::ptr::eq(a, b)
        || (a.module_sha256 == b.module_sha256
            && a.resource == b.resource
            && a.module_source == b.module_source)
}

#[inline]
fn hash_resource_addr(addr: &ResourceAddress) -> u64 {
    let name_h = hash_bytes_fast(addr.name().as_bytes());
    addr.key().map_or(name_h, |k| {
        mix64(name_h ^ hash_bytes_fast(k.as_bytes()).rotate_left(29))
    })
}

#[inline]
fn hash_bound_key(type_id: u32, chain: u8, id: U256) -> u64 {
    let [l0, l1, l2, l3] = *id.as_limbs();
    let tag = (u64::from(type_id) << 8) | u64::from(chain);
    mix64(
        l0 ^ l1.rotate_left(17)
            ^ l2.rotate_left(33)
            ^ l3.rotate_left(49)
            ^ tag.wrapping_mul(0x9e37_79b9_7f4a_7c15),
    )
}

#[inline]
fn packed_tag(hash: u64) -> u32 {
    u32::try_from(hash >> 56).unwrap_or(0).min(0xFE) << 24
}

/// Probes a power-of-two 4-byte `(tag8 | idx24)` open-addressed table.
#[inline]
fn probe_packed<E>(
    buckets: &[u32],
    entries: &[E],
    hash: u64,
    mut matches: impl FnMut(&E) -> bool,
) -> Option<Result<usize, usize>> {
    let mask = buckets.len().checked_sub(1)?;
    let tag = packed_tag(hash);
    let mut s = usize::try_from(hash & u64::try_from(mask).unwrap_or(0)).unwrap_or(0);
    for _ in 0..buckets.len() {
        let p = buckets.get(s).copied().unwrap_or(EMPTY_BUCKET);
        if p == EMPTY_BUCKET {
            return Some(Err(s));
        }
        if (p & !INDEX_MASK) == tag {
            let idx = usize::try_from(p & INDEX_MASK).unwrap_or(usize::MAX);
            if entries.get(idx).is_some_and(&mut matches) {
                return Some(Ok(idx));
            }
        }
        s = s.wrapping_add(1) & mask;
    }
    None
}

/// Builds a power-of-two 4-byte `(tag8 | idx24)` bucket array from existing entries.
fn build_packed_buckets<E>(
    entries: &[E],
    cap: usize,
    mut hash_entry: impl FnMut(&E) -> u64,
) -> Option<Vec<u32>> {
    let mask = cap.checked_sub(1)?;
    let mut buckets = vec![EMPTY_BUCKET; cap];
    for (idx, entry) in entries.iter().enumerate() {
        let idx_u32 = u32::try_from(idx).ok()?;
        let h = hash_entry(entry);
        let tag = packed_tag(h);
        let mut s = usize::try_from(h & u64::try_from(mask).unwrap_or(0)).unwrap_or(0);
        for _ in 0..cap {
            if let Some(b) = buckets.get_mut(s)
                && *b == EMPTY_BUCKET
            {
                *b = tag | idx_u32;
                break;
            }
            s = s.wrapping_add(1) & mask;
        }
    }
    Some(buckets)
}

/// Inline small set / dense interner (`<= 8` entries on stack, spills to 4-byte packed open table).
#[derive(Debug)]
struct SmallPackedSet<T: Copy> {
    hashes: [u64; INLINE_SMALL_CAP],
    small: [Option<T>; INLINE_SMALL_CAP],
    small_len: usize,
    buckets: Vec<u32>,
    entries: Vec<T>,
}

impl<T: Copy> Default for SmallPackedSet<T> {
    fn default() -> Self {
        Self {
            hashes: [0; INLINE_SMALL_CAP],
            small: [None; INLINE_SMALL_CAP],
            small_len: 0,
            buckets: Vec::new(),
            entries: Vec::new(),
        }
    }
}

impl<T: Copy> SmallPackedSet<T> {
    #[inline]
    fn find(&self, hash: u64, mut matches: impl FnMut(T) -> bool) -> Option<u32> {
        if self.buckets.is_empty() {
            if self.small_len == 0 {
                return None;
            }
            for (i, (&sh, slot)) in self
                .hashes
                .get(..self.small_len)
                .unwrap_or(&[])
                .iter()
                .zip(self.small.get(..self.small_len).unwrap_or(&[]))
                .enumerate()
            {
                if sh == hash && slot.is_some_and(&mut matches) {
                    return u32::try_from(i).ok();
                }
            }
            return None;
        }
        let Ok(idx) = probe_packed(&self.buckets, &self.entries, hash, |&v| matches(v))? else {
            return None;
        };
        u32::try_from(idx).ok()
    }

    #[inline]
    fn get_mut(&mut self, idx: u32) -> Option<&mut T> {
        let i = usize::try_from(idx).ok()?;
        if self.buckets.is_empty() {
            self.small.get_mut(i)?.as_mut()
        } else {
            self.entries.get_mut(i)
        }
    }

    #[inline]
    const fn is_empty(&self) -> bool {
        self.small_len == 0 && self.buckets.is_empty()
    }

    fn intern(
        &mut self,
        item: T,
        hash_fn: impl Fn(T) -> u64,
        eq_fn: impl Fn(T, T) -> bool,
    ) -> Option<u32> {
        let h = hash_fn(item);
        if let Some(id) = self.find(h, |v| eq_fn(v, item)) {
            return Some(id);
        }
        if self.buckets.is_empty() && self.small_len < INLINE_SMALL_CAP {
            let idx = self.small_len;
            if let Some(dst_h) = self.hashes.get_mut(idx) {
                *dst_h = h;
            }
            if let Some(dst_v) = self.small.get_mut(idx) {
                *dst_v = Some(item);
            }
            self.small_len = self.small_len.saturating_add(1);
            return u32::try_from(idx).ok();
        }
        if self.buckets.is_empty() {
            self.entries = self
                .small
                .get(..self.small_len)
                .unwrap_or(&[])
                .iter()
                .flatten()
                .copied()
                .collect();
            self.buckets = build_packed_buckets(&self.entries, 32, |&v| hash_fn(v))?;
        }
        let idx = self.entries.len();
        if idx >= MAX_PACKED_LEN {
            return None;
        }
        if idx.saturating_add(1).saturating_mul(2) > self.buckets.len() {
            let next = self.buckets.len().checked_mul(2)?;
            self.buckets = build_packed_buckets(&self.entries, next, |&v| hash_fn(v))?;
        }
        let Err(slot) = probe_packed(&self.buckets, &self.entries, h, |&v| eq_fn(v, item))? else {
            return None;
        };
        let idx_u32 = u32::try_from(idx).ok()?;
        self.entries.push(item);
        if let Some(b) = self.buckets.get_mut(slot) {
            *b = packed_tag(h) | idx_u32;
        }
        Some(idx_u32)
    }
}

/// Fast `ResourceTypeRef -> &ResourceSpec` lookup replacing per-position `BTreeMap` searches.
#[derive(Debug)]
enum SpecLookup<'a> {
    Empty,
    Small {
        len: usize,
        entries: [Option<(&'a ResourceTypeRef, &'a ResourceSpec)>; INLINE_SMALL_CAP],
    },
    Packed {
        buckets: Vec<u32>,
        entries: Vec<(&'a ResourceTypeRef, &'a ResourceSpec)>,
    },
    Fallback(&'a ResourceSpecs),
}

impl<'a> SpecLookup<'a> {
    fn build(specs: &'a ResourceSpecs) -> Self {
        let len = specs.len();
        if len == 0 {
            return Self::Empty;
        }
        if len <= INLINE_SMALL_CAP {
            let mut entries = [None; INLINE_SMALL_CAP];
            for (dst, pair) in entries.iter_mut().zip(specs.iter()) {
                *dst = Some(pair);
            }
            return Self::Small { len, entries };
        }
        if len <= MAX_PACKED_LEN
            && let Some(cap) = len.saturating_mul(2).max(16).checked_next_power_of_two()
        {
            let entries: Vec<_> = specs.iter().collect();
            if let Some(buckets) = build_packed_buckets(&entries, cap, |(tr, _)| hash_type_ref(tr))
            {
                return Self::Packed { buckets, entries };
            }
        }
        Self::Fallback(specs)
    }

    #[inline]
    fn get(&self, tr: &ResourceTypeRef) -> Option<&'a ResourceSpec> {
        match self {
            Self::Empty => None,
            Self::Small { len, entries } => entries
                .get(..*len)
                .unwrap_or(&[])
                .iter()
                .flatten()
                .find_map(|&(k, v)| eq_type_ref(k, tr).then_some(v)),
            Self::Packed { buckets, entries } => {
                let Ok(idx) = probe_packed(buckets, entries, hash_type_ref(tr), |(k, _)| {
                    eq_type_ref(k, tr)
                })?
                else {
                    return None;
                };
                entries.get(idx).map(|&(_, v)| v)
            }
            Self::Fallback(specs) => specs.get(tr),
        }
    }
}

/// Compact 40-byte bound-claim entry (`meta` packs `chain: 2b | claim_state: 2b`).
#[derive(Clone, Copy, Debug)]
struct BoundEntry {
    id: U256,
    type_id: u32,
    meta: u32,
}

impl BoundEntry {
    #[inline]
    fn matches(self, type_id: u32, chain: u8, id: U256) -> bool {
        self.type_id == type_id
            && (self.meta & CLAIM_CHAIN_MASK) == u32::from(chain)
            && self.id == id
    }
}

/// Compact open-addressed 4-byte `(tag8 | idx24)` table of `(type_id, chain, nft_id)` claims.
#[derive(Debug)]
struct BoundClaimsIndex<'a> {
    bindings: &'a BTreeMap<ResourceAddress, BindingRecord>,
    types: SmallPackedSet<&'a ResourceTypeRef>,
    buckets: Vec<u32>,
    entries: Vec<BoundEntry>,
    has_shared: bool,
    fallback: bool,
}

impl<'a> BoundClaimsIndex<'a> {
    fn build(bindings: &'a BTreeMap<ResourceAddress, BindingRecord>) -> Self {
        let mut idx = Self {
            bindings,
            types: SmallPackedSet::default(),
            buckets: Vec::new(),
            entries: Vec::new(),
            has_shared: false,
            fallback: false,
        };
        let mut last_type: Option<(&'a ResourceTypeRef, u32)> = None;
        for binding in bindings.values() {
            let BindingIdentity::Bound { id } = binding.identity else {
                continue;
            };
            if idx.buckets.is_empty() {
                let Some(cap) = (bindings.len() <= MAX_PACKED_LEN)
                    .then(|| {
                        bindings
                            .len()
                            .saturating_mul(2)
                            .max(16)
                            .checked_next_power_of_two()
                    })
                    .flatten()
                else {
                    return Self::fallback_index(bindings);
                };
                idx.buckets = vec![EMPTY_BUCKET; cap];
                idx.entries = Vec::with_capacity(bindings.len());
            }
            let type_id = if let Some((prev_tr, prev_id)) = last_type
                && eq_type_ref(prev_tr, &binding.type_ref)
            {
                prev_id
            } else if let Some(tid) =
                idx.types
                    .intern(&binding.type_ref, hash_type_ref, eq_type_ref)
            {
                last_type = Some((&binding.type_ref, tid));
                tid
            } else {
                return Self::fallback_index(bindings);
            };
            if idx
                .insert_claim(type_id, chain_u8(binding.chain), id, binding.management)
                .is_none()
            {
                return Self::fallback_index(bindings);
            }
        }
        idx
    }

    fn fallback_index(bindings: &'a BTreeMap<ResourceAddress, BindingRecord>) -> Self {
        Self {
            bindings,
            types: SmallPackedSet::default(),
            buckets: Vec::new(),
            entries: Vec::new(),
            has_shared: true,
            fallback: true,
        }
    }

    #[inline]
    fn insert_claim(
        &mut self,
        type_id: u32,
        chain: u8,
        id: U256,
        management: Management,
    ) -> Option<()> {
        let hash = hash_bound_key(type_id, chain, id);
        match probe_packed(&self.buckets, &self.entries, hash, |e| {
            e.matches(type_id, chain, id)
        })? {
            Ok(idx) => {
                if management == Management::Managed
                    && let Some(entry) = self.entries.get_mut(idx)
                {
                    let next = if (entry.meta >> CLAIM_STATE_SHIFT) == CLAIM_UNMANAGED {
                        CLAIM_MANAGED_ONE
                    } else {
                        self.has_shared = true;
                        CLAIM_MANAGED_MANY
                    };
                    entry.meta = (entry.meta & CLAIM_CHAIN_MASK) | (next << CLAIM_STATE_SHIFT);
                }
            }
            Err(slot) => {
                let idx = self.entries.len();
                let idx_u32 = u32::try_from(idx).ok().filter(|_| idx < MAX_PACKED_LEN)?;
                let state = match management {
                    Management::Managed => CLAIM_MANAGED_ONE,
                    Management::Unmanaged => CLAIM_UNMANAGED,
                };
                self.entries.push(BoundEntry {
                    id,
                    type_id,
                    meta: u32::from(chain) | (state << CLAIM_STATE_SHIFT),
                });
                if let Some(b) = self.buckets.get_mut(slot) {
                    *b = packed_tag(hash) | idx_u32;
                }
            }
        }
        Some(())
    }

    #[inline]
    fn shared_positions(
        &self,
        tr: &ResourceTypeRef,
        chain: Chain,
        id: U256,
    ) -> Option<Vec<ResourceAddress>> {
        if !self.has_shared {
            return None;
        }
        if !self.fallback {
            let type_id = self.types.find(hash_type_ref(tr), |k| eq_type_ref(k, tr))?;
            let c = chain_u8(chain);
            let Ok(idx) = probe_packed(
                &self.buckets,
                &self.entries,
                hash_bound_key(type_id, c, id),
                |e| e.matches(type_id, c, id),
            )?
            else {
                return None;
            };
            if self
                .entries
                .get(idx)
                .is_none_or(|e| (e.meta >> CLAIM_STATE_SHIFT) != CLAIM_MANAGED_MANY)
            {
                return None;
            }
        }
        let positions: Vec<ResourceAddress> = self
            .bindings
            .iter()
            .filter(|(_, b)| {
                b.management == Management::Managed
                    && b.chain == chain
                    && b.identity == (BindingIdentity::Bound { id })
                    && eq_type_ref(&b.type_ref, tr)
            })
            .map(|(address, _)| address.clone())
            .collect();
        (positions.len() > 1).then_some(positions)
    }

    #[inline]
    fn contains_for_type_id(&self, type_id: u32, chain: u8, id: U256) -> bool {
        matches!(
            probe_packed(
                &self.buckets,
                &self.entries,
                hash_bound_key(type_id, chain, id),
                |e| e.matches(type_id, chain, id),
            ),
            Some(Ok(_))
        )
    }

    fn fallback_contains(&self, tr: &ResourceTypeRef, chain: Chain, id: U256) -> bool {
        self.bindings.values().any(|b| {
            b.chain == chain
                && b.identity == (BindingIdentity::Bound { id })
                && eq_type_ref(&b.type_ref, tr)
        })
    }
}

/// The inputs every position of one diff reads, indexed once.
#[derive(Debug)]
pub(super) struct Inputs<'a> {
    /// Provider specs by resource type.
    specs: SpecLookup<'a>,
    /// What outstanding transactions and active runs touch.
    touched: Touched<'a>,
    /// Every bound NFT id claimed by any binding (managed or unmanaged) of `(type_ref, chain)`,
    /// together with shared-claim detection for `E6104 SharedId`.
    bound_claims: BoundClaimsIndex<'a>,
    /// Lazily indexed per-spec `followed_by` dependency graphs reused across positions.
    followed_by_graphs: HashMap<&'a ResourceTypeRef, attr::FollowedByGraph<'a>>,
}

impl<'a> Inputs<'a> {
    /// Indexes the records once for every position.
    pub(super) fn new(specs: &'a ResourceSpecs, records: &'a StateSnapshot) -> Self {
        Self {
            specs: SpecLookup::build(specs),
            touched: Touched::new(records),
            bound_claims: BoundClaimsIndex::build(&records.bindings),
            followed_by_graphs: HashMap::new(),
        }
    }

    /// The spec of `type_ref`; `E2100` when no provider declares it.
    fn spec(&self, type_ref: &ResourceTypeRef) -> Result<&'a ResourceSpec, DiffError> {
        self.specs
            .get(type_ref)
            .ok_or_else(|| DiffError::UnknownType(type_ref.clone()))
    }

    /// `E6104` when another managed binding of the same resource type and chain records the
    /// binding's NFT id: the store does not say which position the NFT is, so no transition
    /// moves it. Unmanaged bindings do not count, because a forgotten or unmanaged binding
    /// stays in the store when its NFT is imported again under another name (design §8.3).
    fn unshared(&self, binding: &BindingRecord) -> Result<(), DiffError> {
        let BindingIdentity::Bound { id } = binding.identity else {
            return Ok(());
        };
        self.bound_claims
            .shared_positions(&binding.type_ref, binding.chain, id)
            .map_or(Ok(()), |positions| {
                Err(DiffError::ImportRequired(ImportReason::SharedId {
                    id,
                    positions,
                }))
            })
    }
}

/// Classifies the position at `address`, desired as `desired` (if it is), by the lifecycle
/// table.
pub(super) fn classify(
    inputs: &mut Inputs<'_>,
    address: &ResourceAddress,
    desired: Option<&DesiredResource>,
    binding: Option<&BindingRecord>,
    observed: &ObservedState,
) -> Verdict {
    let Some(chain) = desired
        .map(|desired| desired.chain)
        .or_else(|| binding.map(|binding| binding.chain))
    else {
        return Verdict::Nothing;
    };
    let on_chain = observed.chains.get(&chain);
    let observation = on_chain.and_then(|on_chain| on_chain.resources.get(address));
    let row = (
        desired,
        binding_of(desired, binding),
        present(observation),
        inputs.touched.touches(address, chain),
    );
    match row {
        (_, _, _, Pending::Yes) => Verdict::Blocked(DiffError::Pending),
        (_, _, Present::CodePin, Pending::No) => Verdict::Blocked(DiffError::CodePin),
        (_, _, Present::Unavailable, Pending::No) => unknown_presence(),
        // The last row ("nothing"), ahead of a missing observation: a position that is neither
        // declared nor managed needs no observation, so the observer may leave it unread.
        (None, Binding::None | Binding::Unmanaged | Binding::Mismatched(_), _, Pending::No) => {
            Verdict::Nothing
        }
        (_, _, Present::NotObserved, Pending::No) => unknown_presence(),
        (Some(desired), Binding::None, Present::No(observation), Pending::No) => {
            or_blocked(create_unbound(inputs, desired, observation))
        }
        (Some(_), Binding::None, Present::Yes(_), Pending::No) => import(ImportReason::Held),
        // Two rows: custody `Clean` diffs every attribute; `Exposed` holds back every
        // transition and blocks it with the policy's harvests (`E6113`, DD-45).
        (Some(desired), Binding::Managed(binding), Present::Yes(observation), Pending::No) => {
            let custody = custody(Some(binding), on_chain);
            converge(inputs, desired, binding, observation, custody)
        }
        (Some(desired), Binding::Managed(binding), Present::No(observation), Pending::No) => {
            or_blocked(recreate(inputs, desired, binding, observation))
        }
        (Some(_), Binding::Unmanaged, _, Pending::No) => import(ImportReason::Unmanaged),
        (Some(_), Binding::Mismatched(mismatch), _, Pending::No) => {
            import(ImportReason::Mismatched(mismatch))
        }
        // Two rows: custody `Clean` destroys; `Exposed` blocks the destroy (`E6113`). Both
        // unmanage a resource whose provider says `destroy = "unmanage"`.
        (None, Binding::Managed(binding), Present::Yes(observation), Pending::No) => {
            let custody = custody(Some(binding), on_chain);
            remove(inputs, binding, observation, custody)
        }
        (None, Binding::Managed(_), Present::No(_), Pending::No) => Verdict::Forget,
    }
}

/// The table's verdict, or the block a row's rule raised.
fn or_blocked(verdict: Result<Verdict, DiffError>) -> Verdict {
    verdict.unwrap_or_else(Verdict::Blocked)
}

/// `E6104`: the position must be imported.
const fn import(reason: ImportReason) -> Verdict {
    Verdict::Blocked(DiffError::ImportRequired(reason))
}

/// `E6001`: whether the position exists is not known.
const fn unknown_presence() -> Verdict {
    Verdict::Blocked(DiffError::Unobserved(Unobserved::Presence))
}

/// The binding column: none, managed, unmanaged, or one that does not describe the desired
/// position.
fn binding_of<'a>(
    desired: Option<&DesiredResource>,
    binding: Option<&'a BindingRecord>,
) -> Binding<'a> {
    let Some(binding) = binding else {
        return Binding::None;
    };
    if let Some(mismatch) = desired.and_then(|desired| mismatch(desired, binding)) {
        return Binding::Mismatched(mismatch);
    }
    match binding.management {
        Management::Managed => Binding::Managed(binding),
        Management::Unmanaged => Binding::Unmanaged,
    }
}

/// The first of the chain, provider file, resource name and provider file digest in which
/// `binding` differs from the desired position, if any (design §5.3.4: the whole `type_ref`
/// must match). The observation is read on the declared chain, so a binding of another chain
/// does not describe the position either.
fn mismatch(desired: &DesiredResource, binding: &BindingRecord) -> Option<Mismatch> {
    let (declared, recorded) = (&desired.type_ref, &binding.type_ref);
    if desired.chain != binding.chain {
        Some(Mismatch::Chain {
            recorded: binding.chain,
            declared: desired.chain,
        })
    } else if declared.module_source != recorded.module_source {
        Some(Mismatch::ModuleSource(recorded.module_source.clone()))
    } else if declared.resource != recorded.resource {
        Some(Mismatch::Resource(recorded.resource.clone()))
    } else if declared.module_sha256 != recorded.module_sha256 {
        Some(Mismatch::ModuleDigest {
            recorded: recorded.module_sha256,
            declared: declared.module_sha256,
        })
    } else {
        None
    }
}

/// The present column.
const fn present(observation: Option<&ResourceObservation>) -> Present<'_> {
    match observation {
        Some(
            observation @ ResourceObservation {
                present: Observed::Known(true),
                ..
            },
        ) => Present::Yes(observation),
        Some(
            observation @ ResourceObservation {
                present: Observed::Known(false),
                ..
            },
        ) => Present::No(observation),
        Some(ResourceObservation {
            present: Observed::Unavailable(UnavailableReason::CodePin),
            ..
        }) => Present::CodePin,
        Some(ResourceObservation {
            present: Observed::Unavailable(_),
            ..
        }) => Present::Unavailable,
        None => Present::NotObserved,
    }
}

/// The custody column (DD-45): read at `(collection, id)` of a bound binding, where the
/// binding's operator scan names the collection.
fn custody(binding: Option<&BindingRecord>, on_chain: Option<&ChainObservation>) -> Custody {
    let Some(BindingRecord {
        identity: BindingIdentity::Bound { id },
        operators: scan,
        ..
    }) = binding
    else {
        return Custody::Clean;
    };
    let Some(scan) = scan else {
        return Custody::Exposed(Exposure::NoCollection);
    };
    let observed = on_chain.and_then(|on_chain| on_chain.nft_custody.get(&(scan.collection, *id)));
    let Some(NftCustody {
        approved: Observed::Known(approved),
        operators: Observed::Known(operators),
        ..
    }) = observed
    else {
        return Custody::Exposed(Exposure::Unknown);
    };
    let approved = (*approved != Address::ZERO).then_some(*approved);
    if approved.is_none() && operators.is_empty() {
        Custody::Clean
    } else {
        Custody::Exposed(Exposure::Approved {
            approved,
            operators: operators.iter().copied().collect(),
        })
    }
}

/// A desired position with no binding that the chain does not hold (row 3): created when
/// [`new_position`] allows it; otherwise a bound one has nothing to manage and a derived one is
/// left to a policy leg.
fn create_unbound(
    inputs: &Inputs<'_>,
    desired: &DesiredResource,
    observation: &ResourceObservation,
) -> Result<Verdict, DiffError> {
    let spec = inputs.spec(&desired.type_ref)?;
    match (
        new_position(inputs, desired, spec, observation)?,
        spec.identity,
    ) {
        (Some(quantity), _) => Ok(Verdict::Changes(
            Ok(Outcome::single(Change::create(quantity))),
            Custody::Clean,
        )),
        (None, IdentityKind::Bound) => {
            Err(DiffError::ImportRequired(ImportReason::NothingToManage))
        }
        (None, IdentityKind::Derived) => Ok(Verdict::Unchanged),
    }
}

/// What a create of a declared position that no binding describes yet is funded with (row 3,
/// and the create of a replace): `attr::create_quantity`, once a bound position's discovery
/// found no id that a binding does not claim (DD-40, "only an empty discovery allows
/// `Create`"). `None` when nothing funds it.
fn new_position(
    inputs: &Inputs<'_>,
    desired: &DesiredResource,
    spec: &ResourceSpec,
    observation: &ResourceObservation,
) -> Result<Option<RequestQuantity>, DiffError> {
    if spec.identity == IdentityKind::Bound {
        let unbound = unbound_ids(inputs, desired, spec, observation)?;
        if !unbound.is_empty() {
            return Err(DiffError::ImportRequired(ImportReason::Unbound(unbound)));
        }
    }
    let quantity = attr::create_quantity(desired, spec)?;
    if quantity.is_some() {
        attr::create_code_pin_block(desired, spec, observation)?;
    }
    Ok(quantity)
}

/// The ids discovery found for a desired bound position that no binding of the same resource
/// type on the same chain claims (DD-40).
///
/// Only bindings of the same type count: an id is a number per collection, and the type is the
/// diff's proxy for the collection of a position that has no binding yet, so a binding of
/// another collection with an equal id must not hide an unbound one. A resource whose provider
/// declares no discovery is never created; a declared discovery that is unavailable or missing
/// fails closed.
fn unbound_ids(
    inputs: &Inputs<'_>,
    desired: &DesiredResource,
    spec: &ResourceSpec,
    observation: &ResourceObservation,
) -> Result<BTreeSet<U256>, DiffError> {
    let ids = match (spec.discovery, &observation.discovered) {
        (Discovery::Absent, _) => {
            return Err(DiffError::ImportRequired(ImportReason::NoDiscovery));
        }
        (Discovery::Declared, Some(Observed::Known(ids))) => ids,
        (Discovery::Declared, Some(Observed::Unavailable(_)) | None) => {
            return Err(DiffError::Unobserved(Unobserved::Discovery));
        }
    };
    if inputs.bound_claims.fallback {
        return Ok(ids
            .iter()
            .copied()
            .filter(|&id| {
                !inputs
                    .bound_claims
                    .fallback_contains(&desired.type_ref, desired.chain, id)
            })
            .collect());
    }
    let Some(type_id) = inputs
        .bound_claims
        .types
        .find(hash_type_ref(&desired.type_ref), |k| {
            eq_type_ref(k, &desired.type_ref)
        })
    else {
        return Ok(ids.iter().copied().collect());
    };
    let chain = chain_u8(desired.chain);
    Ok(ids
        .iter()
        .copied()
        .filter(|&id| !inputs.bound_claims.contains_for_type_id(type_id, chain, id))
        .collect())
}

/// A desired, managed position the chain holds (rows 5 and 6): replaced when an identity
/// attribute differs, else diffed attribute by attribute.
///
/// A rule that blocks the whole position still travels with the custody, so an exposed position
/// keeps its custody entry (and its harvest stays blocked) whatever else is wrong with it.
fn converge(
    inputs: &mut Inputs<'_>,
    desired: &DesiredResource,
    binding: &BindingRecord,
    observation: &ResourceObservation,
    custody: Custody,
) -> Verdict {
    let outcome = inputs.unshared(binding).and_then(|()| {
        let spec = inputs.spec(&desired.type_ref)?;
        if let Some(attr) = attr::identity_mismatch(desired, spec, observation)? {
            replace(inputs, desired, spec, observation, attr)
        } else {
            attr::converge(
                desired,
                spec,
                observation,
                binding,
                &mut inputs.followed_by_graphs,
            )
        }
    });
    Verdict::Changes(outcome, custody)
}

/// A replace for differing identity attribute `attr` (design §5.4.1): destroy the whole
/// observed position, then create the declared one.
///
/// The create follows row 3's rule ([`new_position`]). When that rule refuses a bound position
/// (discovery found an unbound id or is not known, or nothing funds it), the whole replace is
/// blocked and the old position stays: a destroy alone would withdraw a position the strategy
/// still declares, which no later plan could create either. A derived position without funding
/// is only destroyed, and a policy leg funds the new one, as in row 3. The create joins the
/// destroy's round or follows in a later one; that is the intent builder's decision (DD-07).
fn replace(
    inputs: &Inputs<'_>,
    desired: &DesiredResource,
    spec: &ResourceSpec,
    observation: &ResourceObservation,
    attr: &AttrName,
) -> Result<Outcome, DiffError> {
    let destroy = Change::replace(
        attr,
        TransitionKey::Destroy,
        attr::whole(spec, observation)?,
    );
    let create = match (
        new_position(inputs, desired, spec, observation)?,
        spec.identity,
    ) {
        (Some(quantity), _) => Ok(Some(Change::replace(attr, TransitionKey::Create, quantity))),
        (None, IdentityKind::Derived) => Ok(None),
        (None, IdentityKind::Bound) => Err(DiffError::ImportRequired(
            ImportReason::ReplaceUnfunded(attr.clone()),
        )),
    }?;
    Ok(Outcome {
        changes: core::iter::once(destroy).chain(create).collect(),
        ..Outcome::default()
    })
}

/// A desired, managed position the chain no longer holds (row 7): a derived fungible balance
/// that went out of band is created again; any other position is absent (`E6102`).
fn recreate(
    inputs: &Inputs<'_>,
    desired: &DesiredResource,
    binding: &BindingRecord,
    observation: &ResourceObservation,
) -> Result<Verdict, DiffError> {
    let spec = inputs.spec(&desired.type_ref)?;
    if (spec.identity, spec.fungibility) != (IdentityKind::Derived, Fungibility::Fungible) {
        return Err(DiffError::Absent);
    }
    let create = attr::create_quantity(desired, spec)?;
    if create.is_some() {
        attr::create_code_pin_block(desired, spec, observation)?;
    }
    let outcome = Outcome {
        changes: create.map(Change::create).into_iter().collect(),
        drift_blocked: Vec::new(),
        basis: attr::absent_basis(spec, binding)?,
    };
    Ok(Verdict::Changes(Ok(outcome), Custody::Clean))
}

/// A managed position the strategy no longer declares and the chain holds (rows 9 and 10):
/// destroyed as a whole (`destroy = "action"`, blocked while exposed) or unmanaged. As in
/// [`converge`], a block travels with the custody.
fn remove(
    inputs: &Inputs<'_>,
    binding: &BindingRecord,
    observation: &ResourceObservation,
    custody: Custody,
) -> Verdict {
    match inputs.spec(&binding.type_ref) {
        Ok(ResourceSpec {
            destroy: DestroyMode::Unmanage,
            ..
        }) => Verdict::Unmanage,
        Ok(spec) => {
            let destroy = inputs
                .unshared(binding)
                .and_then(|()| attr::whole(spec, observation))
                .map(|quantity| Outcome::single(Change::destroy(quantity)));
            Verdict::Changes(destroy, custody)
        }
        Err(error) => Verdict::Changes(Err(error), custody),
    }
}

/// The positions an outstanding transaction or an active run touches (design §5.4.1
/// "Pending").
///
/// A pending record is outstanding until it is settled, reverted, dropped or abandoned; a run
/// is active until it finishes or aborts. An outstanding record touches the positions its kind
/// names and those of its run; an active run touches the positions its intents and buckets
/// name. An outstanding record that names no position and whose run is not in the records
/// touches every position on its chain, so a store that lost a run fails closed.
const fn chain_bit(chain: Chain) -> u8 {
    match chain {
        Chain::EthereumMainnet => 1 << 0,
        Chain::Base => 1 << 1,
        Chain::Optimism => 1 << 2,
        Chain::ArbitrumOne => 1 << 3,
    }
}

/// Indexes ONLY distinct outstanding pending `RunId`s -> `(matched_run, expanded)`.
struct PendingRuns<'a> {
    set: SmallPackedSet<(RunId, (Option<&'a ApplyRun>, bool))>,
    fallback: Option<HashMap<RunId, (Option<&'a ApplyRun>, bool)>>,
}

impl<'a> PendingRuns<'a> {
    fn build(pending: &'a [PendingRecord]) -> Self {
        let mut set = SmallPackedSet::default();
        for record in pending.iter().filter(|r| is_outstanding(&r.state)) {
            if set
                .intern(
                    (record.run, (None, false)),
                    |(rid, _)| mix64(b256_head_u64(rid.0)),
                    |(a, _), (b, _)| a == b,
                )
                .is_none()
            {
                let mut map = HashMap::new();
                for r in pending.iter().filter(|r| is_outstanding(&r.state)) {
                    map.entry(r.run).or_insert((None, false));
                }
                return Self {
                    set: SmallPackedSet::default(),
                    fallback: Some(map),
                };
            }
        }
        Self {
            set,
            fallback: None,
        }
    }

    const fn is_empty(&self) -> bool {
        self.set.is_empty() && self.fallback.is_none()
    }

    #[inline]
    fn get_mut(&mut self, run_id: RunId) -> Option<&mut (Option<&'a ApplyRun>, bool)> {
        if let Some(ref mut map) = self.fallback {
            return map.get_mut(&run_id);
        }
        let h = mix64(b256_head_u64(run_id.0));
        let idx = self.set.find(h, |(rid, _)| rid == run_id)?;
        self.set.get_mut(idx).map(|(_, state)| state)
    }
}

#[derive(Debug)]
struct Touched<'a> {
    /// Positions touched by name.
    positions: SmallPackedSet<&'a ResourceAddress>,
    /// Bitmask of chains every position of which is touched.
    chains_mask: u8,
}

impl<'a> Touched<'a> {
    /// Indexes the outstanding records and active runs of `records`.
    fn new(records: &'a StateSnapshot) -> Self {
        let mut touched = Self {
            positions: SmallPackedSet::default(),
            chains_mask: 0,
        };
        let mut pending_runs = PendingRuns::build(&records.pending);
        if pending_runs.is_empty() {
            for run in &records.runs {
                if is_active(&run.state) {
                    touched.extend_positions(run_positions(run));
                }
            }
            return touched;
        }
        let mut active_seen: Option<RunId> = None;
        let mut active_extra: Vec<RunId> = Vec::new();
        for run in &records.runs {
            let active = is_active(&run.state);
            if let Some((slot_run, expanded)) = pending_runs.get_mut(run.run) {
                *slot_run = Some(run);
                if active && !*expanded {
                    *expanded = true;
                    touched.extend_positions(run_positions(run));
                }
            } else if active
                && track_unexpanded_active(run.run, &mut active_seen, &mut active_extra)
            {
                touched.extend_positions(run_positions(run));
            }
        }
        for record in records.pending.iter().filter(|r| is_outstanding(&r.state)) {
            let named = pending_positions(&record.kind);
            touched.extend_positions(named);
            if let Some((slot_run, expanded)) = pending_runs.get_mut(record.run) {
                match *slot_run {
                    Some(run) if !*expanded => {
                        *expanded = true;
                        touched.extend_positions(run_positions(run));
                    }
                    None if named.is_empty() => {
                        touched.chains_mask |= chain_bit(record.chain);
                    }
                    _ => {}
                }
            }
        }
        touched
    }

    fn extend_positions(&mut self, iter: impl IntoIterator<Item = &'a ResourceAddress>) {
        for addr in iter {
            let _ = self
                .positions
                .intern(addr, hash_resource_addr, |a, b| a == b);
        }
    }

    /// The pending column for the position at `address` on `chain`.
    #[inline]
    fn touches(&self, address: &ResourceAddress, chain: Chain) -> Pending {
        if (self.chains_mask & chain_bit(chain)) != 0
            || !self.positions.is_empty()
                && self
                    .positions
                    .find(hash_resource_addr(address), |a| a == address)
                    .is_some()
        {
            Pending::Yes
        } else {
            Pending::No
        }
    }
}

/// Deduplicates active `RunId`s not referenced by outstanding pending records.
#[inline]
fn track_unexpanded_active(
    run_id: RunId,
    first: &mut Option<RunId>,
    extra: &mut Vec<RunId>,
) -> bool {
    match *first {
        None => {
            *first = Some(run_id);
            true
        }
        Some(prev) if prev == run_id => false,
        Some(_) => {
            if extra.contains(&run_id) {
                false
            } else {
                extra.push(run_id);
                true
            }
        }
    }
}

/// Whether a pending record still has an outcome to wait for.
const fn is_outstanding(state: &PendingState) -> bool {
    match state {
        PendingState::Written { .. }
        | PendingState::Exported { .. }
        | PendingState::Broadcast { .. }
        | PendingState::Included { .. } => true,
        PendingState::Settled { .. }
        | PendingState::Reverted { .. }
        | PendingState::Dropped { .. }
        | PendingState::Abandoned => false,
    }
}

/// Whether a run may still send a transaction.
const fn is_active(state: &RunState) -> bool {
    match state {
        RunState::Active | RunState::AwaitingSignatures => true,
        RunState::Finished | RunState::Aborted { .. } => false,
    }
}

/// The positions a pending record's kind names.
const fn pending_positions(kind: &PendingKind) -> &[ResourceAddress] {
    match kind {
        PendingKind::Create { resource }
        | PendingKind::Update { resource }
        | PendingKind::Destroy { resource }
        | PendingKind::DeferredRequest { resource } => core::slice::from_ref(resource),
        PendingKind::Harvest { resources } => resources.as_slice(),
        PendingKind::Swap { .. }
        | PendingKind::Approval
        | PendingKind::Revoke
        | PendingKind::Transfer { .. }
        | PendingKind::SafeBatch { .. }
        | PendingKind::ApproveHash { .. } => &[],
    }
}

/// The positions a run's intents act on and its buckets pay into.
fn run_positions(run: &ApplyRun) -> impl Iterator<Item = &ResourceAddress> {
    let set = &run.artifact.intent_set;
    let intents = set.intents.iter().filter_map(|intent| match &intent.kind {
        IntentKind::Transition(transition) => Some(&transition.request.resource),
        IntentKind::StateOnly(
            StateOp::Unmanage { resource, .. } | StateOp::Forget { resource },
        ) => Some(resource),
        IntentKind::StateOnly(
            StateOp::ResplitEarmarks { .. } | StateOp::ReleaseEarmarks { .. },
        )
        | IntentKind::Approve(_)
        | IntentKind::Revoke(_)
        | IntentKind::Swap(_)
        | IntentKind::Transfer(_) => None,
    });
    let buckets = set
        .buckets
        .iter()
        .filter_map(|bucket| match &bucket.destination {
            BucketDestination::Position(resource) => Some(resource),
            BucketDestination::Recipient(_) | BucketDestination::Hold => None,
        });
    intents.chain(buckets)
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "unit tests combine ? propagation with assert_eq! diagnostics"
)]
mod lifecycle_index_tests {
    use std::collections::{BTreeMap, BTreeSet};

    use alloy_primitives::{Address, B256, U256, address};
    use hpm_domain::{
        AccountStack, BlockRef, Chain, EoaAccount, EoaCode, ExecutableId, IntentId,
        ResourceAddress, ResourceTypeRef, RunId,
    };
    use hpm_execution_ir::model::{
        AbsorbsDecl, ApplyRun, BindingIdentity, BindingOrigin, BindingRecord, DestroyMode,
        Discovery, Finality, FundingMode, Fungibility, IdentityKind, InitialPolicy, Intent,
        IntentIndex, IntentKind, IntentSet, IntentStatus, Management, PLAN_ARTIFACT_SCHEMA,
        PendingKind, PendingRecord, PendingState, PlanApproval, PlanArtifact,
        RECORD_SCHEMA_VERSION, ReceiptRules, ResourceSpec, ResourceSpecs, RunState, StateOp,
        StateSnapshot,
    };

    use super::{
        BoundClaimsIndex, Pending, SpecLookup, Touched, chain_u8, eq_type_ref, hash_type_ref,
    };

    const HOLDER: Address = address!("0x1000000000000000000000000000000000000001");

    fn addr(name: &str) -> Result<ResourceAddress, String> {
        ResourceAddress::new(name, None).map_err(|e| format!("{e:?}"))
    }

    fn type_ref(idx: u8) -> ResourceTypeRef {
        ResourceTypeRef {
            module_source: format!("protocols/mod_{idx}.hcl"),
            module_sha256: B256::repeat_byte(idx.wrapping_add(1)),
            resource: format!("res_{idx}"),
        }
    }

    fn make_spec(tr: &ResourceTypeRef) -> ResourceSpec {
        ResourceSpec {
            type_ref: tr.clone(),
            identity: IdentityKind::Bound,
            fungibility: Fungibility::NonFungible,
            chains: BTreeSet::from([Chain::Base, Chain::Optimism]),
            attrs: BTreeMap::new(),
            transitions: BTreeSet::new(),
            followed_by: BTreeMap::new(),
            destroy: DestroyMode::Action,
            absorbs: AbsorbsDecl::Declared,
            discovery: Discovery::Declared,
            initial: InitialPolicy::Accepted,
            funding: FundingMode::Single,
        }
    }

    fn make_binding(
        ra: &ResourceAddress,
        tr: &ResourceTypeRef,
        chain: Chain,
        id: u64,
        management: Management,
    ) -> BindingRecord {
        BindingRecord {
            schema_version: RECORD_SCHEMA_VERSION,
            workspace: "fixture".to_owned(),
            address: ra.clone(),
            type_ref: tr.clone(),
            chain,
            holder: HOLDER,
            identity: BindingIdentity::Bound { id: U256::from(id) },
            management,
            origin: BindingOrigin::Imported { block: 1 },
            basis: None,
            last_intent: None,
            finality: Finality::Final,
            updated_at_block: 1,
            operators: None,
        }
    }

    fn make_run(id_byte: u8, state: RunState, resources: &[ResourceAddress]) -> ApplyRun {
        let run = RunId(B256::repeat_byte(id_byte));
        let intent = IntentId(B256::repeat_byte(id_byte));
        let intents = resources
            .iter()
            .enumerate()
            .map(|(i, ra)| Intent {
                index: IntentIndex(u32::try_from(i).unwrap_or(0)),
                kind: IntentKind::StateOnly(StateOp::Forget {
                    resource: ra.clone(),
                }),
                status: IntentStatus::Executable,
                inputs: Vec::new(),
            })
            .collect();
        ApplyRun {
            schema_version: RECORD_SCHEMA_VERSION,
            run,
            intent,
            artifact: PlanArtifact {
                schema: PLAN_ARTIFACT_SCHEMA.to_owned(),
                intent_id: intent,
                workspace: "fixture".to_owned(),
                desired_digest: B256::ZERO,
                mandate_hash: B256::ZERO,
                providers: Vec::new(),
                account: AccountStack::Eoa(EoaAccount {
                    address: HOLDER,
                    code: EoaCode::Empty,
                }),
                blocks: BTreeMap::from([(
                    Chain::Base,
                    BlockRef {
                        chain: Chain::Base,
                        number: 1,
                        hash: B256::ZERO,
                        parent_hash: B256::ZERO,
                        state_root: B256::ZERO,
                        timestamp: 1,
                    },
                )]),
                inputs_digest: B256::ZERO,
                intent_set: IntentSet {
                    intents,
                    buckets: Vec::new(),
                    spend_ceilings: BTreeMap::new(),
                },
                intents: Vec::new(),
                next_round: Vec::new(),
                executables: Vec::new(),
                simulation: Vec::new(),
                approval: PlanApproval {
                    intent_id: intent,
                    executables: Vec::new(),
                    fee_ceilings: BTreeMap::new(),
                    cancel_fee_ceilings: BTreeMap::new(),
                    expires_at_unix: 100,
                    digest: run,
                },
            },
            next_step: 0,
            state,
            started_at_unix: 1,
        }
    }

    fn make_pending(
        id_byte: u8,
        chain: Chain,
        kind: PendingKind,
        state: PendingState,
    ) -> PendingRecord {
        PendingRecord {
            schema_version: RECORD_SCHEMA_VERSION,
            executable: ExecutableId(B256::repeat_byte(id_byte)),
            run: RunId(B256::repeat_byte(id_byte)),
            intent: IntentId(B256::repeat_byte(id_byte)),
            step: 0,
            chain,
            holder: HOLDER,
            kind,
            rules: ReceiptRules::default(),
            spends: Vec::new(),
            state,
        }
    }

    #[test]
    fn spec_lookup_handles_empty_small_and_packed_tables() {
        let empty = ResourceSpecs::new();
        assert!(SpecLookup::build(&empty).get(&type_ref(0)).is_none());

        let mut specs = ResourceSpecs::new();
        for idx in 0u8..4 {
            let tr = type_ref(idx);
            specs.insert(tr.clone(), make_spec(&tr));
        }
        let small = SpecLookup::build(&specs);
        for idx in 0u8..4 {
            let tr = type_ref(idx);
            assert_eq!(small.get(&tr).map(|s| &s.type_ref), Some(&tr));
        }
        assert!(small.get(&type_ref(9)).is_none());

        for idx in 4u8..16 {
            let tr = type_ref(idx);
            specs.insert(tr.clone(), make_spec(&tr));
        }
        let packed = SpecLookup::build(&specs);
        for idx in 0u8..16 {
            let tr = type_ref(idx);
            assert_eq!(packed.get(&tr).map(|s| &s.type_ref), Some(&tr));
        }
        let mut wrong_source = type_ref(2);
        wrong_source.module_source = "protocols/other.hcl".to_owned();
        assert!(packed.get(&wrong_source).is_none());
        let mut wrong_digest = type_ref(2);
        wrong_digest.module_sha256 = B256::repeat_byte(0xFE);
        assert!(packed.get(&wrong_digest).is_none());
    }

    #[test]
    fn bound_claims_spills_type_interner_and_isolates_shared_and_unmanaged() -> Result<(), String> {
        let mut bindings = BTreeMap::new();
        for idx in 0u8..12 {
            let ra = addr(&format!("p_{idx:02}"))?;
            let tr = type_ref(idx);
            bindings.insert(
                ra.clone(),
                make_binding(&ra, &tr, Chain::Base, 42, Management::Managed),
            );
        }
        let unshared = BoundClaimsIndex::build(&bindings);
        assert!(!unshared.has_shared);
        for idx in 0u8..12 {
            let tr = type_ref(idx);
            assert!(
                unshared
                    .shared_positions(&tr, Chain::Base, U256::from(42u64))
                    .is_none()
            );
            let tid = unshared
                .types
                .find(hash_type_ref(&tr), |k| eq_type_ref(k, &tr))
                .ok_or_else(|| format!("missing interned type {idx}"))?;
            assert!(unshared.contains_for_type_id(tid, chain_u8(Chain::Base), U256::from(42u64)));
            assert!(!unshared.contains_for_type_id(
                tid,
                chain_u8(Chain::Optimism),
                U256::from(42u64)
            ));
        }

        // Add unmanaged + second managed binding on type 10, id 42 -> only the two managed
        // addresses appear in ascending order.
        let tr10 = type_ref(10);
        let unm = addr("a_unmanaged")?;
        let mgr2 = addr("z_managed_dup")?;
        bindings.insert(
            unm.clone(),
            make_binding(&unm, &tr10, Chain::Base, 42, Management::Unmanaged),
        );
        bindings.insert(
            mgr2.clone(),
            make_binding(&mgr2, &tr10, Chain::Base, 42, Management::Managed),
        );
        let shared = BoundClaimsIndex::build(&bindings);
        assert!(shared.has_shared);
        let expected = vec![addr("p_10")?, mgr2];
        assert_eq!(
            shared.shared_positions(&tr10, Chain::Base, U256::from(42u64)),
            Some(expected)
        );
        assert!(
            shared
                .shared_positions(&type_ref(11), Chain::Base, U256::from(42u64))
                .is_none()
        );
        Ok(())
    }

    #[test]
    fn touched_spills_pending_runs_and_positions_and_isolates_chain_fallback() -> Result<(), String>
    {
        let mut records = StateSnapshot::default();
        let mut addrs = Vec::new();
        for idx in 0u8..14 {
            addrs.push(addr(&format!("pos_{idx:02}"))?);
        }
        // 12 distinct outstanding pending runs (> INLINE_SMALL_CAP=8) touching 12 positions.
        for (i, ra) in addrs.iter().take(12).enumerate() {
            let id = u8::try_from(i).unwrap_or(0).wrapping_add(1);
            records
                .runs
                .push(make_run(id, RunState::Finished, core::slice::from_ref(ra)));
            records.pending.push(make_pending(
                id,
                Chain::Base,
                PendingKind::Approval,
                PendingState::Broadcast {
                    tx_hash: B256::repeat_byte(id),
                    nonce: u64::from(id),
                },
            ));
        }
        // Settled pending record for a missing run must NOT trigger chain fallback.
        records.pending.push(make_pending(
            0xE0,
            Chain::Optimism,
            PendingKind::Approval,
            PendingState::Settled { block: 5 },
        ));
        // Duplicate active run (not in pending) should touch pos_12 once.
        let p12 = addrs
            .get(12)
            .ok_or_else(|| "missing pos_12".to_owned())?
            .clone();
        let p13 = addrs
            .get(13)
            .ok_or_else(|| "missing pos_13".to_owned())?
            .clone();
        records.runs.push(make_run(
            0xAA,
            RunState::Active,
            core::slice::from_ref(&p12),
        ));
        records.runs.push(make_run(
            0xAA,
            RunState::Active,
            core::slice::from_ref(&p13),
        ));

        let touched = Touched::new(&records);
        for ra in addrs.iter().take(13) {
            assert_eq!(touched.touches(ra, Chain::Base), Pending::Yes);
        }
        assert_eq!(touched.touches(&p13, Chain::Base), Pending::No);
        assert_eq!(touched.touches(&p13, Chain::Optimism), Pending::No);

        // Missing outstanding Approval on Optimism falls back to touching all of Optimism only.
        records.pending.push(make_pending(
            0xF1,
            Chain::Optimism,
            PendingKind::Approval,
            PendingState::Written {
                signed_tx_hash: Some(B256::repeat_byte(0xF1)),
            },
        ));
        let touched2 = Touched::new(&records);
        assert_eq!(touched2.touches(&p13, Chain::Base), Pending::No);
        assert_eq!(touched2.touches(&p13, Chain::Optimism), Pending::Yes);
        Ok(())
    }
}
