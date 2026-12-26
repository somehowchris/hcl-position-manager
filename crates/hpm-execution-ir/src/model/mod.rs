//! Data-only model of the schema 2.0.0 desired-state engine (design §4.2).
//!
//! These types are the contract between `hpm-hcl`, `hpm-flow`, `hpm-runtime`, `hpm-lowering`,
//! `hpm-sim` and `hpm-exec`: they carry no I/O, no `dyn` and no panics, and every collection is
//! a `BTreeMap`, `BTreeSet` or `Vec`, so iteration order is deterministic.
//!
//! - **JSON.** Every type round-trips through `serde_json`. A map keyed by anything but a
//!   `String`, a [`ResourceAddress`], an [`AttrName`] or a [`PoolKindSlug`] (whose serde form
//!   is their text) is written as a sorted list of `[key, value]` pairs through
//!   [`serde_pairs`]; a map keyed by text is a JSON object read through
//!   [`serde_pairs::unique_object`]. Both refuse a repeated key. A `u128` amount is written as
//!   the same `"0x…"` quantity as a `U256` ([`serde_u128`]).
//! - **Validated types.** [`AttrName`], [`ArgPath`], [`PoolKindSlug`] and [`WeightMap`]
//!   deserialise only through their validating constructors, because `hpm apply` reads a plan
//!   artefact from an untrusted file; [`Inventory`] and [`InventoryEntry`] cannot be
//!   deserialised at all.
//! - **Digests.** A value that enters a digest implements [`WriteCanonical`]. Chains are written
//!   by numeric id and maps keyed by a chain or an asset are written in numeric chain-id order,
//!   never in Rust declaration order: [`write_map`] accepts only a [`CanonicalKey`], and every
//!   other map goes through [`write_map_by`] with [`asset_order`] or the chain id. A set held in
//!   a `Vec` is written sorted ([`write_sorted`]).

#![deny(clippy::arithmetic_side_effects)]

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{Address, B256, Bytes, I256, U256};
use hpm_domain::{
    AccountCode, AssetId, AssetKind, Bps, CanonicalWriter, Chain, EarmarkKey, MandateV2, PolicyId,
    ResourceAddress, ResourceTypeRef, SafePin,
};

pub mod abi;
pub mod approval;
pub mod desired;
pub mod enforcement;
pub mod executable;
pub mod intent;
pub mod inventory;
pub mod observed;
pub mod plan;
pub mod read;
pub mod receipt;
pub mod receipt_decode;
pub mod resource;
pub mod serde_pairs;
pub mod state;
pub mod transition;

pub use abi::{AbiScalar, AbiShape};
pub use approval::{
    ApprovedExecutable, BalanceChange, FeeCeiling, FlowDirection, FlowView, GateCertificate,
    IntentView, IntentViewKind, PLAN_ARTIFACT_SCHEMA, PlanApproval, PlanArtifact, StepSimulation,
};
pub use desired::{
    AccountDecl, AttrName, AttrNameError, AttrValue, CompiledPolicy, DesiredResource, DesiredState,
    Destination, DistributionLeg, InitialFunding, LegWeights, MinBucket, ObjectField, ObjectValue,
    Reserve, TermSpec, Trigger, Unmatched, WeightMap, WeightMapError,
};
pub use enforcement::{
    ArgPath, ArgPathError, ArgStep, ArgSteps, BoundKind, BoundSource, DeclaredBound,
    EnforcementMode, GuardCheckRef, GuardSection, SimOnlyReason, StepBound,
};
pub use executable::{
    BalanceCheckSpec, BoundCall, CommandBatchSpec, CommandField, CommandLayout,
    EligibilityPredicate, EligibilityTemplate, Envelope, EoaTx, LegKind, MultiSendCall, PerLegSpec,
    PoolKindSlug, PoolKindSlugError, ReadBackSpec, ReadTemplate, SafeExecutable, SafeTx,
    SealedExecutable, SwapBatchSpec, SwapLegSpec, VenueKind, VenueSpec,
};
pub use intent::{
    Bucket, BucketDestination, BucketId, BucketInput, BucketTarget, Intent, IntentIndex,
    IntentKind, IntentSet, IntentStatus, NextRoundReason, ProjectedKey, ReleaseReason, RoundOpener,
    RoundPlan, StateOp, SwapGroup, SwapIntent, TransferIntent,
};
pub use inventory::{Free, Inventory, InventoryEntry, InventoryHold, InventoryKey, ReservePolicy};
pub use observed::{
    AbsorbTarget, AccountObservation, CanaryProbe, CanaryRead, ChainObservation, ChainRulesProbe,
    CodeIdentity, CustomDrift, Holding, ManifestProxyEvidence, NftCustody, Observed, ObservedAttr,
    ObservedState, ObservedWeights, PrecompileClass, PriceSource, ReadEntry, ReadValues,
    ReferencePrice, ResourceObservation, VerifiedDiamondFacet,
};
pub use plan::{
    Credit, HolderRef, PlanInputs, RouteAnswer, RouteAnswers, RouteQuery, RouteQueryId,
    RouteQueryKind, VenueSeeds, YieldClassMap,
};
pub use read::{AbiValue, ReadBatch, ReadCall, ReadCallId, ReadKind, ReadOutcome, ReadResult};
pub use receipt::{IdBindingRule, OutputRule, Proceed, ReceiptRules, YieldRule};
pub use receipt_decode::{DecodableLog, DecodeError, DecodedLogs, SwapSurplus, decode_logs};
pub use resource::{
    AbsorbsDecl, Accrual, AttrKind, AttrRole, AttrSpec, DestroyMode, Discovery, FundingMode,
    Fungibility, IdentityKind, InitialPolicy, MinChange, ResourceSpec, ResourceSpecs,
    TransitionKey,
};
pub use state::{
    ApplyRun, BindingIdentity, BindingOrigin, BindingRecord, DropReason, EarmarkKind,
    EarmarkRecord, EarmarkSpend, EarmarkState, ExportNonce, Finality, Management, OperatorScan,
    PendingKind, PendingRecord, PendingState, RECORD_SCHEMA_VERSION, RunState, SpendDestination,
    StateSnapshot,
};
pub use transition::{
    AmountSource, ApprovalSpec, ChangeReason, Completion, Enforced, FlowAmount, FlowSpec,
    GateOutcome, PairSplit, PreconditionOutcome, RateKind, RecipeHandle, RequestQuantity,
    ResolvedTransition, Reversibility, TokenStandard, TransitionRequest, YieldAsset, YieldClass,
    YieldSpec,
};

/// A model value that enters a digest.
///
/// Implementations write a fixed field order with a one-byte tag before each enum variant's
/// payload and a `u32` count before each collection, so distinct values never share an
/// encoding. Maps are written by the digest that owns them, through order-aware helpers, because
/// a derived `Ord` over [`Chain`] follows declaration order rather than chain id.
pub trait WriteCanonical {
    /// Writes this value into `w`.
    fn write_canonical(&self, w: &mut CanonicalWriter);
}

impl WriteCanonical for bool {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_u8(u8::from(*self));
    }
}

impl WriteCanonical for u8 {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_u8(*self);
    }
}

impl WriteCanonical for u16 {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_u16(*self);
    }
}

impl WriteCanonical for u32 {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_u32(*self);
    }
}

impl WriteCanonical for u64 {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_u64(*self);
    }
}

impl WriteCanonical for u128 {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_u128(*self);
    }
}

/// Two's-complement little-endian bytes, the width of the value.
impl WriteCanonical for i32 {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_u32(u32::from_le_bytes(self.to_le_bytes()));
    }
}

impl WriteCanonical for str {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_str(self);
    }
}

impl WriteCanonical for String {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_str(self);
    }
}

impl WriteCanonical for Address {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_address(*self);
    }
}

impl WriteCanonical for B256 {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_b256(*self);
    }
}

impl WriteCanonical for U256 {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_u256(*self);
    }
}

/// Two's-complement big-endian 32 bytes.
impl WriteCanonical for I256 {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_u256(self.into_raw());
    }
}

impl WriteCanonical for Bytes {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_bytes(self);
    }
}

/// The numeric chain id.
impl WriteCanonical for Chain {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_u64(self.chain_id().0);
    }
}

/// Chain id, then `0` for the native asset or `1` and the token address (the layout of
/// `MandateV2::canonical_hash`).
impl WriteCanonical for AssetId {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_u64(self.chain.chain_id().0);
        match self.kind {
            AssetKind::Native => {
                w.write_u8(0);
            }
            AssetKind::Erc20(token) => {
                w.write_u8(1).write_address(token);
            }
        }
    }
}

impl WriteCanonical for Bps {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_u32(self.raw());
    }
}

/// The display text (`position.<name>` or `position.<name>["<key>"]`).
impl WriteCanonical for ResourceAddress {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        // The inherent hpm-domain method, which takes precedence over this trait method.
        Self::write_canonical(self, w);
    }
}

impl WriteCanonical for ResourceTypeRef {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        // The inherent hpm-domain method, which takes precedence over this trait method.
        Self::write_canonical(self, w);
    }
}

impl WriteCanonical for AccountCode {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        // The inherent hpm-domain method, which takes precedence over this trait method.
        Self::write_canonical(self, w);
    }
}

impl WriteCanonical for SafePin {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        // The inherent hpm-domain method, which takes precedence over this trait method.
        Self::write_canonical(self, w);
    }
}

/// Chain id, transaction hash, log index, leg and part (hpm-domain's own layout).
impl WriteCanonical for EarmarkKey {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        // The inherent hpm-domain method, which takes precedence over this trait method.
        Self::write_canonical(self, w);
    }
}

impl WriteCanonical for PolicyId {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_b256(self.0);
    }
}

/// The mandate's own canonical hash (`hpm.dev/v2/mandate`).
impl WriteCanonical for MandateV2 {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_b256(self.canonical_hash());
    }
}

/// `0`, or `1` followed by the value.
impl<T: WriteCanonical> WriteCanonical for Option<T> {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        match self {
            None => {
                w.write_u8(0);
            }
            Some(value) => {
                w.write_u8(1);
                value.write_canonical(w);
            }
        }
    }
}

/// A `u32` count, then each element in order.
impl<T: WriteCanonical> WriteCanonical for [T] {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_len(self.len());
        for item in self {
            item.write_canonical(w);
        }
    }
}

impl<T: WriteCanonical> WriteCanonical for Vec<T> {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        self.as_slice().write_canonical(w);
    }
}

impl<T: WriteCanonical + ?Sized> WriteCanonical for Box<T> {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        T::write_canonical(self, w);
    }
}

impl<A: WriteCanonical, B: WriteCanonical> WriteCanonical for (A, B) {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        self.0.write_canonical(w);
        self.1.write_canonical(w);
    }
}

impl<A: WriteCanonical, B: WriteCanonical, C: WriteCanonical> WriteCanonical for (A, B, C) {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        self.0.write_canonical(w);
        self.1.write_canonical(w);
        self.2.write_canonical(w);
    }
}

/// A key whose `Ord` is its canonical order, so [`write_map`] may write a map in key order.
///
/// Text, addresses, hashes and integers order by value. A [`Chain`] or an [`AssetId`] does not:
/// its derived `Ord` follows Rust declaration order (Base, 8453, sorts before Optimism, 10), so
/// neither implements this trait, nor does a tuple that holds one, and a map keyed by them goes
/// through [`write_map_by`] with [`asset_order`] or the chain id. The trait is sealed: the set of
/// canonical keys is part of every digest's layout.
pub trait CanonicalKey: WriteCanonical + Ord + sealed::Sealed {}

mod sealed {
    //! Seals [`CanonicalKey`](super::CanonicalKey).

    /// Implemented exactly for the canonical key types.
    pub trait Sealed {}
}

/// Implements [`CanonicalKey`] for types whose `Ord` is their canonical order.
macro_rules! canonical_keys {
    ($($key:ty),* $(,)?) => {
        $(
            impl sealed::Sealed for $key {}
            impl CanonicalKey for $key {}
        )*
    };
}

canonical_keys!(
    u8,
    VerifiedDiamondFacet,
    u16,
    u32,
    u64,
    String,
    Address,
    B256,
    U256,
    AttrName,
    BucketId,
    EarmarkKey,
    PolicyId,
    PoolKindSlug,
    ReadCallId,
    ResourceAddress,
    ResourceTypeRef,
    RouteQueryId,
);

impl<A: CanonicalKey, B: CanonicalKey> sealed::Sealed for (A, B) {}
impl<A: CanonicalKey, B: CanonicalKey> CanonicalKey for (A, B) {}
impl<A: CanonicalKey, B: CanonicalKey, C: CanonicalKey> sealed::Sealed for (A, B, C) {}
impl<A: CanonicalKey, B: CanonicalKey, C: CanonicalKey> CanonicalKey for (A, B, C) {}

/// Writes a `u32` count, then each entry in the map's own key order.
///
/// The key must be a [`CanonicalKey`]: a map keyed by a [`Chain`] or an [`AssetId`] does not
/// compile here and goes through [`write_map_by`].
///
/// ```
/// use std::collections::BTreeMap;
///
/// use alloy_primitives::Address;
/// use hpm_domain::CanonicalWriter;
/// use hpm_execution_ir::model::write_map;
///
/// let mut w = CanonicalWriter::new("doc");
/// write_map(&mut w, &BTreeMap::from([(Address::ZERO, 1_u64)]));
/// ```
///
/// ```compile_fail
/// use std::collections::BTreeMap;
///
/// use hpm_domain::{CanonicalWriter, Chain};
/// use hpm_execution_ir::model::write_map;
///
/// let mut w = CanonicalWriter::new("doc");
/// write_map(&mut w, &BTreeMap::from([(Chain::Base, 1_u64)]));
/// ```
pub fn write_map<K: CanonicalKey, V: WriteCanonical>(
    w: &mut CanonicalWriter,
    map: &BTreeMap<K, V>,
) {
    w.write_len(map.len());
    for (key, value) in map {
        key.write_canonical(w);
        value.write_canonical(w);
    }
}

/// Maximum number of unsorted items sorted in-place on the stack before falling back to a heap
/// `Vec` (covers all supported `Chain` variants and small unsorted sets with zero allocations).
const SMALL_STACK_SORT_CAP: usize = 8;

/// Writes a `u32` count, then each entry ordered by `order`, which must be injective on the
/// map's keys.
///
/// This is how a map keyed by a chain or an asset is written in numeric chain-id order, for
/// example the `(chain, asset)` spend ceilings of an intent set:
///
/// ```
/// use std::collections::BTreeMap;
///
/// use alloy_primitives::U256;
/// use hpm_domain::{AssetId, CanonicalWriter, Chain};
/// use hpm_execution_ir::model::{asset_order, write_map_by};
///
/// let ceilings = BTreeMap::from([
///     ((Chain::Base, AssetId::native(Chain::Base)), U256::from(2)),
///     ((Chain::Optimism, AssetId::native(Chain::Optimism)), U256::from(1)),
/// ]);
/// let mut w = CanonicalWriter::new("doc");
/// write_map_by(&mut w, &ceilings, |&(chain, asset)| {
///     (chain.chain_id().0, asset_order(&asset))
/// });
/// ```
pub fn write_map_by<K, V, O>(w: &mut CanonicalWriter, map: &BTreeMap<K, V>, order: impl Fn(&K) -> O)
where
    K: WriteCanonical,
    V: WriteCanonical,
    O: Ord,
{
    let mut iter = map.iter();
    let already_sorted = if let Some((first_key, _)) = iter.next() {
        let mut prev = order(first_key);
        let mut sorted = true;
        for (key, _) in iter {
            let cur = order(key);
            if cur < prev {
                sorted = false;
                break;
            }
            prev = cur;
        }
        sorted
    } else {
        true
    };
    if already_sorted {
        w.write_len(map.len());
        for (key, value) in map {
            key.write_canonical(w);
            value.write_canonical(w);
        }
        return;
    }

    if map.len() <= SMALL_STACK_SORT_CAP
        && let Some(first) = map.iter().next()
    {
        let mut stack = [first; SMALL_STACK_SORT_CAP];
        let mut len = 0_usize;
        for (slot, entry) in stack.iter_mut().zip(map.iter()) {
            *slot = entry;
            len = len.saturating_add(1);
        }
        if let Some(entries) = stack.get_mut(..len) {
            entries.sort_by_key(|&(key, _)| order(key));
            w.write_len(entries.len());
            for &(key, value) in entries.iter() {
                key.write_canonical(w);
                value.write_canonical(w);
            }
            return;
        }
    }

    let mut entries: Vec<(&K, &V)> = map.iter().collect();
    entries.sort_by_key(|&(key, _)| order(key));
    w.write_len(entries.len());
    for (key, value) in entries {
        key.write_canonical(w);
        value.write_canonical(w);
    }
}

/// Writes a `u32` count, then the elements in ascending order: the canonical form of a set held
/// in a `Vec`, so the order a producer collected it in never reaches a digest.
pub fn write_sorted<T: CanonicalKey>(w: &mut CanonicalWriter, items: &[T]) {
    if items.is_sorted() {
        w.write_len(items.len());
        for item in items {
            item.write_canonical(w);
        }
        return;
    }

    if items.len() <= SMALL_STACK_SORT_CAP
        && let Some(first) = items.first()
    {
        let mut stack = [first; SMALL_STACK_SORT_CAP];
        let mut len = 0_usize;
        for (slot, item) in stack.iter_mut().zip(items.iter()) {
            *slot = item;
            len = len.saturating_add(1);
        }
        if let Some(sorted) = stack.get_mut(..len) {
            sorted.sort_unstable();
            w.write_len(sorted.len());
            for item in sorted.iter() {
                item.write_canonical(w);
            }
            return;
        }
    }

    let mut sorted: Vec<&T> = items.iter().collect();
    sorted.sort_unstable();
    w.write_len(sorted.len());
    for item in sorted {
        item.write_canonical(w);
    }
}

/// Writes a `u32` count, then the chain ids in ascending numeric order.
pub fn write_chain_set(w: &mut CanonicalWriter, chains: &BTreeSet<Chain>) {
    if chains.len() <= SMALL_STACK_SORT_CAP {
        let mut stack = [0_u64; SMALL_STACK_SORT_CAP];
        let mut len = 0_usize;
        for (slot, chain) in stack.iter_mut().zip(chains.iter()) {
            *slot = chain.chain_id().0;
            len = len.saturating_add(1);
        }
        if let Some(ids) = stack.get_mut(..len) {
            ids.sort_unstable();
            w.write_len(ids.len());
            for &id in ids.iter() {
                w.write_u64(id);
            }
            return;
        }
    }

    let mut ids: Vec<u64> = chains.iter().map(|chain| chain.chain_id().0).collect();
    ids.sort_unstable();
    w.write_len(ids.len());
    for id in ids {
        w.write_u64(id);
    }
}

/// Canonical order of an asset: numeric chain id, then the native asset before every token,
/// tokens by address. It is the order of the asset's canonical encoding.
#[must_use]
pub const fn asset_order(asset: &AssetId) -> (u64, Option<Address>) {
    let token = match asset.kind {
        AssetKind::Native => None,
        AssetKind::Erc20(token) => Some(token),
    };
    (asset.chain.chain_id().0, token)
}

pub mod serde_u128 {
    //! Serde codec for a `u128` amount: the `"0x…"` quantity string alloy writes for a
    //! [`U256`].
    //!
    //! Every amount in the model then has one JSON form, and none becomes a lossy float when a
    //! consumer reads the artefact through `serde_json::Value` or JavaScript. Reading accepts
    //! what a `U256` accepts and refuses a value above `u128::MAX`.
    //!
    //! ```
    //! #[derive(serde::Serialize, serde::Deserialize)]
    //! struct Fee {
    //!     #[serde(with = "hpm_execution_ir::model::serde_u128")]
    //!     max_fee_per_gas: u128,
    //! }
    //!
    //! let text = serde_json::to_string(&Fee { max_fee_per_gas: 255 })?;
    //! assert_eq!(text, r#"{"max_fee_per_gas":"0xff"}"#);
    //! let wide = r#"{"max_fee_per_gas":"0x100000000000000000000000000000000"}"#;
    //! assert!(serde_json::from_str::<Fee>(wide).is_err());
    //! # Ok::<(), serde_json::Error>(())
    //! ```

    use alloy_primitives::U256;
    use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

    /// Writes `value` as a `0x` quantity.
    ///
    /// # Errors
    ///
    /// Returns the serializer's error.
    pub fn serialize<S: Serializer>(value: &u128, serializer: S) -> Result<S::Ok, S::Error> {
        U256::from(*value).serialize(serializer)
    }

    /// Reads a quantity that fits in a `u128`.
    ///
    /// # Errors
    ///
    /// Returns a deserialisation error if the input is not a quantity or exceeds `u128::MAX`.
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u128, D::Error> {
        let wide = U256::deserialize(deserializer)?;
        u128::try_from(wide)
            .map_err(|_| de::Error::custom(format_args!("quantity {wide} exceeds u128")))
    }
}

/// `[A-Za-z_][A-Za-z0-9_]*`, the identifier rule of position, attribute and argument names.
pub(crate) fn is_identifier(text: &str) -> bool {
    let mut bytes = text.bytes();
    bytes
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

#[cfg(test)]
mod strategies {
    //! Proptest strategies for the primitives every model type is built from.

    use alloy_primitives::{Address, B256, Bytes, U256};
    use hpm_domain::{AssetId, Bps, Chain, ResourceAddress, ResourceTypeRef, UnavailableReason};
    use proptest::prelude::*;
    use proptest::sample::select;

    use super::AttrName;

    pub(super) fn chain() -> impl Strategy<Value = Chain> {
        select(Chain::ALL.to_vec())
    }

    pub(super) fn address() -> impl Strategy<Value = Address> {
        any::<[u8; 20]>().prop_map(Address::from)
    }

    pub(super) fn b256() -> impl Strategy<Value = B256> {
        any::<[u8; 32]>().prop_map(B256::from)
    }

    pub(super) fn u256() -> impl Strategy<Value = U256> {
        prop_oneof![
            any::<u64>().prop_map(U256::from),
            any::<[u8; 32]>().prop_map(U256::from_be_bytes),
        ]
    }

    pub(super) fn bytes() -> impl Strategy<Value = Bytes> {
        proptest::collection::vec(any::<u8>(), 0..12).prop_map(Bytes::from)
    }

    pub(super) fn text() -> impl Strategy<Value = String> {
        "[a-z0-9 _.-]{0,12}"
    }

    pub(super) fn asset() -> impl Strategy<Value = AssetId> {
        (chain(), proptest::option::of(address())).prop_map(|(chain, token)| {
            token.map_or_else(
                || AssetId::native(chain),
                |token| AssetId::erc20(chain, token),
            )
        })
    }

    pub(super) fn bps() -> impl Strategy<Value = Bps> {
        (0_u32..=10_000).prop_map(|raw| Bps::new(raw).expect("in range"))
    }

    pub(super) fn resource_address() -> impl Strategy<Value = ResourceAddress> {
        (
            "[a-z_][a-z0-9_]{0,6}",
            proptest::option::of("[A-Za-z0-9_-]{1,6}"),
        )
            .prop_map(|(name, key)| {
                ResourceAddress::new(&name, key.as_deref()).expect("valid by construction")
            })
    }

    pub(super) fn type_ref() -> impl Strategy<Value = ResourceTypeRef> {
        ("[a-z/]{1,12}\\.hcl", b256(), "[a-z_]{1,8}").prop_map(
            |(module_source, module_sha256, resource)| ResourceTypeRef {
                module_source,
                module_sha256,
                resource,
            },
        )
    }

    pub(super) fn attr_name() -> impl Strategy<Value = AttrName> {
        "[a-z_][a-z0-9_]{0,8}".prop_map(|name| AttrName::new(&name).expect("valid by construction"))
    }
    pub(super) fn unavailable_reason() -> impl Strategy<Value = UnavailableReason> {
        select(vec![
            UnavailableReason::RpcTimeout,
            UnavailableReason::ArchiveUnavailable,
            UnavailableReason::ViewCallReverted,
            UnavailableReason::MissingWitness,
            UnavailableReason::CodePin,
        ])
    }
}

#[cfg(test)]
mod json {
    //! `serde_json` round-trip helpers shared by the model tests.

    use serde::Serialize;
    use serde::de::DeserializeOwned;

    /// Serialises `value`, reads it back, and checks that a second serialisation is
    /// byte-identical, so the JSON form is canonical as well as lossless.
    pub(super) fn round_trip<T>(value: &T) -> T
    where
        T: Serialize + DeserializeOwned,
    {
        let text = serde_json::to_string(value).expect("serialises");
        let back: T = serde_json::from_str(&text).expect("deserialises");
        let again = serde_json::to_string(&back).expect("serialises again");
        assert_eq!(text, again, "JSON form is canonical");
        back
    }

    /// Whether `text` is refused as a `T`.
    pub(super) fn refuses<T: DeserializeOwned>(text: &str) -> bool {
        serde_json::from_str::<T>(text).is_err()
    }
}

#[cfg(test)]
mod canonical_stream_tests {
    use std::collections::{BTreeMap, BTreeSet};

    use alloy_primitives::{Address, B256, U256};
    use hpm_domain::{AssetId, CanonicalWriter, Chain};
    use proptest::prelude::*;

    use super::{
        CanonicalKey, SMALL_STACK_SORT_CAP, WriteCanonical, asset_order, write_chain_set,
        write_map_by, write_sorted,
    };

    fn digest_map_by_ref<K, V, O>(map: &BTreeMap<K, V>, order: impl Fn(&K) -> O) -> B256
    where
        K: WriteCanonical,
        V: WriteCanonical,
        O: Ord,
    {
        let mut w = CanonicalWriter::new("test/map_by");
        let mut entries: Vec<(&K, &V)> = map.iter().collect();
        entries.sort_by_key(|&(key, _)| order(key));
        w.write_len(entries.len());
        for (key, value) in entries {
            key.write_canonical(&mut w);
            value.write_canonical(&mut w);
        }
        w.finalize()
    }

    fn digest_map_by_fast<K, V, O>(map: &BTreeMap<K, V>, order: impl Fn(&K) -> O) -> B256
    where
        K: WriteCanonical,
        V: WriteCanonical,
        O: Ord,
    {
        let mut w = CanonicalWriter::new("test/map_by");
        write_map_by(&mut w, map, order);
        w.finalize()
    }

    fn digest_sorted_ref<T: CanonicalKey>(items: &[T]) -> B256 {
        let mut w = CanonicalWriter::new("test/sorted");
        let mut sorted: Vec<&T> = items.iter().collect();
        sorted.sort_unstable();
        w.write_len(sorted.len());
        for item in sorted {
            item.write_canonical(&mut w);
        }
        w.finalize()
    }

    fn digest_sorted_fast<T: CanonicalKey>(items: &[T]) -> B256 {
        let mut w = CanonicalWriter::new("test/sorted");
        write_sorted(&mut w, items);
        w.finalize()
    }

    fn digest_chain_set_ref(chains: &BTreeSet<Chain>) -> B256 {
        let mut w = CanonicalWriter::new("test/chains");
        let mut ids: Vec<u64> = chains.iter().map(|chain| chain.chain_id().0).collect();
        ids.sort_unstable();
        w.write_len(ids.len());
        for id in ids {
            w.write_u64(id);
        }
        w.finalize()
    }

    fn digest_chain_set_fast(chains: &BTreeSet<Chain>) -> B256 {
        let mut w = CanonicalWriter::new("test/chains");
        write_chain_set(&mut w, chains);
        w.finalize()
    }

    fn addr(seed: u64) -> Address {
        let mut bytes = [0_u8; 20];
        if let Some(tail) = bytes.get_mut(12..20) {
            tail.copy_from_slice(&seed.to_be_bytes());
        }
        Address::from(bytes)
    }

    #[test]
    fn write_map_by_matches_reference_across_sorted_small_unsorted_and_large_unsorted() {
        // 1. Empty, singleton, and multi-entry already-sorted maps (0-alloc fast path).
        for count in [0_usize, 1, 2, SMALL_STACK_SORT_CAP, 32] {
            let mut map = BTreeMap::new();
            for i in 0..count {
                let idx = u64::try_from(i).expect("small index");
                let asset = if i == 0 {
                    AssetId::native(Chain::Base)
                } else {
                    AssetId::erc20(Chain::Base, addr(idx))
                };
                map.insert(asset, U256::from(idx));
            }
            assert_eq!(
                digest_map_by_fast(&map, asset_order),
                digest_map_by_ref(&map, asset_order),
                "already-sorted map len={count} must match reference"
            );
        }

        // 2. Unsorted small maps (`<= SMALL_STACK_SORT_CAP`, stack-sort path) AND unsorted large
        //    maps (`> SMALL_STACK_SORT_CAP`, heap fallback path).
        let reverse_order = |k: &u64| u64::MAX.saturating_sub(*k);
        for count in [
            2_usize,
            3,
            4,
            SMALL_STACK_SORT_CAP,
            SMALL_STACK_SORT_CAP.saturating_add(1),
            16,
            64,
        ] {
            let mut map = BTreeMap::new();
            for i in 0..count {
                let idx = u64::try_from(i).expect("small index");
                map.insert(idx, U256::from(idx.saturating_mul(17)));
            }
            assert_eq!(
                digest_map_by_fast(&map, reverse_order),
                digest_map_by_ref(&map, reverse_order),
                "reverse-ordered map len={count} must match reference"
            );
        }

        // 3. Multi-chain `Chain` and `AssetId` maps (covers `ObservedState::chains` & cross-chain
        //    maps where `BTreeMap` order differs from numeric `chain_id` order).
        let mut by_chain = BTreeMap::new();
        for (i, chain) in Chain::ALL.into_iter().enumerate() {
            by_chain.insert(chain, U256::from(u64::try_from(i).expect("idx")));
        }
        assert_eq!(
            digest_map_by_fast(&by_chain, |c| c.chain_id().0),
            digest_map_by_ref(&by_chain, |c| c.chain_id().0)
        );

        let mut multi_chain_assets = BTreeMap::new();
        for i in 0_u64..20 {
            let chain_idx = usize::try_from(i).expect("idx") % Chain::ALL.len();
            let chain = Chain::ALL.get(chain_idx).copied().expect("chain");
            let asset = if i < 4 {
                AssetId::native(chain)
            } else {
                AssetId::erc20(chain, addr(100_u64.saturating_add(i)))
            };
            multi_chain_assets.insert(asset, U256::from(i));
        }
        assert_eq!(
            digest_map_by_fast(&multi_chain_assets, asset_order),
            digest_map_by_ref(&multi_chain_assets, asset_order)
        );
    }

    #[test]
    fn write_sorted_matches_reference_across_sorted_small_unsorted_and_large_unsorted() {
        // Already-sorted slices (including empty, singleton, duplicates, and >8).
        for items in [
            vec![],
            vec![addr(1)],
            vec![addr(1), addr(2), addr(2), addr(9)],
            (0_u64..32).map(addr).collect(),
        ] {
            assert_eq!(digest_sorted_fast(&items), digest_sorted_ref(&items));
        }

        // Unsorted slices spanning `<= 8` (stack sort) and `> 8` (Vec fallback), plus exact
        // order-independence vs the pre-sorted slice.
        for count in [
            2_usize,
            4,
            SMALL_STACK_SORT_CAP,
            SMALL_STACK_SORT_CAP.saturating_add(1),
            16,
            40,
        ] {
            let descending: Vec<Address> = (0..count)
                .rev()
                .map(|i| addr(u64::try_from(i).expect("idx")))
                .collect();
            let mut ascending = descending.clone();
            ascending.sort_unstable();
            let fast_desc = digest_sorted_fast(&descending);
            let fast_asc = digest_sorted_fast(&ascending);
            let ref_desc = digest_sorted_ref(&descending);
            assert_eq!(
                fast_desc, ref_desc,
                "descending len={count} matches reference"
            );
            assert_eq!(fast_desc, fast_asc, "len={count} is order-independent");
        }
    }

    #[test]
    fn write_chain_set_matches_reference_for_all_subsets() {
        let total_subsets = 1_usize << Chain::ALL.len();
        for mask in 0..total_subsets {
            let mut set = BTreeSet::new();
            for (bit, chain) in Chain::ALL.into_iter().enumerate() {
                if (mask & (1_usize << bit)) != 0 {
                    set.insert(chain);
                }
            }
            assert_eq!(
                digest_chain_set_fast(&set),
                digest_chain_set_ref(&set),
                "subset mask={mask:#b} must match reference"
            );
        }
    }

    proptest! {
        #[test]
        fn canonical_stream_helpers_are_order_independent_and_match_reference(
            raw in prop::collection::vec(any::<u64>(), 0..=24)
        ) {
            let mut sorted_vec = raw.clone();
            sorted_vec.sort_unstable();
            prop_assert_eq!(digest_sorted_fast(&raw), digest_sorted_ref(&raw));
            prop_assert_eq!(digest_sorted_fast(&raw), digest_sorted_fast(&sorted_vec));

            let mut forward_map = BTreeMap::new();
            let mut reverse_map = BTreeMap::new();
            for (idx, val) in raw.iter().copied().enumerate() {
                let k = u64::try_from(idx).expect("idx");
                forward_map.insert(k, U256::from(val));
                reverse_map.insert(k, U256::from(val));
            }
            // Non-monotonic injective permutation key `(k ^ 0x5555)` exercises unsorted paths.
            let perm = |k: &u64| *k ^ 0x5555_u64;
            prop_assert_eq!(
                digest_map_by_fast(&forward_map, perm),
                digest_map_by_ref(&reverse_map, perm)
            );
        }
    }
}
