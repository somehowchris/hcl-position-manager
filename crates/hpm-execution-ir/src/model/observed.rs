//! Observation: everything read at the pinned blocks of one plan (design §4.2 "Observation").
//!
//! Every observed value is an [`Observed`], whose only states are `Known` and `Unavailable`. A
//! read failure is `Unavailable`, never zero, and anything that needs an unavailable value fails
//! closed (`E6001`). `hpm-domain`'s five-state [`Known`] cannot be stored here, so no stale value
//! or wall-clock time reaches [`ObservedState::digest`].

use std::collections::{BTreeMap, btree_map};

use alloy_primitives::{Address, B256, Bytes, U256};
use hpm_domain::{
    AccountCode, AssetId, BlockRef, CanonicalWriter, Chain, Known, ResourceAddress, SafePin,
    UnavailableReason,
};
use serde::{Deserialize, Deserializer, Serialize, de};

use super::{
    AttrName, AttrValue, CanonicalKey, ReadCallId, WriteCanonical, asset_order, serde_pairs,
    serde_u128, write_map, write_map_by, write_sorted,
};
use crate::model::read::AbiValue;

/// A value read at the pinned block, or the reason it could not be read.
#[expect(
    clippy::exhaustive_enums,
    reason = "the only two states a v2 observation can hold"
)]
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Observed<T> {
    /// Read at the pinned block.
    Known(T),
    /// Not read; never equal to any known value, zero included.
    Unavailable(UnavailableReason),
}

impl<T> Observed<T> {
    /// The value, if it was read.
    #[must_use]
    pub const fn known(&self) -> Option<&T> {
        match self {
            Self::Known(value) => Some(value),
            Self::Unavailable(_) => None,
        }
    }

    /// Applies `f` to a known value.
    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> Observed<U> {
        match self {
            Self::Known(value) => Observed::Known(f(value)),
            Self::Unavailable(reason) => Observed::Unavailable(reason),
        }
    }

    /// The value, or the reason it is unavailable.
    ///
    /// # Errors
    ///
    /// Returns the [`UnavailableReason`] of an unavailable value.
    pub fn into_result(self) -> Result<T, UnavailableReason> {
        match self {
            Self::Known(value) => Ok(value),
            Self::Unavailable(reason) => Err(reason),
        }
    }
}

/// For v1 consumers: `Known` stays `Known`, `Unavailable` stays `Unavailable`.
impl<T> From<Observed<T>> for Known<T> {
    fn from(observed: Observed<T>) -> Self {
        match observed {
            Observed::Known(value) => Self::Known(value),
            Observed::Unavailable(reason) => Self::Unavailable(reason),
        }
    }
}

/// `0` and the value, `2` for a failed code pin (`E6101`), or `1` for any other unavailability
/// reason (`E6001`). Distinguishing [`UnavailableReason::CodePin`] preserves INV-DS-10 because
/// the blocked diagnostic code enters the intent id (design §4.2, R5-15).
impl<T: WriteCanonical> WriteCanonical for Observed<T> {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        match self {
            Self::Known(value) => {
                w.write_u8(0);
                value.write_canonical(w);
            }
            Self::Unavailable(UnavailableReason::CodePin) => {
                w.write_u8(2);
            }
            Self::Unavailable(_) => {
                w.write_u8(1);
            }
        }
    }
}

/// Writes an observed set held in a `Vec` like any [`Observed`], with the elements in ascending
/// order ([`write_sorted`]).
fn write_observed_set<T: CanonicalKey>(w: &mut CanonicalWriter, set: &Observed<Vec<T>>) {
    match set {
        Observed::Known(items) => {
            w.write_u8(0);
            write_sorted(w, items);
        }
        Observed::Unavailable(UnavailableReason::CodePin) => {
            w.write_u8(2);
        }
        Observed::Unavailable(_) => {
            w.write_u8(1);
        }
    }
}

/// Everything observed for one plan, per chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservedState {
    /// Observation of each chain the plan touches; each one's block is on its key's chain.
    #[serde(
        serialize_with = "serde_pairs::serialize",
        deserialize_with = "chains_on_their_blocks"
    )]
    pub chains: BTreeMap<Chain, ChainObservation>,
}

/// Reads [`ObservedState::chains`], refusing an observation whose block is on another chain
/// than its key.
fn chains_on_their_blocks<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeMap<Chain, ChainObservation>, D::Error> {
    let chains: BTreeMap<Chain, ChainObservation> = serde_pairs::deserialize(deserializer)?;
    match chains
        .iter()
        .find(|&(chain, observation)| observation.block.chain != *chain)
    {
        Some((chain, observation)) => Err(de::Error::custom(format_args!(
            "the observation of {chain} is at a block of {}",
            observation.block.chain
        ))),
        None => Ok(chains),
    }
}

impl ObservedState {
    /// Canonical digest, `CanonicalWriter("hpm.dev/v2/observed")`, over every observed value of
    /// every chain in ascending chain-id order.
    ///
    /// The pinned [`BlockRef`]s are not written: they say where the values were read, not what
    /// they are. Two observations that differ only in block hash therefore have equal digests,
    /// and the plan's clock is `PlanInputs::now_unix` (INV-DS-10).
    #[must_use]
    pub fn digest(&self) -> B256 {
        let mut w = CanonicalWriter::new("hpm.dev/v2/observed");
        write_map_by(&mut w, &self.chains, |chain| chain.chain_id().0);
        w.finalize()
    }

    /// The block `chain` was observed at.
    #[must_use]
    pub fn block(&self, chain: Chain) -> Option<&BlockRef> {
        self.chains
            .get(&chain)
            .map(|observation| &observation.block)
    }
}

/// Everything observed on one chain at its pinned block.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChainObservation {
    /// The pinned block.
    pub block: BlockRef,
    /// Base fee of the pinned block.
    #[serde(with = "serde_u128")]
    pub base_fee_per_gas: u128,
    /// Priority fee suggested at the pinned block.
    #[serde(with = "serde_u128")]
    pub priority_fee_per_gas: u128,
    /// Holder, submitter and owner accounts.
    #[serde(with = "serde_pairs")]
    pub accounts: BTreeMap<Address, AccountObservation>,
    /// Balances by `(holder, asset)`, native included.
    #[serde(with = "serde_pairs")]
    pub balances: BTreeMap<(Address, AssetId), Observed<U256>>,
    /// Allowances by `(owner, token, spender)`.
    #[serde(with = "serde_pairs")]
    pub allowances: BTreeMap<(Address, Address, Address), Observed<U256>>,
    /// ERC-721 approvals by `(collection, id)`.
    #[serde(with = "serde_pairs")]
    pub nft_approvals: BTreeMap<(Address, U256), Observed<Address>>,
    /// Desired and bound resources by address.
    #[serde(deserialize_with = "serde_pairs::unique_object::deserialize")]
    pub resources: BTreeMap<ResourceAddress, ResourceObservation>,
    /// Reference prices in base-currency units (filled once the pool snapshot exists, DD-20).
    #[serde(with = "serde_pairs")]
    pub prices: BTreeMap<AssetId, Observed<ReferencePrice>>,
    /// Code identity of every contract a plan may call.
    #[serde(with = "serde_pairs")]
    pub code: BTreeMap<Address, CodeIdentity>,
    /// Custody of every bound NFT by `(collection, id)` (DD-45).
    #[serde(with = "serde_pairs")]
    pub nft_custody: BTreeMap<(Address, U256), NftCustody>,
    /// Amount sent by the holder to each `(recipient, asset)` over its cap period, from logs
    /// (DD-44).
    #[serde(with = "serde_pairs")]
    pub outflows: BTreeMap<(Address, AssetId), U256>,
    /// Upgrade, predeploy and canary evidence of the chain's rules (§5.9).
    pub chain_rules: ChainRulesProbe,
}

/// Writes every field but `block`, in declaration order; maps keyed by an asset are written in
/// numeric chain-id order.
impl WriteCanonical for ChainObservation {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_u128(self.base_fee_per_gas)
            .write_u128(self.priority_fee_per_gas);
        write_map(w, &self.accounts);
        write_map_by(w, &self.balances, |&(holder, asset)| {
            (holder, asset_order(&asset))
        });
        write_map(w, &self.allowances);
        write_map(w, &self.nft_approvals);
        write_map(w, &self.resources);
        write_map_by(w, &self.prices, asset_order);
        write_map(w, &self.code);
        write_map(w, &self.nft_custody);
        write_map_by(w, &self.outflows, |&(recipient, asset)| {
            (recipient, asset_order(&asset))
        });
        self.chain_rules.write_canonical(w);
    }
}

/// An account observed at the pinned block.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountObservation {
    /// Account nonce.
    pub nonce: u64,
    /// Native balance.
    pub native: U256,
    /// Account code.
    pub code: AccountCode,
    /// The Safe configuration, if the account is a Safe.
    pub safe: Option<SafePin>,
}

impl WriteCanonical for AccountObservation {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_u64(self.nonce).write_u256(self.native);
        self.code.write_canonical(w);
        self.safe.write_canonical(w);
    }
}

/// Who besides the holder can move or claim a bound NFT (DD-45).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NftCustody {
    /// `getApproved(id)`.
    pub approved: Observed<Address>,
    /// Operators approved for all of the holder's tokens, from `ApprovalForAll` logs re-checked
    /// with `isApprovedForAll`. A set: the digest writes it in ascending order, so the order the
    /// scan found the operators in never changes a plan.
    pub operators: Observed<Vec<Address>>,
    /// Last block the operator scan covered.
    pub scanned_to_block: u64,
}

impl WriteCanonical for NftCustody {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        self.approved.write_canonical(w);
        write_observed_set(w, &self.operators);
        w.write_u64(self.scanned_to_block);
    }
}

/// One resource instance observed at the pinned block.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceObservation {
    /// Whether the instance exists.
    pub present: Observed<bool>,
    /// Observed value of every target attribute.
    #[serde(deserialize_with = "serde_pairs::unique_object::deserialize")]
    pub attrs: BTreeMap<AttrName, Observed<ObservedAttr>>,
    /// The declared `absorbs`, evaluated for this instance.
    pub absorbs: Option<Observed<AbsorbTarget>>,
    /// Assets each origin yields, from the harvest's `yields_discovered.origin_assets`.
    #[serde(with = "serde_pairs")]
    pub origin_assets: BTreeMap<Address, Vec<AssetId>>,
    /// Ids `observe.discover` found for a bound resource (DD-40). A set: the digest writes it
    /// in ascending order.
    pub discovered: Option<Observed<Vec<U256>>>,
    /// Mark-value inputs.
    pub valuation: Vec<Holding>,
    /// Harvest estimate from `estimate`.
    pub estimates: Vec<Holding>,
    /// Decoded reads; opaque outside `hpm-hcl`.
    pub reads: ReadValues,
}

impl WriteCanonical for ResourceObservation {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        self.present.write_canonical(w);
        write_map(w, &self.attrs);
        self.absorbs.write_canonical(w);
        write_map(w, &self.origin_assets);
        match &self.discovered {
            None => {
                w.write_u8(0);
            }
            Some(discovered) => {
                w.write_u8(1);
                write_observed_set(w, discovered);
            }
        }
        self.valuation.write_canonical(w);
        self.estimates.write_canonical(w);
        self.reads.write_canonical(w);
    }
}

/// What a destination converts distributed proceeds into.
#[expect(
    clippy::exhaustive_enums,
    reason = "absorbs is one asset or a concentrated-liquidity pair"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum AbsorbTarget {
    /// One asset.
    Single(AssetId),
    /// A pair, split by the `clmm_pair` funding rule.
    Pair {
        /// First asset of the pair.
        token0: AssetId,
        /// Second asset.
        token1: AssetId,
    },
}

impl WriteCanonical for AbsorbTarget {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        match self {
            Self::Single(asset) => {
                w.write_u8(0);
                asset.write_canonical(w);
            }
            Self::Pair { token0, token1 } => {
                w.write_u8(1);
                token0.write_canonical(w);
                token1.write_canonical(w);
            }
        }
    }
}

/// An amount of one asset.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Holding {
    /// The asset.
    pub asset: AssetId,
    /// Amount in its smallest units.
    pub amount: U256,
}

impl WriteCanonical for Holding {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        self.asset.write_canonical(w);
        w.write_u256(self.amount);
    }
}

/// Observed value of one target attribute.
#[expect(
    clippy::exhaustive_enums,
    reason = "one variant per attribute comparison kind"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ObservedAttr {
    /// An amount.
    Quantity(U256),
    /// Amounts per weight key.
    Weights(ObservedWeights),
    /// A value compared for equality.
    Exact(AttrValue),
    /// The provider's `drift` verdict.
    Custom(CustomDrift),
}

impl WriteCanonical for ObservedAttr {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        match self {
            Self::Quantity(amount) => {
                w.write_u8(0).write_u256(*amount);
            }
            Self::Weights(weights) => {
                w.write_u8(1);
                weights.write_canonical(w);
            }
            Self::Exact(value) => {
                w.write_u8(2);
                value.write_canonical(w);
            }
            Self::Custom(drift) => {
                w.write_u8(3);
                drift.write_canonical(w);
            }
        }
    }
}

/// Observed amounts of a weight attribute.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservedWeights {
    /// The amount the weights apply to (for example booked plus idle stake).
    pub total: U256,
    /// Amount per key the strategy declares.
    #[serde(with = "serde_pairs")]
    pub entries: BTreeMap<Address, U256>,
    /// Idle amount (for example on the holding ledger).
    pub unassigned: U256,
    /// Amounts on keys the strategy does not declare.
    #[serde(with = "serde_pairs")]
    pub foreign: BTreeMap<Address, U256>,
}

impl WriteCanonical for ObservedWeights {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_u256(self.total);
        write_map(w, &self.entries);
        w.write_u256(self.unassigned);
        write_map(w, &self.foreign);
    }
}

/// A provider `drift` block's verdict for one attribute.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomDrift {
    /// Whether an update is due.
    pub due: bool,
    /// Why a due update is blocked, if it is.
    pub blocked: Option<String>,
    /// Observed value as text, for display.
    pub display: String,
}

impl WriteCanonical for CustomDrift {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        self.due.write_canonical(w);
        self.blocked.write_canonical(w);
        w.write_str(&self.display);
    }
}

/// Base-currency units per unit of an asset, as the fraction `num / den` (DD-20).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReferencePrice {
    /// Numerator.
    pub num: U256,
    /// Denominator.
    pub den: U256,
    /// Where the price comes from.
    pub source: PriceSource,
}

impl WriteCanonical for ReferencePrice {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_u256(self.num).write_u256(self.den);
        self.source.write_canonical(w);
    }
}

/// Where a reference price comes from (DD-20).
#[expect(
    clippy::exhaustive_enums,
    reason = "a price is the base currency itself or a venue TWAP"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum PriceSource {
    /// A time-weighted average read from a pool a provider venue declares.
    VenueTwap {
        /// Venue name.
        venue: String,
        /// Pool read.
        pool: Address,
        /// Averaging window.
        window_secs: u32,
        /// Pools between the asset and the base currency (at most two).
        hops: u8,
    },
    /// The asset is the base currency.
    BaseCurrency,
}

impl WriteCanonical for PriceSource {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        match self {
            Self::VenueTwap {
                venue,
                pool,
                window_secs,
                hops,
            } => {
                w.write_u8(0)
                    .write_str(venue)
                    .write_address(*pool)
                    .write_u32(*window_secs)
                    .write_u8(*hops);
            }
            Self::BaseCurrency => {
                w.write_u8(1);
            }
        }
    }
}

/// Verified EIP-2535 Diamond facet entry committed inside [`ManifestProxyEvidence::Diamond`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedDiamondFacet {
    /// Invoked 4-byte function selector.
    pub selector: [u8; 4],
    /// Verified live facet contract address.
    pub facet_address: Address,
    /// Verified live runtime bytecode `keccak256` at `facet_address`.
    pub facet_codehash: B256,
}

impl WriteCanonical for VerifiedDiamondFacet {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_bytes(&self.selector)
            .write_address(self.facet_address)
            .write_b256(self.facet_codehash);
    }
}

/// Live-verified proxy, beacon, delegate, or diamond facet evidence carried by
/// [`CodeIdentity::Manifest`].
///
/// Legacy serialized observations without this field deserialize with `proxy: None` and fail
/// closed whenever the manifest entry is a proxy, beacon, diamond, or EIP-7702 delegate.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed verified proxy evidence kinds covering single-impl proxies, beacons, and diamonds"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ManifestProxyEvidence {
    /// Verified single-implementation proxy or delegate (EIP-1967, EIP-1167 clone,
    /// Compound `MTokenDelegator`, Compound Unitroller, or EIP-7702 delegated EOA).
    SingleImpl {
        /// Verified live implementation or delegate address.
        implementation: Address,
        /// Verified live runtime codehash of `implementation`.
        implementation_codehash: B256,
    },
    /// Verified EIP-1967 Beacon proxy with pinned beacon and active implementation evidence.
    Beacon {
        /// Verified live beacon address from the EIP-1967 beacon slot.
        beacon: Address,
        /// Verified live runtime codehash of `beacon`.
        beacon_codehash: B256,
        /// Verified live implementation address returned by `beacon.implementation()`.
        implementation: Address,
        /// Verified live runtime codehash of `implementation`.
        implementation_codehash: B256,
    },
    /// Verified EIP-2535 Diamond proxy facets (canonicalized in ascending order when digested).
    Diamond {
        /// Verified `(selector, facet_address, facet_codehash)` commitments.
        facets: Vec<VerifiedDiamondFacet>,
    },
}

impl WriteCanonical for ManifestProxyEvidence {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        match self {
            Self::SingleImpl {
                implementation,
                implementation_codehash,
            } => {
                w.write_u8(0)
                    .write_address(*implementation)
                    .write_b256(*implementation_codehash);
            }
            Self::Beacon {
                beacon,
                beacon_codehash,
                implementation,
                implementation_codehash,
            } => {
                w.write_u8(1)
                    .write_address(*beacon)
                    .write_b256(*beacon_codehash)
                    .write_address(*implementation)
                    .write_b256(*implementation_codehash);
            }
            Self::Diamond { facets } => {
                w.write_u8(2);
                write_sorted(w, facets);
            }
        }
    }
}

/// How the code at an address was identified.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed code-identity evidence kinds"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum CodeIdentity {
    /// A contracts-manifest entry, its pinned outer code hash, and live-verified proxy/beacon/facet
    /// evidence whenever the manifest entry delegates execution.
    Manifest {
        /// Manifest id.
        id: String,
        /// Pinned code hash.
        codehash: B256,
        /// Live-verified proxy, beacon, or diamond facet evidence (`None` for non-proxy contracts
        /// or legacy serialized observations that predate proxy evidence).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        proxy: Option<Box<ManifestProxyEvidence>>,
    },
    /// An EIP-1167 clone of a pinned implementation.
    Clone {
        /// Implementation the clone delegates to.
        implementation: Address,
    },
    /// Attested by a pinned read (for example a registry lookup).
    Attested {
        /// The read that attests it.
        by: ReadCallId,
    },
    /// A chain-native precompile.
    NativePrecompile {
        /// Precompile class.
        class: PrecompileClass,
        /// Chain upgrade it was observed under.
        upgrade: String,
    },
    /// Only the observed code hash.
    Observed(B256),
}

impl WriteCanonical for CodeIdentity {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        match self {
            Self::Manifest {
                id,
                codehash,
                proxy: None,
            } => {
                w.write_u8(0).write_str(id).write_b256(*codehash);
            }
            Self::Manifest {
                id,
                codehash,
                proxy: Some(evidence),
            } => {
                w.write_u8(5).write_str(id).write_b256(*codehash);
                evidence.write_canonical(w);
            }
            Self::Clone { implementation } => {
                w.write_u8(1).write_address(*implementation);
            }
            Self::Attested { by } => {
                w.write_u8(2);
                by.write_canonical(w);
            }
            Self::NativePrecompile { class, upgrade } => {
                w.write_u8(3);
                class.write_canonical(w);
                w.write_str(upgrade);
            }
            Self::Observed(codehash) => {
                w.write_u8(4).write_b256(*codehash);
            }
        }
    }
}

/// Class of a chain-native precompile.
#[expect(
    clippy::exhaustive_enums,
    reason = "Base's B20 is the only native token precompile class in this change"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrecompileClass {
    /// Base's B20 token precompile.
    B20,
}

impl WriteCanonical for PrecompileClass {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_u8(match self {
            Self::B20 => 0,
        });
    }
}

/// Decoded reads of one resource by read name; opaque outside `hpm-hcl`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ReadValues(
    #[serde(deserialize_with = "serde_pairs::unique_object::deserialize")]
    BTreeMap<String, ReadEntry>,
);

impl ReadValues {
    /// The entry of read `name`.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&ReadEntry> {
        self.0.get(name)
    }

    /// Entries in name order.
    pub fn iter(&self) -> btree_map::Iter<'_, String, ReadEntry> {
        self.0.iter()
    }

    /// Number of reads.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether there are no reads.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl<'a> IntoIterator for &'a ReadValues {
    type Item = (&'a String, &'a ReadEntry);
    type IntoIter = btree_map::Iter<'a, String, ReadEntry>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

impl From<BTreeMap<String, ReadEntry>> for ReadValues {
    fn from(entries: BTreeMap<String, ReadEntry>) -> Self {
        Self(entries)
    }
}

impl WriteCanonical for ReadValues {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        write_map(w, &self.0);
    }
}

/// The value of one read: single, or keyed like the read's `for_each` input.
#[expect(clippy::exhaustive_enums, reason = "a read is single or keyed")]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ReadEntry {
    /// One value.
    Single(Observed<AbiValue>),
    /// One value per `for_each` key.
    Keyed(
        #[serde(deserialize_with = "serde_pairs::unique_object::deserialize")]
        BTreeMap<String, Observed<AbiValue>>,
    ),
}

impl WriteCanonical for ReadEntry {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        match self {
            Self::Single(value) => {
                w.write_u8(0);
                value.write_canonical(w);
            }
            Self::Keyed(values) => {
                w.write_u8(1);
                write_map(w, values);
            }
        }
    }
}

/// Evidence that the chain still runs the rules the simulator implements (§5.9).
///
/// Recorded on Base at every observation and gate; empty on a chain without scheduled upgrades.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChainRulesProbe {
    /// Name of the active chain upgrade, if the chain schedules upgrades.
    pub upgrade: Option<String>,
    /// Code hash of each pinned predeploy, which must equal the manifest (`E7103`).
    #[serde(with = "serde_pairs")]
    pub predeploys: BTreeMap<Address, Observed<B256>>,
    /// One version-sensitive read the simulator must reproduce at the same block (`E7103`).
    pub canary: Option<CanaryRead>,
}

impl WriteCanonical for ChainRulesProbe {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        self.upgrade.write_canonical(w);
        write_map(w, &self.predeploys);
        self.canary.write_canonical(w);
    }
}

/// The version-sensitive call of a chain-rules canary: what `Simulator::canary` replays (§5.9).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanaryProbe {
    /// Called contract.
    pub target: Address,
    /// ABI-encoded call.
    pub calldata: Bytes,
}

impl WriteCanonical for CanaryProbe {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_address(self.target).write_bytes(&self.calldata);
    }
}

/// The canary read of a [`ChainRulesProbe`], as the RPC answered it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanaryRead {
    /// The call.
    pub probe: CanaryProbe,
    /// What `eth_call` returned.
    pub returned: Observed<Bytes>,
}

impl WriteCanonical for CanaryRead {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        self.probe.write_canonical(w);
        self.returned.write_canonical(w);
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use alloy_primitives::{address, b256};
    use hpm_domain::{SafeVersion, StaleRejectError};
    use proptest::prelude::*;

    use super::*;
    use crate::model::desired::tests::attr_value;
    use crate::model::json::{refuses, round_trip};
    use crate::model::read::tests::{abi_value, every_read_kind};
    use crate::model::strategies::{u256, unavailable_reason};
    use crate::model::{ReadCall, ReadKind};
    use crate::model::{TermSpec, WeightMap};

    const HOLDER: Address = address!("0x1111111111111111111111111111111111111111");
    const TOKEN: Address = address!("0x00000000000000000000000000000000000000a1");
    const POOL: Address = address!("0x00000000000000000000000000000000000000b2");
    const NFT: Address = address!("0x00000000000000000000000000000000000000c3");

    fn block(chain: Chain, number: u64, hash: u8) -> BlockRef {
        BlockRef {
            chain,
            number,
            hash: B256::repeat_byte(hash),
            parent_hash: B256::repeat_byte(hash.wrapping_add(1)),
            state_root: B256::repeat_byte(0x5e),
            timestamp: 1_794_000_000,
        }
    }

    fn reads() -> ReadValues {
        ReadValues::from(BTreeMap::from([
            (
                "balance".to_owned(),
                ReadEntry::Single(Observed::Known(AbiValue::Uint(U256::from(9_u8), 256))),
            ),
            (
                "gauge".to_owned(),
                ReadEntry::Keyed(BTreeMap::from([
                    ("a".to_owned(), Observed::Known(AbiValue::Address(POOL))),
                    (
                        "b".to_owned(),
                        Observed::Unavailable(UnavailableReason::ViewCallReverted),
                    ),
                ])),
            ),
        ]))
    }

    fn resource() -> ResourceObservation {
        let weights = ObservedWeights {
            total: U256::from(100_u8),
            entries: BTreeMap::from([(POOL, U256::from(60_u8))]),
            unassigned: U256::from(30_u8),
            foreign: BTreeMap::from([(NFT, U256::from(10_u8))]),
        };
        let usdc = AssetId::erc20(Chain::Base, TOKEN);
        ResourceObservation {
            present: Observed::Known(true),
            attrs: BTreeMap::from([
                (
                    AttrName::new("allocation").expect("valid"),
                    Observed::Known(ObservedAttr::Weights(weights)),
                ),
                (
                    AttrName::new("amount").expect("valid"),
                    Observed::Known(ObservedAttr::Quantity(U256::from(5_u8))),
                ),
                (
                    AttrName::new("term").expect("valid"),
                    Observed::Known(ObservedAttr::Custom(CustomDrift {
                        due: true,
                        blocked: Some("voted this epoch".into()),
                        display: "ends in 3 weeks".into(),
                    })),
                ),
                (
                    AttrName::new("mode").expect("valid"),
                    Observed::Known(ObservedAttr::Exact(AttrValue::Term(TermSpec::Max))),
                ),
                (
                    AttrName::new("lost").expect("valid"),
                    Observed::Unavailable(UnavailableReason::RpcTimeout),
                ),
            ]),
            absorbs: Some(Observed::Known(AbsorbTarget::Pair {
                token0: usdc,
                token1: AssetId::native(Chain::Base),
            })),
            origin_assets: BTreeMap::from([(POOL, vec![usdc, AssetId::native(Chain::Base)])]),
            discovered: Some(Observed::Known(vec![U256::from(7_u8)])),
            valuation: vec![Holding {
                asset: usdc,
                amount: U256::from(1_000_u32),
            }],
            estimates: vec![Holding {
                asset: AssetId::native(Chain::Base),
                amount: U256::from(3_u8),
            }],
            reads: reads(),
        }
    }

    fn prices() -> BTreeMap<AssetId, Observed<ReferencePrice>> {
        let usdc = AssetId::erc20(Chain::Base, TOKEN);
        BTreeMap::from([
            (
                usdc,
                Observed::Known(ReferencePrice {
                    num: U256::from(1_u8),
                    den: U256::from(1_u8),
                    source: PriceSource::BaseCurrency,
                }),
            ),
            (
                AssetId::native(Chain::Base),
                Observed::Known(ReferencePrice {
                    num: U256::from(3_000_u32),
                    den: U256::from(1_u8),
                    source: PriceSource::VenueTwap {
                        venue: "router".into(),
                        pool: POOL,
                        window_secs: 1_800,
                        hops: 1,
                    },
                }),
            ),
        ])
    }

    fn code() -> BTreeMap<Address, CodeIdentity> {
        BTreeMap::from([
            (
                POOL,
                CodeIdentity::Manifest {
                    id: "base.pool".into(),
                    codehash: B256::repeat_byte(0x0c),
                    proxy: None,
                },
            ),
            (
                NFT,
                CodeIdentity::Clone {
                    implementation: POOL,
                },
            ),
            (
                TOKEN,
                CodeIdentity::NativePrecompile {
                    class: PrecompileClass::B20,
                    upgrade: "denim".into(),
                },
            ),
            (
                HOLDER,
                CodeIdentity::Attested {
                    by: ReadCallId(B256::repeat_byte(0x0d)),
                },
            ),
            (
                Address::ZERO,
                CodeIdentity::Observed(B256::repeat_byte(0x0e)),
            ),
        ])
    }

    fn base_observation() -> ChainObservation {
        let usdc = AssetId::erc20(Chain::Base, TOKEN);
        let pin = SafePin {
            address: HOLDER,
            version: SafeVersion::V1_4_1,
            singleton: POOL,
            singleton_codehash: B256::repeat_byte(0x51),
            proxy_codehash: B256::repeat_byte(0x52),
            owners: BTreeMap::from([(NFT, AccountCode::Empty)]),
            threshold: 1,
            tx_guard: Address::ZERO,
            modules: BTreeSet::new(),
            fallback_handler: Address::ZERO,
            nonce: U256::from(4_u8),
        };
        ChainObservation {
            block: block(Chain::Base, 64_184_800, 0x0a),
            base_fee_per_gas: 5_000_000,
            priority_fee_per_gas: 1_000,
            accounts: BTreeMap::from([(
                HOLDER,
                AccountObservation {
                    nonce: 3,
                    native: U256::from(10_u8),
                    code: AccountCode::Contract(B256::repeat_byte(0x52)),
                    safe: Some(pin),
                },
            )]),
            balances: BTreeMap::from([
                ((HOLDER, usdc), Observed::Known(U256::from(1_000_u32))),
                (
                    (HOLDER, AssetId::native(Chain::Base)),
                    Observed::Known(U256::ZERO),
                ),
                (
                    (HOLDER, AssetId::native(Chain::Optimism)),
                    Observed::Unavailable(UnavailableReason::ArchiveUnavailable),
                ),
            ]),
            allowances: BTreeMap::from([(
                (HOLDER, TOKEN, POOL),
                Observed::Known(U256::from(1_u8)),
            )]),
            nft_approvals: BTreeMap::from([(
                (NFT, U256::from(7_u8)),
                Observed::Known(Address::ZERO),
            )]),
            resources: BTreeMap::from([(
                ResourceAddress::new("stake", None).expect("valid"),
                resource(),
            )]),
            prices: prices(),
            code: code(),
            nft_custody: BTreeMap::from([(
                (NFT, U256::from(7_u8)),
                NftCustody {
                    approved: Observed::Known(Address::ZERO),
                    operators: Observed::Known(Vec::new()),
                    scanned_to_block: 64_184_800,
                },
            )]),
            outflows: BTreeMap::from([((POOL, usdc), U256::from(25_u8))]),
            chain_rules: ChainRulesProbe {
                upgrade: Some("denim".into()),
                predeploys: BTreeMap::from([(POOL, Observed::Known(B256::repeat_byte(0x0f)))]),
                canary: Some(CanaryRead {
                    probe: CanaryProbe {
                        target: TOKEN,
                        calldata: Bytes::from_static(&[0x31, 0x3c, 0xe5, 0x67]),
                    },
                    returned: Observed::Known(Bytes::from_static(&[0x12])),
                }),
            },
        }
    }

    fn optimism_observation() -> ChainObservation {
        ChainObservation {
            block: block(Chain::Optimism, 1, 0x01),
            base_fee_per_gas: 1,
            priority_fee_per_gas: 0,
            accounts: BTreeMap::new(),
            balances: BTreeMap::new(),
            allowances: BTreeMap::new(),
            nft_approvals: BTreeMap::new(),
            resources: BTreeMap::new(),
            prices: BTreeMap::new(),
            code: BTreeMap::new(),
            nft_custody: BTreeMap::new(),
            outflows: BTreeMap::new(),
            chain_rules: ChainRulesProbe::default(),
        }
    }

    /// An observation touching every observation type and variant.
    fn golden_observed() -> ObservedState {
        ObservedState {
            chains: BTreeMap::from([
                (Chain::Base, base_observation()),
                (Chain::Optimism, optimism_observation()),
            ]),
        }
    }

    proptest! {
        #[test]
        fn model_observed_unavailable_never_equals_a_value(
            value in u256(),
            reason in unavailable_reason(),
        ) {
            let unavailable = Observed::<U256>::Unavailable(reason);
            prop_assert_ne!(&unavailable, &Observed::Known(value));
            prop_assert_ne!(&unavailable, &Observed::Known(U256::ZERO));
            prop_assert_eq!(unavailable.known(), None);
            let mut known = CanonicalWriter::new("t");
            Observed::Known(U256::ZERO).write_canonical(&mut known);
            let mut missing = CanonicalWriter::new("t");
            unavailable.write_canonical(&mut missing);
            prop_assert_ne!(known.finalize(), missing.finalize());
        }

        #[test]
        fn model_observed_attr_and_reads_round_trip(
            value in attr_value(),
            abi in abi_value(),
            reason in unavailable_reason(),
        ) {
            let attr = Observed::Known(ObservedAttr::Exact(value));
            prop_assert_eq!(round_trip(&attr), attr);
            let entry = ReadEntry::Single(Observed::Known(abi));
            prop_assert_eq!(round_trip(&entry), entry);
            let missing = ReadEntry::Single(Observed::Unavailable(reason));
            prop_assert_eq!(round_trip(&missing), missing);
        }
    }

    #[test]
    fn model_observed_state_round_trips() {
        let state = golden_observed();
        assert_eq!(round_trip(&state), state);
        assert_eq!(state.block(Chain::Base).map(|b| b.number), Some(64_184_800));
        assert_eq!(state.block(Chain::EthereumMainnet), None);
    }

    #[test]
    fn model_observed_digest_golden() {
        assert_eq!(
            golden_observed().digest(),
            b256!("0x4e456ad2ad91eb148e385800ad1cb2b568f2555496f2b577ae2774a4debac0c5")
        );
    }

    #[test]
    fn model_observed_code_pin_changes_digest_from_other_unavailability() {
        let mut rpc_timeout = golden_observed();
        let mut code_pin = golden_observed();
        if let Some(base) = rpc_timeout.chains.get_mut(&Chain::Base)
            && let Some(res) = base.resources.values_mut().next()
        {
            res.present = Observed::Unavailable(UnavailableReason::RpcTimeout);
        }
        if let Some(base) = code_pin.chains.get_mut(&Chain::Base)
            && let Some(res) = base.resources.values_mut().next()
        {
            res.present = Observed::Unavailable(UnavailableReason::CodePin);
        }
        assert_ne!(
            rpc_timeout.digest(),
            code_pin.digest(),
            "CodePin (tag 2) must hash differently from other UnavailableReason variants (tag 1)"
        );

        let mut set_other = CanonicalWriter::new("t");
        write_observed_set::<Address>(
            &mut set_other,
            &Observed::Unavailable(UnavailableReason::RpcTimeout),
        );
        let mut set_code_pin = CanonicalWriter::new("t");
        write_observed_set::<Address>(
            &mut set_code_pin,
            &Observed::Unavailable(UnavailableReason::CodePin),
        );
        assert_ne!(set_other.finalize(), set_code_pin.finalize());
    }

    /// A collection and a permutation of it.
    type Permuted<T> = (Vec<T>, Vec<T>);

    /// `operators` and `discovered` in two orders of the same elements.
    fn permuted_sets() -> impl Strategy<Value = (Permuted<Address>, Permuted<U256>)> {
        let operators = proptest::collection::vec(any::<[u8; 20]>().prop_map(Address::from), 0..6)
            .prop_flat_map(|items| (Just(items.clone()), Just(items).prop_shuffle()));
        let discovered = proptest::collection::vec(u256(), 0..6)
            .prop_flat_map(|items| (Just(items.clone()), Just(items).prop_shuffle()));
        (operators, discovered)
    }

    /// The golden observation with `operators` and `discovered` replaced.
    fn with_sets(operators: &[Address], discovered: &[U256]) -> ObservedState {
        let mut state = golden_observed();
        if let Some(base) = state.chains.get_mut(&Chain::Base) {
            for custody in base.nft_custody.values_mut() {
                custody.operators = Observed::Known(operators.to_vec());
            }
            for resource in base.resources.values_mut() {
                resource.discovered = Some(Observed::Known(discovered.to_vec()));
            }
        }
        state
    }

    proptest! {
        #[test]
        fn model_observed_digest_is_insertion_order_independent(
            ((operators, shuffled_operators), (discovered, shuffled_discovered)) in permuted_sets(),
        ) {
            // The sets a producer collects in scan or discovery order digest alike.
            let collected = with_sets(&operators, &discovered);
            let reordered = with_sets(&shuffled_operators, &shuffled_discovered);
            prop_assert_eq!(collected.digest(), reordered.digest());
        }
    }

    /// A Base observation whose asset-keyed maps hold the native asset of Base and of Optimism.
    fn two_native_assets() -> ChainObservation {
        let price = |num: u16| {
            Observed::Known(ReferencePrice {
                num: U256::from(num),
                den: U256::from(1_u8),
                source: PriceSource::BaseCurrency,
            })
        };
        let (base, optimism) = (
            AssetId::native(Chain::Base),
            AssetId::native(Chain::Optimism),
        );
        ChainObservation {
            balances: BTreeMap::from([
                ((HOLDER, base), Observed::Known(U256::from(1_u8))),
                ((HOLDER, optimism), Observed::Known(U256::from(2_u8))),
            ]),
            prices: BTreeMap::from([(base, price(3)), (optimism, price(4))]),
            outflows: BTreeMap::from([
                ((POOL, base), U256::from(5_u8)),
                ((POOL, optimism), U256::from(6_u8)),
            ]),
            ..optimism_observation()
        }
    }

    #[test]
    fn model_observed_digest_orders_asset_keys_by_chain_id() {
        // The derived order puts Base (8453) before Optimism (10); the digest writes Optimism
        // first in every asset-keyed map.
        let observation = two_native_assets();
        assert_eq!(
            observation
                .balances
                .keys()
                .next()
                .map(|(_, asset)| asset.chain),
            Some(Chain::Base)
        );
        let mut built = CanonicalWriter::new("t");
        observation.write_canonical(&mut built);

        let mut manual = CanonicalWriter::new("t");
        manual.write_u128(1).write_u128(0).write_u32(0);
        manual.write_u32(2);
        for (chain_id, amount) in [(10_u64, 2_u8), (8453, 1)] {
            manual
                .write_address(HOLDER)
                .write_u64(chain_id)
                .write_u8(0)
                .write_u8(0)
                .write_u256(U256::from(amount));
        }
        manual.write_u32(0).write_u32(0).write_u32(0);
        manual.write_u32(2);
        for (chain_id, num) in [(10_u64, 4_u8), (8453, 3)] {
            manual
                .write_u64(chain_id)
                .write_u8(0)
                .write_u8(0)
                .write_u256(U256::from(num))
                .write_u256(U256::from(1_u8))
                .write_u8(1);
        }
        manual.write_u32(0).write_u32(0);
        manual.write_u32(2);
        for (chain_id, amount) in [(10_u64, 6_u8), (8453, 5)] {
            manual
                .write_address(POOL)
                .write_u64(chain_id)
                .write_u8(0)
                .write_u256(U256::from(amount));
        }
        manual.write_u8(0).write_u32(0).write_u8(0);
        assert_eq!(built.finalize(), manual.finalize());
    }

    #[test]
    fn model_observed_sets_are_written_sorted() {
        let mut built = CanonicalWriter::new("t");
        NftCustody {
            approved: Observed::Unavailable(UnavailableReason::RpcTimeout),
            operators: Observed::Known(vec![POOL, TOKEN]),
            scanned_to_block: 7,
        }
        .write_canonical(&mut built);
        let mut manual = CanonicalWriter::new("t");
        manual
            .write_u8(1)
            .write_u8(0)
            .write_u32(2)
            .write_address(TOKEN)
            .write_address(POOL)
            .write_u64(7);
        assert_eq!(built.finalize(), manual.finalize());
    }

    #[test]
    fn model_observed_refuses_a_block_of_another_chain() {
        let golden = golden_observed();
        let text = serde_json::to_string(&golden).expect("serialises");
        let moved = ObservedState {
            chains: BTreeMap::from([(Chain::Base, optimism_observation())]),
        };
        let moved_text = serde_json::to_string(&moved).expect("serialises");
        assert!(refuses::<ObservedState>(&moved_text), "{moved_text}");
        assert!(!refuses::<ObservedState>(&text));
    }

    #[test]
    fn model_observed_refuses_a_repeated_object_key() {
        let entry = r#"{"single":{"known":{"bool":true}}}"#;
        let missing = r#"{"single":{"unavailable":"rpc_timeout"}}"#;
        assert!(!refuses::<ReadValues>(&format!(
            r#"{{"x":{entry},"y":{missing}}}"#
        )));
        assert!(refuses::<ReadValues>(&format!(
            r#"{{"x":{entry},"x":{missing}}}"#
        )));
        let keyed = |second: &str| {
            format!(
                r#"{{"keyed":{{"a":{{"known":{{"bool":true}}}},"{second}":{{"unavailable":"rpc_timeout"}}}}}}"#
            )
        };
        assert!(!refuses::<ReadEntry>(&keyed("b")));
        assert!(refuses::<ReadEntry>(&keyed("a")));

        // The first entry of each map written again before it, and the same entry under a
        // fresh key: only the repeated key is refused.
        let text = serde_json::to_string(&golden_observed()).expect("serialises");
        let amount = Observed::Known(ObservedAttr::Quantity(U256::from(5_u8)));
        let repeats = [
            (
                "resources",
                "position.stake",
                "position.fresh",
                serde_json::to_string(&resource()).expect("serialises"),
            ),
            (
                "attrs",
                "amount",
                "fresh",
                serde_json::to_string(&amount).expect("serialises"),
            ),
        ];
        for (field, key, fresh, value) in repeats {
            let marker = format!(r#""{field}":{{"#);
            assert!(text.contains(&marker), "{marker} in {text}");
            let insert =
                |key: &str| text.replacen(&marker, &format!(r#"{marker}"{key}":{value},"#), 1);
            assert!(refuses::<ObservedState>(&insert(key)), "{field}");
            assert!(!refuses::<ObservedState>(&insert(fresh)), "{field}");
        }
    }

    #[test]
    fn model_observed_fees_are_quantities() {
        let text = serde_json::to_string(&base_observation()).expect("serialises");
        assert!(
            text.contains(r#""base_fee_per_gas":"0x4c4b40","priority_fee_per_gas":"0x3e8""#),
            "{text}"
        );
        let value: serde_json::Value = serde_json::from_str(&text).expect("parses");
        let back: ChainObservation = serde_json::from_value(value).expect("deserialises");
        assert_eq!(back, base_observation());
    }

    #[test]
    fn model_observed_read_call_id_is_the_dedup_key() {
        // Two resources asking for the same value on the same chain share one read.
        let kinds = every_read_kind();
        let from_vault = ReadCall::new(Chain::Base, every_read_kind().swap_remove(0));
        let from_gauge = ReadCall::new(Chain::Base, every_read_kind().swap_remove(0));
        assert_eq!(from_vault.id, from_gauge.id);
        let mut ids: BTreeSet<ReadCallId> = kinds
            .iter()
            .map(|kind| ReadCallId::of(Chain::Base, kind))
            .collect();
        assert_eq!(ids.len(), kinds.len(), "every kind has its own id");
        ids.insert(from_vault.id);
        ids.insert(from_gauge.id);
        assert_eq!(ids.len(), kinds.len(), "repeated reads collapse");

        let other_chain = ReadCallId::of(Chain::Optimism, &from_vault.kind);
        let other_calldata = ReadCallId::of(
            Chain::Base,
            &ReadKind::EthCall {
                target: TOKEN,
                calldata: Bytes::from_static(&[0x70, 0xa0, 0x82, 0x32]),
            },
        );
        let other_topic = ReadCallId::of(
            Chain::Base,
            &ReadKind::Logs {
                address: TOKEN,
                topics: Box::new([Some(B256::repeat_byte(0x02)), None, None, Some(B256::ZERO)]),
                from_block: 64_184_800,
            },
        );
        for other in [other_chain, other_calldata, other_topic] {
            assert!(!ids.contains(&other));
        }
    }

    #[test]
    fn model_observed_digest_orders_chains_by_id() {
        // Optimism (10) is declared after Base (8453): the digest writes it first.
        let golden = golden_observed();
        let mut manual = CanonicalWriter::new("hpm.dev/v2/observed");
        manual.write_u32(2).write_u64(10);
        optimism_observation().write_canonical(&mut manual);
        manual.write_u64(8453);
        base_observation().write_canonical(&mut manual);
        assert_eq!(golden.digest(), manual.finalize());
    }

    #[test]
    fn model_observed_digest_ignores_the_block_but_not_the_values() {
        let golden = golden_observed();
        let digest = golden.digest();
        let mut reorged = golden.clone();
        if let Some(base) = reorged.chains.get_mut(&Chain::Base) {
            base.block.hash = B256::repeat_byte(0xff);
        }
        assert_eq!(
            reorged.digest(),
            digest,
            "a block hash alone changes nothing"
        );

        let mut unavailable = golden.clone();
        if let Some(base) = unavailable.chains.get_mut(&Chain::Base) {
            for balance in base.balances.values_mut() {
                *balance = Observed::Unavailable(UnavailableReason::RpcTimeout);
            }
        }
        let mut cheaper = golden.clone();
        if let Some(base) = cheaper.chains.get_mut(&Chain::Base) {
            base.base_fee_per_gas = 1;
        }
        let mut new_code = golden;
        if let Some(base) = new_code.chains.get_mut(&Chain::Base) {
            for account in base.accounts.values_mut() {
                account.code = AccountCode::Delegated7702(POOL);
            }
        }
        for changed in [unavailable, cheaper, new_code] {
            assert_ne!(changed.digest(), digest);
        }
    }

    #[test]
    fn model_observed_converts_into_known() {
        let known: Known<u8> = Observed::Known(7_u8).into();
        assert_eq!(known, Known::Known(7));
        let missing: Known<u8> = Observed::Unavailable(UnavailableReason::MissingWitness).into();
        assert_eq!(
            missing,
            Known::Unavailable(UnavailableReason::MissingWitness)
        );
        assert!(matches!(
            missing.accept_stale(0),
            Err(StaleRejectError::Unavailable(
                UnavailableReason::MissingWitness
            ))
        ));
        assert_eq!(
            Observed::Known(2_u8).map(u16::from).into_result(),
            Ok(2_u16)
        );
        assert_eq!(
            Observed::<u8>::Unavailable(UnavailableReason::RpcTimeout).into_result(),
            Err(UnavailableReason::RpcTimeout)
        );
    }

    #[test]
    fn model_observed_refuses_a_third_state() {
        assert!(refuses::<Observed<u8>>(r#"{"stale":{"value":1}}"#));
        assert!(refuses::<Observed<u8>>(r#"{"unknown":"unbound"}"#));
        assert_eq!(
            serde_json::to_string(&Observed::Known(1_u8)).expect("serialises"),
            r#"{"known":1}"#
        );
        let weights = WeightMap::new(vec![(POOL, hpm_domain::Bps::FULL)]).expect("valid");
        let exact = ObservedAttr::Exact(AttrValue::Weights(weights));
        assert_eq!(round_trip(&exact), exact);
    }

    #[test]
    fn model_observed_manifest_proxy_evidence_round_trip_and_digest() {
        // Legacy JSON lacking `proxy` deserializes cleanly with `proxy: None`.
        let legacy_json = format!(
            r#"{{"manifest":{{"id":"aave_v3_pool_base","codehash":"{}"}}}}"#,
            B256::repeat_byte(0x0c)
        );
        let legacy: CodeIdentity =
            serde_json::from_str(&legacy_json).expect("legacy manifest identity parses");
        assert_eq!(
            legacy,
            CodeIdentity::Manifest {
                id: "aave_v3_pool_base".into(),
                codehash: B256::repeat_byte(0x0c),
                proxy: None,
            }
        );

        let single = CodeIdentity::Manifest {
            id: "aave_v3_pool_base".into(),
            codehash: B256::repeat_byte(0x0c),
            proxy: Some(Box::new(ManifestProxyEvidence::SingleImpl {
                implementation: POOL,
                implementation_codehash: B256::repeat_byte(0x11),
            })),
        };
        let beacon = CodeIdentity::Manifest {
            id: "makina_yaaplc_machine_base".into(),
            codehash: B256::repeat_byte(0x0c),
            proxy: Some(Box::new(ManifestProxyEvidence::Beacon {
                beacon: NFT,
                beacon_codehash: B256::repeat_byte(0x22),
                implementation: POOL,
                implementation_codehash: B256::repeat_byte(0x11),
            })),
        };
        let facet_a = VerifiedDiamondFacet {
            selector: [0xaa, 0xbb, 0xcc, 0xdd],
            facet_address: POOL,
            facet_codehash: B256::repeat_byte(0x33),
        };
        let facet_b = VerifiedDiamondFacet {
            selector: [0x11, 0x22, 0x33, 0x44],
            facet_address: TOKEN,
            facet_codehash: B256::repeat_byte(0x44),
        };
        let diamond_ab = CodeIdentity::Manifest {
            id: "diamond_router".into(),
            codehash: B256::repeat_byte(0x0c),
            proxy: Some(Box::new(ManifestProxyEvidence::Diamond {
                facets: vec![facet_a, facet_b],
            })),
        };
        let diamond_ba = CodeIdentity::Manifest {
            id: "diamond_router".into(),
            codehash: B256::repeat_byte(0x0c),
            proxy: Some(Box::new(ManifestProxyEvidence::Diamond {
                facets: vec![facet_b, facet_a],
            })),
        };

        for id in [&legacy, &single, &beacon, &diamond_ab] {
            assert_eq!(&round_trip(id), id);
        }

        let digest_of = |id: &CodeIdentity| {
            let mut w = CanonicalWriter::new("t");
            id.write_canonical(&mut w);
            w.finalize()
        };
        assert_ne!(digest_of(&legacy), digest_of(&single));
        assert_ne!(digest_of(&single), digest_of(&beacon));
        assert_eq!(
            digest_of(&diamond_ab),
            digest_of(&diamond_ba),
            "diamond facet digest must be independent of input ordering"
        );
    }
}
