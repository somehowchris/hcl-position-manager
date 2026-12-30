//! Desired state: what a schema 2.0.0 strategy declares, as compiled by `hpm-hcl` (design §4.2
//! "Desired state").
//!
//! [`DesiredState::digest`] is the `desired_digest` of the intent id (§5.4.4) and of the plan
//! artefact, which `hpm apply` recompiles and compares (DD-36).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use alloy_primitives::{Address, B256, U256};
use hpm_domain::{
    AssetId, Bps, CanonicalWriter, Chain, DiagCode, MandateV2, PolicyId, ResourceAddress,
    ResourceTypeRef,
};
use serde::{Deserialize, Serialize, Serializer};

use super::{WriteCanonical, is_identifier, serde_pairs, write_chain_set, write_map};

/// Name of a resource-schema attribute, `[A-Za-z_][A-Za-z0-9_]*`.
///
/// Serialises as its text and is ordered by it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct AttrName(String);

/// An attribute name that is not `[A-Za-z_][A-Za-z0-9_]*`.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid attribute name `{0}`: expected [A-Za-z_][A-Za-z0-9_]*")]
pub struct AttrNameError(pub String);

impl AttrNameError {
    /// Stable diagnostic code: an invalid identifier.
    ///
    /// `E2002` ("Unresolved identifier or reference") is reused because design §3.7 assigns no
    /// code to a malformed attribute name: text that is not an identifier cannot resolve to an
    /// attribute. The erratum is recorded for §3.7.
    #[must_use]
    pub const fn diag_code(&self) -> DiagCode {
        DiagCode::E2002
    }
}

impl AttrName {
    /// Builds a validated attribute name.
    ///
    /// # Errors
    ///
    /// Returns [`AttrNameError`] if `name` is not `[A-Za-z_][A-Za-z0-9_]*`.
    pub fn new(name: &str) -> Result<Self, AttrNameError> {
        Self::try_from(String::from(name))
    }

    /// The name's text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for AttrName {
    type Error = AttrNameError;

    fn try_from(name: String) -> Result<Self, Self::Error> {
        if is_identifier(&name) {
            Ok(Self(name))
        } else {
            Err(AttrNameError(name))
        }
    }
}

impl FromStr for AttrName {
    type Err = AttrNameError;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        Self::new(name)
    }
}

impl From<AttrName> for String {
    fn from(name: AttrName) -> Self {
        name.0
    }
}

impl fmt::Display for AttrName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl WriteCanonical for AttrName {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_str(&self.0);
    }
}

/// Everything a schema 2.0.0 strategy declares, keyed for deterministic iteration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DesiredState {
    /// Workspace label.
    pub workspace: String,
    /// Currency every value, threshold and reference price is expressed in.
    pub base_currency: AssetId,
    /// Declared accounts by name.
    #[serde(deserialize_with = "serde_pairs::unique_object::deserialize")]
    pub accounts: BTreeMap<String, AccountDecl>,
    /// Desired positions by address, `for_each` instances expanded.
    #[serde(deserialize_with = "serde_pairs::unique_object::deserialize")]
    pub resources: BTreeMap<ResourceAddress, DesiredResource>,
    /// Compound policies by name.
    #[serde(deserialize_with = "serde_pairs::unique_object::deserialize")]
    pub policies: BTreeMap<String, CompiledPolicy>,
    /// Risk mandates by name.
    #[serde(deserialize_with = "serde_pairs::unique_object::deserialize")]
    pub mandates: BTreeMap<String, MandateV2>,
}

impl DesiredState {
    /// Canonical digest, `CanonicalWriter("hpm.dev/v2/desired")`: workspace, base currency,
    /// then accounts, resources, policies and mandates in key order (a mandate as its own
    /// canonical hash). Map insertion order and chain declaration order do not change it.
    #[must_use]
    pub fn digest(&self) -> B256 {
        let mut w = CanonicalWriter::new("hpm.dev/v2/desired");
        w.write_str(&self.workspace);
        self.base_currency.write_canonical(&mut w);
        write_map(&mut w, &self.accounts);
        write_map(&mut w, &self.resources);
        write_map(&mut w, &self.policies);
        write_map(&mut w, &self.mandates);
        let decimal_count = self
            .resources
            .values()
            .filter(|res| !res.quantity_decimals.is_empty())
            .count();
        if decimal_count > 0 {
            w.write_u8(1);
            w.write_len(decimal_count);
            for (addr, res) in &self.resources {
                if !res.quantity_decimals.is_empty() {
                    addr.write_canonical(&mut w);
                    write_map(&mut w, &res.quantity_decimals);
                }
            }
        }
        w.finalize()
    }
}

/// A declared account: an EOA, or a Safe with the EOA account that submits for it.
///
/// Only addresses and reserves are declared; code, owners, threshold and nonce are observed.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed account kinds; Caliber arrives in DS-2b as a reviewed addition"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AccountDecl {
    /// An EOA that holds, operates and submits.
    Eoa {
        /// Account address.
        address: Address,
        /// Chains the account operates on.
        chains: BTreeSet<Chain>,
        /// Amounts kept out of free inventory.
        reserves: Vec<Reserve>,
        /// Native amount kept for gas, if declared (else a per-chain default).
        gas_reserve_wei: Option<U256>,
    },
    /// A Safe holder.
    Safe {
        /// Safe address.
        address: Address,
        /// Name of the EOA account that submits the Safe's transactions.
        submitter: String,
        /// Chains the account operates on.
        chains: BTreeSet<Chain>,
        /// Amounts kept out of free inventory.
        reserves: Vec<Reserve>,
        /// Native amount kept for gas, if declared (else a per-chain default).
        gas_reserve_wei: Option<U256>,
    },
}

impl WriteCanonical for AccountDecl {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        match self {
            Self::Eoa {
                address,
                chains,
                reserves,
                gas_reserve_wei,
            } => {
                w.write_u8(0).write_address(*address);
                write_chain_set(w, chains);
                reserves.write_canonical(w);
                gas_reserve_wei.write_canonical(w);
            }
            Self::Safe {
                address,
                submitter,
                chains,
                reserves,
                gas_reserve_wei,
            } => {
                w.write_u8(1).write_address(*address).write_str(submitter);
                write_chain_set(w, chains);
                reserves.write_canonical(w);
                gas_reserve_wei.write_canonical(w);
            }
        }
    }
}

/// An amount of one asset kept out of free inventory.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reserve {
    /// Reserved asset.
    pub asset: AssetId,
    /// Reserved amount in the asset's smallest units.
    pub amount: U256,
}

impl WriteCanonical for Reserve {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        self.asset.write_canonical(w);
        w.write_u256(self.amount);
    }
}

/// One desired position instance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DesiredResource {
    /// Instance address (equal to its key in [`DesiredState::resources`]).
    pub address: ResourceAddress,
    /// Provider resource it instantiates.
    pub type_ref: ResourceTypeRef,
    /// Chain it sits on.
    pub chain: Chain,
    /// Name of the holding account.
    pub account: String,
    /// Declared attribute values, type-checked against the resource schema.
    #[serde(deserialize_with = "serde_pairs::unique_object::deserialize")]
    pub attrs: BTreeMap<AttrName, AttrValue>,
    /// Asset decimals for declared quantity attributes, populated by the strategy compiler so
    /// multi-asset providers scale decimal `min_change` thresholds accurately (e.g. 6 for USDC
    /// vs 18 for WETH).
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "serde_pairs::unique_object::deserialize"
    )]
    pub quantity_decimals: BTreeMap<AttrName, u8>,
    /// Funding of the first creation, if the schema accepts `initial`.
    pub initial: Option<InitialFunding>,
}

impl WriteCanonical for DesiredResource {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        self.address.write_canonical(w);
        self.type_ref.write_canonical(w);
        self.chain.write_canonical(w);
        w.write_str(&self.account);
        write_map(w, &self.attrs);
        self.initial.write_canonical(w);
    }
}

/// Funding of a position's first creation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InitialFunding {
    /// Funding asset (on the position's chain).
    pub asset: AssetId,
    /// Funding amount in the asset's smallest units.
    pub amount: U256,
}

impl WriteCanonical for InitialFunding {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        self.asset.write_canonical(w);
        w.write_u256(self.amount);
    }
}

/// A declared attribute value, typed by the resource schema.
#[expect(
    clippy::exhaustive_enums,
    reason = "one variant per schema attribute type (design §3.3 AttrType)"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum AttrValue {
    /// An asset.
    Asset(AssetId),
    /// An address.
    Address(Address),
    /// An amount in smallest units.
    Quantity(U256),
    /// A flag.
    Flag(bool),
    /// One of the schema's enumerated values.
    Enum(String),
    /// A lock term.
    Term(TermSpec),
    /// A weight map.
    Weights(WeightMap),
    /// A provider object.
    Object(ObjectValue),
    /// A concentrated-liquidity tick range.
    TickRange {
        /// Lower tick.
        lower: i32,
        /// Upper tick.
        upper: i32,
    },
    /// A concentrated-liquidity pool key.
    PoolKey {
        /// First token, by address order.
        token0: Address,
        /// Second token.
        token1: Address,
        /// Tick spacing.
        tick_spacing: i32,
    },
}

impl WriteCanonical for AttrValue {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        match self {
            Self::Asset(asset) => {
                w.write_u8(0);
                asset.write_canonical(w);
            }
            Self::Address(address) => {
                w.write_u8(1).write_address(*address);
            }
            Self::Quantity(amount) => {
                w.write_u8(2).write_u256(*amount);
            }
            Self::Flag(flag) => {
                w.write_u8(3);
                flag.write_canonical(w);
            }
            Self::Enum(value) => {
                w.write_u8(4).write_str(value);
            }
            Self::Term(term) => {
                w.write_u8(5);
                term.write_canonical(w);
            }
            Self::Weights(weights) => {
                w.write_u8(6);
                weights.write_canonical(w);
            }
            Self::Object(object) => {
                w.write_u8(7);
                object.write_canonical(w);
            }
            Self::TickRange { lower, upper } => {
                w.write_u8(8);
                lower.write_canonical(w);
                upper.write_canonical(w);
            }
            Self::PoolKey {
                token0,
                token1,
                tick_spacing,
            } => {
                w.write_u8(9).write_address(*token0).write_address(*token1);
                tick_spacing.write_canonical(w);
            }
        }
    }
}

/// A lock term.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed term grammar: max, permanent or a week count"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum TermSpec {
    /// The longest term the escrow allows, kept extended.
    Max,
    /// A permanent lock.
    Permanent,
    /// A fixed number of weeks.
    Weeks(u16),
}

impl WriteCanonical for TermSpec {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        match *self {
            Self::Max => {
                w.write_u8(0);
            }
            Self::Permanent => {
                w.write_u8(1);
            }
            Self::Weeks(weeks) => {
                w.write_u8(2).write_u16(weeks);
            }
        }
    }
}

/// A full allocation of basis points over addresses.
///
/// Keys are strictly ascending (Solidity `uint160` order, DD-11), every share is non-zero, the
/// shares sum to exactly 10 000 and there are at most [`WeightMap::MAX_ENTRIES`] entries.
/// Serialises as a list of `[address, bps]` pairs and deserialises only through
/// [`WeightMap::new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash, Deserialize)]
#[serde(try_from = "Vec<(Address, Bps)>")]
pub struct WeightMap {
    entries: Vec<(Address, Bps)>,
}

/// A weight list that is not a valid [`WeightMap`].
#[expect(
    clippy::exhaustive_enums,
    reason = "closed weight-map invariants; each maps to one diagnostic code"
)]
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum WeightMapError {
    /// More entries than [`WeightMap::MAX_ENTRIES`].
    #[error("{len} weight entries exceed the maximum of {max}")]
    TooMany {
        /// Number of entries given.
        len: usize,
        /// Maximum accepted.
        max: usize,
    },
    /// A key is lower than the key before it.
    #[error("weight key {0} is out of ascending order")]
    Unsorted(Address),
    /// A key equals the key before it.
    #[error("duplicate weight key {0}")]
    Duplicate(Address),
    /// A share is zero.
    #[error("weight key {0} has a zero share")]
    ZeroShare(Address),
    /// The shares do not sum to 10 000 (the sum saturates at `u32::MAX`).
    #[error("weights sum to {0} basis points, not 10000")]
    Sum(u32),
}

impl WeightMapError {
    /// Stable diagnostic code for this failure.
    ///
    /// Keys out of strictly ascending order share `E5042` ("Duplicate weight key") with a
    /// repeated key: both break DD-11's one canonical key order, and design §3.6 has no separate
    /// code. The erratum is recorded for §3.6.
    #[must_use]
    pub const fn diag_code(&self) -> DiagCode {
        match self {
            Self::TooMany { .. } => DiagCode::E5041,
            Self::Unsorted(_) | Self::Duplicate(_) => DiagCode::E5042,
            Self::ZeroShare(_) => DiagCode::E5043,
            Self::Sum(_) => DiagCode::E5040,
        }
    }
}

impl WeightMap {
    /// Most entries any weight map may hold: the 256-element bound of every recipe collection
    /// (`E2112`). A schema's own `max_items` (for example 20) is checked at compile time.
    pub const MAX_ENTRIES: usize = 256;

    /// Builds a validated weight map.
    ///
    /// # Errors
    ///
    /// Returns [`WeightMapError`] for more than [`Self::MAX_ENTRIES`] entries, keys that are not
    /// strictly ascending, a zero share or shares that do not sum to 10 000.
    pub fn new(entries: Vec<(Address, Bps)>) -> Result<Self, WeightMapError> {
        validate_weights(&entries)?;
        Ok(Self { entries })
    }

    /// Entries in ascending key order.
    #[must_use]
    pub fn entries(&self) -> &[(Address, Bps)] {
        &self.entries
    }

    /// Share of `key`, if it has one.
    #[must_use]
    pub fn share(&self, key: &Address) -> Option<Bps> {
        self.entries
            .binary_search_by(|(entry, _)| entry.cmp(key))
            .ok()
            .and_then(|index| self.entries.get(index))
            .map(|&(_, share)| share)
    }
}

/// Checks the [`WeightMap`] invariants in order: count, then per entry the share and the key
/// order, then the sum.
fn validate_weights(entries: &[(Address, Bps)]) -> Result<(), WeightMapError> {
    if entries.len() > WeightMap::MAX_ENTRIES {
        return Err(WeightMapError::TooMany {
            len: entries.len(),
            max: WeightMap::MAX_ENTRIES,
        });
    }
    let mut previous: Option<Address> = None;
    for &(key, share) in entries {
        if share == Bps::ZERO {
            return Err(WeightMapError::ZeroShare(key));
        }
        match previous.map(|prev| key.cmp(&prev)) {
            Some(core::cmp::Ordering::Less) => return Err(WeightMapError::Unsorted(key)),
            Some(core::cmp::Ordering::Equal) => return Err(WeightMapError::Duplicate(key)),
            Some(core::cmp::Ordering::Greater) | None => {}
        }
        previous = Some(key);
    }
    let sum = entries
        .iter()
        .fold(0_u32, |sum, (_, share)| sum.saturating_add(share.raw()));
    if sum == Bps::FULL.raw() {
        Ok(())
    } else {
        Err(WeightMapError::Sum(sum))
    }
}

impl TryFrom<Vec<(Address, Bps)>> for WeightMap {
    type Error = WeightMapError;

    fn try_from(entries: Vec<(Address, Bps)>) -> Result<Self, Self::Error> {
        Self::new(entries)
    }
}

impl Serialize for WeightMap {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.entries.serialize(serializer)
    }
}

impl WriteCanonical for WeightMap {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        self.entries.write_canonical(w);
    }
}

/// A provider object referenced by a position attribute (for example one vault of a set).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObjectValue {
    /// Object kind declared by the provider.
    pub kind: String,
    /// Object name.
    pub name: String,
    /// Field values by name.
    #[serde(deserialize_with = "serde_pairs::unique_object::deserialize")]
    pub fields: BTreeMap<String, ObjectField>,
}

impl WriteCanonical for ObjectValue {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_str(&self.kind).write_str(&self.name);
        write_map(w, &self.fields);
    }
}

/// One field of a provider object.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed provider object field types"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ObjectField {
    /// An address.
    Address(Address),
    /// An asset.
    Asset(AssetId),
    /// An unsigned integer.
    Uint(U256),
    /// Text.
    Text(String),
}

impl WriteCanonical for ObjectField {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        match self {
            Self::Address(address) => {
                w.write_u8(0).write_address(*address);
            }
            Self::Asset(asset) => {
                w.write_u8(1);
                asset.write_canonical(w);
            }
            Self::Uint(value) => {
                w.write_u8(2).write_u256(*value);
            }
            Self::Text(text) => {
                w.write_u8(3).write_str(text);
            }
        }
    }
}

/// A compiled `policy "compound"` block.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompiledPolicy {
    /// `H("hpm.dev/v2/policy", name, version, legs)`.
    pub id: PolicyId,
    /// Policy name (the block label).
    pub name: String,
    /// Declared semantic version.
    pub version: String,
    /// Name of the risk mandate it runs under.
    pub mandate: String,
    /// Attached source positions, instances expanded in ascending order.
    pub sources: Vec<ResourceAddress>,
    /// When a harvest is due.
    pub trigger: Trigger,
    /// Distribution legs in declaration order.
    pub legs: Vec<DistributionLeg>,
}

impl WriteCanonical for CompiledPolicy {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        self.id.write_canonical(w);
        w.write_str(&self.name)
            .write_str(&self.version)
            .write_str(&self.mandate);
        self.sources.write_canonical(w);
        self.trigger.write_canonical(w);
        self.legs.write_canonical(w);
    }
}

/// Harvest trigger of a compound policy.
#[expect(
    clippy::exhaustive_enums,
    reason = "other trigger modes are reserved (E1212, DD-25)"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Trigger {
    /// Harvest iff `accrued² ≥ cost·(2·principal + cost)` (DD-08).
    ThresholdOptimal {
        /// Largest fee drag a harvest may cost.
        max_fee_drag_bps: Bps,
        /// Shortest time between two harvests.
        min_interval_secs: u64,
    },
}

impl WriteCanonical for Trigger {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        match *self {
            Self::ThresholdOptimal {
                max_fee_drag_bps,
                min_interval_secs,
            } => {
                w.write_u8(0);
                max_fee_drag_bps.write_canonical(w);
                w.write_u64(min_interval_secs);
            }
        }
    }
}

/// One `distribute` leg of a compound policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DistributionLeg {
    /// Leg index in declaration order.
    pub index: u16,
    /// Share of the proceeds.
    pub share: Bps,
    /// Where the leg goes.
    pub to: Destination,
    /// Asset the leg is converted to, if any.
    pub as_asset: Option<AssetId>,
    /// How a position set's members are weighted.
    pub weights: LegWeights,
    /// Where revenue without a matching origin goes (`by_origin` only).
    pub unmatched: Unmatched,
    /// Bucket minimum below which the leg carries over.
    pub min: Option<MinBucket>,
}

impl WriteCanonical for DistributionLeg {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_u16(self.index);
        self.share.write_canonical(w);
        self.to.write_canonical(w);
        self.as_asset.write_canonical(w);
        self.weights.write_canonical(w);
        self.unmatched.write_canonical(w);
        self.min.write_canonical(w);
    }
}

/// Destination of a distribution leg.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed distribute.to grammar (design §3.2)"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Destination {
    /// Back to the source that earned the proceed.
    Source,
    /// Converted and released to free inventory.
    Hold,
    /// One position.
    Position(ResourceAddress),
    /// The members of a position set.
    PositionSet(Vec<ResourceAddress>),
    /// A declared recipient, by name.
    Recipient(String),
}

impl WriteCanonical for Destination {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        match self {
            Self::Source => {
                w.write_u8(0);
            }
            Self::Hold => {
                w.write_u8(1);
            }
            Self::Position(address) => {
                w.write_u8(2);
                address.write_canonical(w);
            }
            Self::PositionSet(members) => {
                w.write_u8(3);
                members.write_canonical(w);
            }
            Self::Recipient(name) => {
                w.write_u8(4).write_str(name);
            }
        }
    }
}

/// How a leg to a position set weights its members.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed distribute.weights grammar (design §3.2)"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum LegWeights {
    /// Equal shares.
    Equal,
    /// Each member receives the revenue its own origin earned (D3).
    ByOrigin,
    /// Declared shares per member, summing to 10 000.
    Explicit(
        #[serde(deserialize_with = "serde_pairs::unique_object::deserialize")]
        BTreeMap<ResourceAddress, Bps>,
    ),
}

impl WriteCanonical for LegWeights {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        match self {
            Self::Equal => {
                w.write_u8(0);
            }
            Self::ByOrigin => {
                w.write_u8(1);
            }
            Self::Explicit(shares) => {
                w.write_u8(2);
                write_map(w, shares);
            }
        }
    }
}

/// Where `by_origin` revenue without a matching member goes.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed distribute.unmatched grammar (design §3.2)"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Unmatched {
    /// Spread by base-currency value of the matched revenue (DD-09).
    ProRata,
    /// Back to the source position.
    Source,
    /// Released to free inventory.
    Hold,
}

impl WriteCanonical for Unmatched {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_u8(match self {
            Self::ProRata => 0,
            Self::Source => 1,
            Self::Hold => 2,
        });
    }
}

/// Minimum bucket value below which a leg carries over.
#[expect(
    clippy::exhaustive_enums,
    reason = "a minimum is in one asset or in the base currency"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum MinBucket {
    /// An amount of one asset.
    Asset {
        /// Asset of the minimum.
        asset: AssetId,
        /// Minimum amount in its smallest units.
        amount: U256,
    },
    /// A value in base-currency units.
    Base(U256),
}

impl WriteCanonical for MinBucket {
    fn write_canonical(&self, w: &mut CanonicalWriter) {
        match self {
            Self::Asset { asset, amount } => {
                w.write_u8(0);
                asset.write_canonical(w);
                w.write_u256(*amount);
            }
            Self::Base(value) => {
                w.write_u8(1).write_u256(*value);
            }
        }
    }
}

#[cfg(test)]
pub(in crate::model) mod tests {
    use alloy_primitives::{address, b256};
    use hpm_domain::{MandateV2Parts, OutflowCap, RecipientDecl};
    use proptest::collection::{btree_map, btree_set, vec};
    use proptest::option;
    use proptest::prelude::*;
    use proptest::test_runner::{RngAlgorithm, TestRng, TestRunner};

    use super::*;
    use crate::model::json::{refuses, round_trip};
    use crate::model::strategies::{
        address, asset, attr_name, b256, bps, chain, resource_address, text, type_ref, u256,
    };

    fn run_proptest_parallel<S, MakeS, F>(
        total_cases: u32,
        seed_tag: u64,
        make_strategy: MakeS,
        check: F,
    ) where
        S: Strategy,
        S::Value: core::fmt::Debug,
        MakeS: Fn() -> S + Sync,
        F: Fn(S::Value) -> Result<(), TestCaseError> + Sync,
    {
        const MAX_WORKERS: usize = 8;
        let total = usize::try_from(total_cases).unwrap_or(0);
        let workers = std::thread::available_parallelism()
            .map_or(1, std::num::NonZeroUsize::get)
            .min(MAX_WORKERS)
            .min(total.max(1));
        if workers <= 1 {
            let mut seed = [0u8; 32];
            if let Some(dst) = seed.get_mut(0..8) {
                dst.copy_from_slice(&seed_tag.to_le_bytes());
            }
            let mut runner = TestRunner::new_with_rng(
                ProptestConfig {
                    cases: total_cases,
                    failure_persistence: None,
                    ..ProptestConfig::default()
                },
                TestRng::from_seed(RngAlgorithm::ChaCha, &seed),
            );
            let strategy = make_strategy();
            let res = runner.run(&strategy, &check);
            assert!(res.is_ok(), "proptest failed: {res:?}");
            return;
        }
        let workers_u32 = u32::try_from(workers).unwrap_or(1).max(1);
        let base_cases = total_cases.checked_div(workers_u32).unwrap_or(0);
        let rem_cases = total_cases.checked_rem(workers_u32).unwrap_or(0);
        let next_worker = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|scope| {
            let run_worker = || {
                loop {
                    let worker_idx = next_worker.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if worker_idx >= workers {
                        break;
                    }
                    let w_u32 = u32::try_from(worker_idx).unwrap_or(0);
                    let worker_cases = base_cases.saturating_add(u32::from(w_u32 < rem_cases));
                    if worker_cases == 0 {
                        continue;
                    }
                    let mut seed = [0u8; 32];
                    if let Some(dst) = seed.get_mut(0..8) {
                        dst.copy_from_slice(&seed_tag.to_le_bytes());
                    }
                    if let Some(dst) = seed.get_mut(8..16) {
                        dst.copy_from_slice(&u64::from(w_u32).to_le_bytes());
                    }
                    let mut runner = TestRunner::new_with_rng(
                        ProptestConfig {
                            cases: worker_cases,
                            failure_persistence: None,
                            ..ProptestConfig::default()
                        },
                        TestRng::from_seed(RngAlgorithm::ChaCha, &seed),
                    );
                    let strategy = make_strategy();
                    let res = runner.run(&strategy, &check);
                    assert!(res.is_ok(), "proptest failed: {res:?}");
                }
            };
            for _ in 1..workers {
                let _ = std::thread::Builder::new().spawn_scoped(scope, run_worker);
            }
            run_worker();
        });
    }

    fn lower_slug() -> impl Strategy<Value = String> {
        vec(b'a'..=b'z', 1..=6).prop_map(|bytes| String::from_utf8(bytes).expect("ascii"))
    }

    fn ident_string(max_tail: usize) -> impl Strategy<Value = String> {
        const HEAD_BYTES: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_";
        const TAIL_BYTES: &[u8] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_";
        (0..HEAD_BYTES.len(), vec(0..TAIL_BYTES.len(), 0..=max_tail)).prop_map(
            |(head_idx, tail_idxs)| {
                let mut bytes = Vec::with_capacity(tail_idxs.len().saturating_add(1));
                bytes.push(HEAD_BYTES.get(head_idx).copied().unwrap_or(b'a'));
                for idx in tail_idxs {
                    bytes.push(TAIL_BYTES.get(idx).copied().unwrap_or(b'a'));
                }
                String::from_utf8(bytes).expect("ascii identifier")
            },
        )
    }

    const KEY_A: Address = address!("0x00000000000000000000000000000000000000a1");
    const KEY_B: Address = address!("0x00000000000000000000000000000000000000b2");
    const KEY_C: Address = address!("0x00000000000000000000000000000000000000c3");

    fn bps_of(raw: u32) -> Bps {
        Bps::new(raw).expect("in range")
    }

    #[expect(
        clippy::arithmetic_side_effects,
        reason = "test data: shares are floors of a bounded total, so nothing overflows"
    )]
    pub(in crate::model) fn weight_map() -> impl Strategy<Value = WeightMap> {
        btree_set(address(), 1..6).prop_flat_map(|keys| {
            let n = keys.len();
            vec(1_u32..=100, n).prop_map(move |raw| {
                let total: u32 = raw.iter().sum();
                let mut shares: Vec<u32> = raw.iter().map(|r| r * 10_000 / total).collect();
                let assigned: u32 = shares.iter().sum();
                if let Some(first) = shares.first_mut() {
                    *first += 10_000 - assigned;
                }
                let entries = keys
                    .iter()
                    .copied()
                    .zip(shares)
                    .filter(|&(_, share)| share > 0)
                    .map(|(key, share)| (key, bps_of(share)))
                    .collect();
                WeightMap::new(entries).expect("valid by construction")
            })
        })
    }

    fn term() -> impl Strategy<Value = TermSpec> {
        prop_oneof![
            Just(TermSpec::Max),
            Just(TermSpec::Permanent),
            any::<u16>().prop_map(TermSpec::Weeks),
        ]
    }

    fn object_field() -> impl Strategy<Value = ObjectField> {
        prop_oneof![
            address().prop_map(ObjectField::Address),
            asset().prop_map(ObjectField::Asset),
            u256().prop_map(ObjectField::Uint),
            text().prop_map(ObjectField::Text),
        ]
    }

    fn object_value() -> impl Strategy<Value = ObjectValue> {
        (text(), text(), btree_map(text(), object_field(), 0..3))
            .prop_map(|(kind, name, fields)| ObjectValue { kind, name, fields })
    }

    pub(in crate::model) fn attr_value() -> impl Strategy<Value = AttrValue> {
        prop_oneof![
            asset().prop_map(AttrValue::Asset),
            address().prop_map(AttrValue::Address),
            u256().prop_map(AttrValue::Quantity),
            any::<bool>().prop_map(AttrValue::Flag),
            text().prop_map(AttrValue::Enum),
            term().prop_map(AttrValue::Term),
            weight_map().prop_map(AttrValue::Weights),
            object_value().prop_map(AttrValue::Object),
            (any::<i32>(), any::<i32>())
                .prop_map(|(lower, upper)| AttrValue::TickRange { lower, upper }),
            (address(), address(), any::<i32>()).prop_map(|(token0, token1, tick_spacing)| {
                AttrValue::PoolKey {
                    token0,
                    token1,
                    tick_spacing,
                }
            }),
        ]
    }

    fn reserve() -> impl Strategy<Value = Reserve> {
        (asset(), u256()).prop_map(|(asset, amount)| Reserve { asset, amount })
    }

    fn account_decl() -> impl Strategy<Value = AccountDecl> {
        (
            address(),
            option::of(text()),
            btree_set(chain(), 0..4),
            vec(reserve(), 0..3),
            option::of(u256()),
        )
            .prop_map(|(address, submitter, chains, reserves, gas_reserve_wei)| {
                match submitter {
                    None => AccountDecl::Eoa {
                        address,
                        chains,
                        reserves,
                        gas_reserve_wei,
                    },
                    Some(submitter) => AccountDecl::Safe {
                        address,
                        submitter,
                        chains,
                        reserves,
                        gas_reserve_wei,
                    },
                }
            })
    }

    fn desired_resource() -> impl Strategy<Value = DesiredResource> {
        (
            resource_address(),
            type_ref(),
            chain(),
            text(),
            btree_map(attr_name(), attr_value(), 0..4),
            btree_map(attr_name(), 0_u8..=18_u8, 0..2),
            option::of((asset(), u256())),
        )
            .prop_map(
                |(address, type_ref, chain, account, attrs, quantity_decimals, initial)| {
                    DesiredResource {
                        address,
                        type_ref,
                        chain,
                        account,
                        attrs,
                        quantity_decimals,
                        initial: initial.map(|(asset, amount)| InitialFunding { asset, amount }),
                    }
                },
            )
    }

    fn destination() -> impl Strategy<Value = Destination> {
        prop_oneof![
            Just(Destination::Source),
            Just(Destination::Hold),
            resource_address().prop_map(Destination::Position),
            vec(resource_address(), 0..3).prop_map(Destination::PositionSet),
            text().prop_map(Destination::Recipient),
        ]
    }

    fn leg_weights() -> impl Strategy<Value = LegWeights> {
        prop_oneof![
            Just(LegWeights::Equal),
            Just(LegWeights::ByOrigin),
            btree_map(resource_address(), bps(), 0..3).prop_map(LegWeights::Explicit),
        ]
    }

    fn min_bucket() -> impl Strategy<Value = MinBucket> {
        prop_oneof![
            (asset(), u256()).prop_map(|(asset, amount)| MinBucket::Asset { asset, amount }),
            u256().prop_map(MinBucket::Base),
        ]
    }

    fn leg() -> impl Strategy<Value = DistributionLeg> {
        (
            any::<u16>(),
            bps(),
            destination(),
            option::of(asset()),
            leg_weights(),
            prop_oneof![
                Just(Unmatched::ProRata),
                Just(Unmatched::Source),
                Just(Unmatched::Hold)
            ],
            option::of(min_bucket()),
        )
            .prop_map(|(index, share, to, as_asset, weights, unmatched, min)| {
                DistributionLeg {
                    index,
                    share,
                    to,
                    as_asset,
                    weights,
                    unmatched,
                    min,
                }
            })
    }

    fn policy() -> impl Strategy<Value = CompiledPolicy> {
        (
            b256(),
            text(),
            text(),
            text(),
            vec(resource_address(), 0..3),
            (bps(), any::<u64>()),
            vec(leg(), 0..3),
        )
            .prop_map(
                |(
                    id,
                    name,
                    version,
                    mandate,
                    sources,
                    (max_fee_drag_bps, min_interval_secs),
                    legs,
                )| {
                    CompiledPolicy {
                        id: PolicyId(id),
                        name,
                        version,
                        mandate,
                        sources,
                        trigger: Trigger::ThresholdOptimal {
                            max_fee_drag_bps,
                            min_interval_secs,
                        },
                        legs,
                    }
                },
            )
    }

    fn mandate() -> impl Strategy<Value = MandateV2> {
        (
            lower_slug(),
            btree_set(chain(), 0..3),
            btree_set(lower_slug(), 0..3),
            (bps(), bps(), bps(), any::<u32>(), any::<bool>()),
            btree_map(lower_slug(), (chain(), address()), 0..2),
            vec((u256(), 1..=u64::MAX), 0..2),
        )
            .prop_map(|(name, chains, protocols, scalars, recipients, caps)| {
                let outflow_caps = recipients
                    .iter()
                    .zip(caps)
                    .map(|((name, (chain, _)), (amount, period_secs))| OutflowCap {
                        recipient: name.to_owned(),
                        asset: AssetId::native(*chain),
                        amount,
                        period_secs,
                    })
                    .collect();
                MandateV2::new(MandateV2Parts {
                    name,
                    chains,
                    protocols,
                    max_slippage_bps: scalars.0,
                    max_drain_bps: scalars.1,
                    max_price_deviation_bps: scalars.2,
                    twap_window_secs: scalars.3,
                    allow_metamorphic: scalars.4,
                    health: None,
                    recipients: recipients
                        .into_iter()
                        .map(|(name, (chain, address))| (name, RecipientDecl { chain, address }))
                        .collect(),
                    outflow_caps,
                })
                .expect("generated valid mandate")
            })
    }

    fn desired_state() -> impl Strategy<Value = DesiredState> {
        (
            text(),
            asset(),
            btree_map(text(), account_decl(), 0..3),
            vec(desired_resource(), 0..3),
            btree_map(text(), policy(), 0..2),
            btree_map(lower_slug(), mandate(), 0..2),
        )
            .prop_map(
                |(workspace, base_currency, accounts, resources, policies, mandates)| {
                    DesiredState {
                        workspace,
                        base_currency,
                        accounts,
                        resources: resources
                            .into_iter()
                            .map(|resource| (resource.address.clone(), resource))
                            .collect(),
                        policies,
                        mandates,
                    }
                },
            )
    }

    const USDC: AssetId = AssetId::erc20(Chain::Base, KEY_C);

    fn source() -> ResourceAddress {
        ResourceAddress::new("stake", None).expect("valid")
    }

    fn member() -> ResourceAddress {
        ResourceAddress::new("vaults", Some("a")).expect("valid")
    }

    fn golden_resource() -> DesiredResource {
        let weights = WeightMap::new(vec![(KEY_A, bps_of(6_000)), (KEY_B, bps_of(4_000))])
            .expect("valid weights");
        let attrs = BTreeMap::from([
            (
                AttrName::new("allocation").expect("valid"),
                AttrValue::Weights(weights),
            ),
            (
                AttrName::new("term").expect("valid"),
                AttrValue::Term(TermSpec::Max),
            ),
            (
                AttrName::new("range").expect("valid"),
                AttrValue::TickRange {
                    lower: -600,
                    upper: 600,
                },
            ),
            (
                AttrName::new("vault").expect("valid"),
                AttrValue::Object(ObjectValue {
                    kind: "machine".into(),
                    name: "a".into(),
                    fields: BTreeMap::from([("token".into(), ObjectField::Asset(USDC))]),
                }),
            ),
        ]);
        DesiredResource {
            address: source(),
            type_ref: ResourceTypeRef {
                module_source: "protocols/example/provider.hcl".into(),
                module_sha256: B256::repeat_byte(0x01),
                resource: "stake".into(),
            },
            chain: Chain::Base,
            account: "main".into(),
            attrs,
            quantity_decimals: BTreeMap::new(),
            initial: Some(InitialFunding {
                asset: USDC,
                amount: U256::from(1_000_000_u64),
            }),
        }
    }

    fn golden_policy() -> CompiledPolicy {
        CompiledPolicy {
            id: PolicyId(B256::repeat_byte(0x0d)),
            name: "revenue".into(),
            version: "1.0.0".into(),
            mandate: "default".into(),
            sources: vec![source()],
            trigger: Trigger::ThresholdOptimal {
                max_fee_drag_bps: bps_of(500),
                min_interval_secs: 0,
            },
            legs: vec![
                DistributionLeg {
                    index: 0,
                    share: bps_of(7_000),
                    to: Destination::PositionSet(vec![member()]),
                    as_asset: None,
                    weights: LegWeights::ByOrigin,
                    unmatched: Unmatched::ProRata,
                    min: Some(MinBucket::Base(U256::from(5_u8))),
                },
                DistributionLeg {
                    index: 1,
                    share: bps_of(3_000),
                    to: Destination::Recipient("treasury".into()),
                    as_asset: Some(USDC),
                    weights: LegWeights::Explicit(BTreeMap::from([(member(), bps_of(10_000))])),
                    unmatched: Unmatched::Hold,
                    min: Some(MinBucket::Asset {
                        asset: USDC,
                        amount: U256::from(10_u8),
                    }),
                },
            ],
        }
    }

    fn golden_mandate() -> MandateV2 {
        MandateV2::new(MandateV2Parts {
            name: "default".into(),
            chains: BTreeSet::from([Chain::Base, Chain::EthereumMainnet]),
            protocols: BTreeSet::from(["example".into()]),
            max_slippage_bps: bps_of(50),
            max_drain_bps: bps_of(100),
            max_price_deviation_bps: bps_of(50),
            twap_window_secs: 1_800,
            allow_metamorphic: false,
            health: None,
            recipients: BTreeMap::from([(
                "treasury".into(),
                RecipientDecl {
                    chain: Chain::Base,
                    address: KEY_C,
                },
            )]),
            outflow_caps: vec![OutflowCap {
                recipient: "treasury".into(),
                asset: USDC,
                amount: U256::from(1_000_u64),
                period_secs: 604_800,
            }],
        })
        .expect("valid golden mandate")
    }

    /// A fixed desired state touching every type, for the golden digest.
    fn golden_desired() -> DesiredState {
        DesiredState {
            workspace: "golden".into(),
            base_currency: USDC,
            accounts: BTreeMap::from([(
                "main".into(),
                AccountDecl::Eoa {
                    address: address!("0x1111111111111111111111111111111111111111"),
                    chains: BTreeSet::from([Chain::Base, Chain::Optimism]),
                    reserves: vec![Reserve {
                        asset: AssetId::native(Chain::Base),
                        amount: U256::from(5_u8),
                    }],
                    gas_reserve_wei: Some(U256::from(5_000_000_u64)),
                },
            )]),
            resources: BTreeMap::from([(source(), golden_resource())]),
            policies: BTreeMap::from([("revenue".into(), golden_policy())]),
            mandates: BTreeMap::from([("default".into(), golden_mandate())]),
        }
    }

    #[test]
    fn model_desired_state_round_trips() {
        run_proptest_parallel(256, 0x1001, desired_state, |state| {
            let restored = round_trip(&state);
            prop_assert_eq!(&restored, &state);
            prop_assert_eq!(restored.digest(), state.digest());
            Ok(())
        });
    }

    #[test]
    fn model_desired_attr_value_round_trips() {
        run_proptest_parallel(256, 0x1002, attr_value, |value| {
            prop_assert_eq!(round_trip(&value), value);
            Ok(())
        });
    }

    #[test]
    fn model_desired_weight_map_round_trips() {
        run_proptest_parallel(256, 0x1003, weight_map, |weights| {
            prop_assert_eq!(&round_trip(&weights), &weights);
            for &(key, share) in weights.entries() {
                prop_assert_eq!(weights.share(&key), Some(share));
            }
            Ok(())
        });
    }

    #[test]
    fn model_desired_attr_name_round_trips() {
        run_proptest_parallel(
            256,
            0x1004,
            || ident_string(16),
            |name| {
                let attr = AttrName::new(&name).expect("valid by construction");
                prop_assert_eq!(attr.as_str(), name.as_str());
                prop_assert_eq!(round_trip(&attr), attr);
                Ok(())
            },
        );
    }

    #[test]
    fn model_desired_attr_name_order_is_text_order() {
        run_proptest_parallel(
            256,
            0x1005,
            || (ident_string(3), ident_string(3)),
            |(a, b)| {
                let left = AttrName::new(&a).expect("valid");
                let right = AttrName::new(&b).expect("valid");
                prop_assert_eq!(left.cmp(&right), a.cmp(&b));
                Ok(())
            },
        );
    }

    #[test]
    fn model_desired_digest_golden() {
        assert_eq!(
            golden_desired().digest(),
            b256!("0xb1aa77f9d2060670b724748f25c5d433b1e4c3480ed38ea897ddcfd8eb6d0cb3")
        );
    }

    #[test]
    fn model_desired_digest_layout_of_an_empty_state() {
        let empty = DesiredState {
            workspace: "w".into(),
            base_currency: AssetId::native(Chain::Optimism),
            accounts: BTreeMap::new(),
            resources: BTreeMap::new(),
            policies: BTreeMap::new(),
            mandates: BTreeMap::new(),
        };
        let mut manual = CanonicalWriter::new("hpm.dev/v2/desired");
        manual.write_str("w").write_u64(10).write_u8(0);
        for _ in 0..4 {
            manual.write_u32(0);
        }
        assert_eq!(empty.digest(), manual.finalize());
    }

    #[test]
    fn model_desired_digest_writes_chains_by_id() {
        // Optimism (10) is declared after Base (8453) but sorts before it by id: the account's
        // chain set must hash like the id-ordered list [10, 8453], whatever the declaration order.
        let state = golden_desired();
        let chains = match state.accounts.get("main") {
            Some(AccountDecl::Eoa { chains, .. }) => Some(chains),
            _ => None,
        }
        .expect("golden account is an EOA");
        let mut by_id = CanonicalWriter::new("t");
        write_chain_set(&mut by_id, chains);
        let mut manual = CanonicalWriter::new("t");
        manual.write_u32(2).write_u64(10).write_u64(8453);
        assert_eq!(by_id.finalize(), manual.finalize());
    }

    #[test]
    fn model_desired_digest_changes_with_every_part() {
        let base = golden_desired();
        let digest = base.digest();
        let mut renamed = base.clone();
        renamed.workspace.push('x');
        let mut no_mandate = base.clone();
        no_mandate.mandates.clear();
        let mut other_currency = base.clone();
        other_currency.base_currency = AssetId::native(Chain::Base);
        let mut no_policy = base.clone();
        no_policy.policies.clear();
        let mut other_attr = base;
        if let Some(resource) = other_attr.resources.values_mut().next() {
            resource.attrs.insert(
                AttrName::new("term").expect("valid"),
                AttrValue::Term(TermSpec::Permanent),
            );
        }
        for changed in [renamed, no_mandate, other_currency, no_policy, other_attr] {
            assert_ne!(changed.digest(), digest);
        }
    }

    #[test]
    fn model_desired_weight_map_rejects_each_defect() {
        let ok = |entries: Vec<(Address, Bps)>| WeightMap::new(entries);
        assert!(ok(vec![(KEY_A, bps_of(10_000))]).is_ok());
        assert_eq!(
            ok(vec![(KEY_B, bps_of(5_000)), (KEY_A, bps_of(5_000))]),
            Err(WeightMapError::Unsorted(KEY_A))
        );
        assert_eq!(
            ok(vec![(KEY_A, bps_of(5_000)), (KEY_A, bps_of(5_000))]),
            Err(WeightMapError::Duplicate(KEY_A))
        );
        assert_eq!(
            ok(vec![(KEY_A, Bps::ZERO), (KEY_B, bps_of(10_000))]),
            Err(WeightMapError::ZeroShare(KEY_A))
        );
        assert_eq!(
            ok(vec![(KEY_A, bps_of(4_000)), (KEY_B, bps_of(5_999))]),
            Err(WeightMapError::Sum(9_999))
        );
        assert_eq!(ok(Vec::new()), Err(WeightMapError::Sum(0)));
        let over_long: Vec<(Address, Bps)> = (0..=WeightMap::MAX_ENTRIES)
            .map(|i| (indexed_key(i), bps_of(1)))
            .collect();
        assert_eq!(
            ok(over_long),
            Err(WeightMapError::TooMany {
                len: WeightMap::MAX_ENTRIES + 1,
                max: WeightMap::MAX_ENTRIES
            })
        );
    }

    #[test]
    fn model_desired_weight_map_errors_carry_diag_codes() {
        assert_eq!(
            WeightMapError::TooMany { len: 0, max: 0 }.diag_code(),
            DiagCode::E5041
        );
        assert_eq!(WeightMapError::Unsorted(KEY_A).diag_code(), DiagCode::E5042);
        assert_eq!(
            WeightMapError::Duplicate(KEY_A).diag_code(),
            DiagCode::E5042
        );
        assert_eq!(
            WeightMapError::ZeroShare(KEY_A).diag_code(),
            DiagCode::E5043
        );
        assert_eq!(WeightMapError::Sum(0).diag_code(), DiagCode::E5040);
        assert_eq!(AttrNameError(String::new()).diag_code(), DiagCode::E2002);
    }

    #[test]
    fn model_desired_crafted_weight_json_fails() {
        let pair = |key: Address, share: u32| format!(r#"["{key}",{share}]"#);
        let list = |pairs: &[String]| format!("[{}]", pairs.join(","));
        assert!(serde_json::from_str::<WeightMap>(&list(&[pair(KEY_A, 10_000)])).is_ok());
        for crafted in [
            list(&[pair(KEY_B, 5_000), pair(KEY_A, 5_000)]),
            list(&[pair(KEY_A, 5_000), pair(KEY_A, 5_000)]),
            list(&[pair(KEY_A, 0), pair(KEY_B, 10_000)]),
            list(&[pair(KEY_A, 4_000), pair(KEY_B, 5_999)]),
            list(&[pair(KEY_A, 10_001)]),
            list(&[]),
            format!(r#"{{"entries":{}}}"#, list(&[pair(KEY_A, 10_000)])),
        ] {
            assert!(refuses::<WeightMap>(&crafted), "{crafted}");
        }
        let over_long: Vec<String> = (0..=WeightMap::MAX_ENTRIES)
            .map(|i| pair(indexed_key(i), 1))
            .collect();
        assert!(refuses::<WeightMap>(&list(&over_long)));
    }

    #[test]
    fn model_desired_attr_name_rejects_invalid_text() {
        for name in ["", "9lives", "a-b", "a.b", "a b", "é", "a[\"k\"]"] {
            assert_eq!(
                AttrName::new(name),
                Err(AttrNameError(name.to_owned())),
                "name {name:?}"
            );
            let json = serde_json::to_string(name).expect("serialises");
            assert!(refuses::<AttrName>(&json), "serde refuses {name:?}");
        }
        assert_eq!(
            "_amount0".parse::<AttrName>().map(String::from),
            Ok("_amount0".to_owned())
        );
        assert_eq!(AttrName::new("term").expect("valid").to_string(), "term");
    }

    #[test]
    fn model_desired_attr_name_is_a_json_map_key() {
        let attrs = BTreeMap::from([(
            AttrName::new("amount").expect("valid"),
            AttrValue::Quantity(U256::from(7_u8)),
        )]);
        let text = serde_json::to_string(&attrs).expect("serialises");
        assert_eq!(text, r#"{"amount":{"quantity":"0x7"}}"#);
        assert_eq!(round_trip(&attrs), attrs);
    }

    #[test]
    fn model_desired_refuses_a_repeated_object_key() {
        let golden = golden_desired();
        let text = serde_json::to_string(&golden).expect("serialises");
        let json = |value: Result<String, serde_json::Error>| value.expect("serialises");
        let resource = golden_resource();
        let term = AttrName::new("term").expect("valid");
        // Each map's first entry, written again before it: only the repeated key is wrong.
        let repeats = [
            (
                "accounts",
                "main".to_owned(),
                json(serde_json::to_string(
                    golden.accounts.get("main").expect("declared"),
                )),
            ),
            (
                "resources",
                source().to_string(),
                json(serde_json::to_string(&resource)),
            ),
            (
                "policies",
                "revenue".to_owned(),
                json(serde_json::to_string(&golden_policy())),
            ),
            (
                "mandates",
                "default".to_owned(),
                json(serde_json::to_string(&golden_mandate())),
            ),
            (
                "attrs",
                term.to_string(),
                json(serde_json::to_string(
                    resource.attrs.get(&term).expect("declared"),
                )),
            ),
            (
                "fields",
                "token".to_owned(),
                json(serde_json::to_string(&ObjectField::Asset(USDC))),
            ),
            (
                "explicit",
                member().to_string(),
                json(serde_json::to_string(&bps_of(10_000))),
            ),
        ];
        for (field, key, value) in repeats {
            let marker = format!(r#""{field}":{{"#);
            assert!(text.contains(&marker), "{marker} in {text}");
            let insert =
                |key: &str| text.replacen(&marker, &format!(r#"{marker}"{key}":{value},"#), 1);
            assert!(refuses::<DesiredState>(&insert(&key)), "{field}");
            // The same entry under a fresh key is accepted.
            let fresh = if key.starts_with("position.") {
                "position.fresh"
            } else {
                "fresh"
            };
            assert!(!refuses::<DesiredState>(&insert(fresh)), "{field}");
        }
    }

    #[test]
    fn model_desired_account_decl_is_tagged_and_strict() {
        let decl = AccountDecl::Safe {
            address: KEY_A,
            submitter: "ops".into(),
            chains: BTreeSet::from([Chain::Base]),
            reserves: Vec::new(),
            gas_reserve_wei: None,
        };
        let text = serde_json::to_string(&decl).expect("serialises");
        assert!(text.starts_with(r#"{"kind":"safe""#), "{text}");
        assert_eq!(round_trip(&decl), decl);
        let extra = text.replacen('{', r#"{"owners":[],"#, 1);
        assert!(refuses::<AccountDecl>(&extra));
    }

    /// A distinct address per index, ascending with the index.
    fn indexed_key(index: usize) -> Address {
        Address::left_padding_from(&u16::try_from(index).expect("small").to_be_bytes())
    }
}
