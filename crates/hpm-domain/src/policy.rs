//! Risk mandates, borrow authority, health bands, and deterministic canonical mandate hashing.
//!
//! Enforces strict fail-closed deserialization invariants:
//! - `BorrowAuthorityWire::Forbidden {}` rejects extra keys on unit-like tagged variants even
//!   under serde's internally tagged representation.
//! - Duplicate entries in `chains` / `protocols` JSON arrays are rejected rather than silently
//!   deduplicated.
//! - `RiskMandate::canonical_hash` writes sorted stable tags (`chain_id`, `protocol.tag()`) via
//!   domain-separated BLAKE3, independent of JSON formatting or enum declaration order.
//! - Schema 2.0.0 [`MandateV2`] is built only by [`MandateV2::new`], which deserialisation also
//!   goes through. It rejects unknown fields, a blank name, an empty protocol slug, duplicate
//!   chains, protocols or recipient names, two recipient names for one chain and address, and
//!   inconsistent outflow caps (an unlisted recipient, an asset off the recipient's chain, a
//!   zero-length period, two caps for one recipient and asset). It keeps its caps in input
//!   order, so JSON round-trips unchanged; `MandateV2::canonical_hash` writes chains by ascending
//!   chain id, protocol slugs in full, recipients by name and caps sorted, so neither insertion
//!   order nor enum declaration order changes it (two mandates whose caps differ only in order
//!   are `!=` but hash alike, design §4.1).

use core::cmp::Ordering;
use core::fmt;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use alloy_primitives::{Address, B256, U256};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use smallvec::SmallVec;

use crate::amount::{Bps, Quantity};
use crate::canonical::CanonicalWriter;
use crate::chain::Chain;
use crate::diag::DiagCode;
use crate::error::DomainError;
use crate::ids::{AssetId, AssetKind, ProtocolId};

/// Explicit lending borrow policy under a [`RiskMandate`].
#[expect(
    clippy::exhaustive_enums,
    reason = "closed borrow-authority policy ontology"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BorrowAuthority {
    /// Borrowing is strictly forbidden (`E5002` at compile/plan time).
    Forbidden,
    /// Borrowing is explicitly permitted up to an optional typed asset cap.
    Permitted {
        /// Optional maximum borrow amount in smallest units of the cap asset.
        cap: Option<Quantity<AssetId>>,
    },
}

mod borrow_wire {
    #![expect(
        clippy::empty_enums,
        reason = "serde Deserialize derive generates an internal uninhabited __Field enum for zero-field struct variant Forbidden {}"
    )]

    use serde::{Deserialize, Serialize};

    use crate::amount::Quantity;
    use crate::ids::AssetId;

    #[derive(Serialize, Deserialize)]
    #[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
    pub(super) enum BorrowAuthorityWire {
        /// Empty struct variant prevents serde from silently ignoring stray keys.
        Forbidden {},
        Permitted {
            #[serde(default)]
            cap: Option<Quantity<AssetId>>,
        },
    }
}

use borrow_wire::BorrowAuthorityWire;

impl Serialize for BorrowAuthority {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match *self {
            Self::Forbidden => BorrowAuthorityWire::Forbidden {}.serialize(serializer),
            Self::Permitted { cap } => BorrowAuthorityWire::Permitted { cap }.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for BorrowAuthority {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match BorrowAuthorityWire::deserialize(deserializer)? {
            BorrowAuthorityWire::Forbidden {} => Ok(Self::Forbidden),
            BorrowAuthorityWire::Permitted { cap } => Ok(Self::Permitted { cap }),
        }
    }
}

/// Lending health-factor policy band (in basis points where `10_000 = 1.00x`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct HealthBand {
    target_bps: u32,
    tolerance_bps: u32,
    intermediate_floor_bps: u32,
    borrow: BorrowAuthority,
}

impl HealthBand {
    /// Constructs a validated [`HealthBand`].
    ///
    /// Enforces:
    /// - `intermediate_floor_bps >= 10_000` (must stay above 1.00x liquidation floor)
    /// - `target_bps >= intermediate_floor_bps`
    /// - `tolerance_bps <= target_bps`
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidHealthBand`] if any health invariant is violated.
    pub const fn new(
        target_bps: u32,
        tolerance_bps: u32,
        intermediate_floor_bps: u32,
        borrow: BorrowAuthority,
    ) -> Result<Self, DomainError> {
        if intermediate_floor_bps < 10_000 {
            return Err(DomainError::InvalidHealthBand(
                "intermediate_floor_bps must be >= 10000 (1.00x)",
            ));
        }
        if target_bps < intermediate_floor_bps {
            return Err(DomainError::InvalidHealthBand(
                "target_bps must be >= intermediate_floor_bps",
            ));
        }
        if tolerance_bps > target_bps {
            return Err(DomainError::InvalidHealthBand(
                "tolerance_bps must be <= target_bps",
            ));
        }
        Ok(Self {
            target_bps,
            tolerance_bps,
            intermediate_floor_bps,
            borrow,
        })
    }

    /// Target final health factor in bps.
    #[must_use]
    pub const fn target_bps(&self) -> u32 {
        self.target_bps
    }

    /// Allowed band tolerance around `target_bps`.
    #[must_use]
    pub const fn tolerance_bps(&self) -> u32 {
        self.tolerance_bps
    }

    /// Minimum intermediate health factor maintained at every step inside a batch.
    #[must_use]
    pub const fn intermediate_floor_bps(&self) -> u32 {
        self.intermediate_floor_bps
    }

    /// Borrow authority gate.
    #[must_use]
    pub const fn borrow(&self) -> BorrowAuthority {
        self.borrow
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HealthBandWire {
    target_bps: u32,
    tolerance_bps: u32,
    intermediate_floor_bps: u32,
    borrow: BorrowAuthority,
}

impl<'de> Deserialize<'de> for HealthBand {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let w = HealthBandWire::deserialize(deserializer)?;
        Self::new(
            w.target_bps,
            w.tolerance_bps,
            w.intermediate_floor_bps,
            w.borrow,
        )
        .map_err(de::Error::custom)
    }
}

/// Execution authority mode of a mandate.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed mandate authorization mode ontology"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MandateMode {
    /// Read/plan/simulate only; broadcast forbidden.
    Passive,
    /// Explicitly authorized by human operator for `ExecutionId`-matched broadcast.
    Authorised,
}

/// Whether raw unchecked calldata calls (`call { raw_data = ... }`) are allowed.
#[expect(clippy::exhaustive_enums, reason = "closed raw-calldata policy switch")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RawCalldataPolicy {
    /// Default fail-closed: raw calldata rejected with `E5005`.
    Disallowed,
    /// Explicitly allowed under operator risk mandate.
    Allowed,
}

/// Whether `SELFDESTRUCT` / CREATE2 metamorphic bytecode is waived (`E3033`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed metamorphic bytecode policy switch"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MetamorphicPolicy {
    /// Default fail-closed: contracts containing `SELFDESTRUCT` are rejected (`E3033`).
    RejectSelfDestruct,
    /// Explicitly waived by operator mandate.
    AllowExplicitlyWaived,
}

/// Complete operator risk policy governing compilation, routing, simulation, and signing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RiskMandate {
    /// Human-readable mandate identifier.
    pub name: String,
    /// Allowlisted EVM chains.
    pub chains: BTreeSet<Chain>,
    /// Allowlisted `DeFi` protocols.
    pub protocols: BTreeSet<ProtocolId>,
    /// Maximum tolerated swap slippage in basis points.
    pub max_slippage_bps: Bps,
    /// Maximum tolerated net base-currency drain in basis points before hard block (`E5010`).
    pub max_drain_bps: Bps,
    /// Lending health-factor band and borrow authority.
    pub health: HealthBand,
    /// Passive vs. human-authorized execution mode.
    pub mode: MandateMode,
    /// Raw calldata allowance policy (`E5005`).
    pub raw_calldata: RawCalldataPolicy,
    /// CREATE2 / `SELFDESTRUCT` bytecode policy (`E3033`).
    pub metamorphic: MetamorphicPolicy,
}

const fn const_str_lt(a: &str, b: &str) -> bool {
    let mut ab = a.as_bytes();
    let mut bb = b.as_bytes();
    while let (Some((&ca, a_rest)), Some((&cb, b_rest))) = (ab.split_first(), bb.split_first()) {
        if ca != cb {
            return ca < cb;
        }
        ab = a_rest;
        bb = b_rest;
    }
    ab.len() < bb.len()
}

const fn write_const_slot<T: Copy, const N: usize>(arr: &mut [T; N], idx: usize, val: T) {
    if idx < N {
        let (_, tail) = arr.split_at_mut(idx);
        if let Some((first, _)) = tail.split_first_mut() {
            *first = val;
        }
    }
}

const fn u8_to_usize(v: u8) -> usize {
    let mut i = 0u8;
    let mut out = 0usize;
    while i < v {
        i = i.wrapping_add(1);
        out = out.wrapping_add(1);
    }
    out
}

const fn build_protocol_tag_tables() -> ([u8; ProtocolId::COUNT], [&'static str; ProtocolId::COUNT])
{
    let mut rank_by_id = [0u8; ProtocolId::COUNT];
    let mut sorted_tags = [""; ProtocolId::COUNT];
    let mut outer: &[ProtocolId] = &ProtocolId::ALL;
    while let Some((&proto, outer_rest)) = outer.split_first() {
        let tag = proto.tag();
        let mut rank = 0u8;
        let mut inner: &[ProtocolId] = &ProtocolId::ALL;
        while let Some((&other, inner_rest)) = inner.split_first() {
            if const_str_lt(other.tag(), tag) {
                rank = rank.wrapping_add(1);
            }
            inner = inner_rest;
        }
        write_const_slot(&mut rank_by_id, u8_to_usize(proto.as_u8()), rank);
        write_const_slot(&mut sorted_tags, u8_to_usize(rank), tag);
        outer = outer_rest;
    }
    (rank_by_id, sorted_tags)
}

const PROTOCOL_TAG_TABLES: ([u8; ProtocolId::COUNT], [&str; ProtocolId::COUNT]) =
    build_protocol_tag_tables();
const PROTOCOL_RANK_BY_ID: [u8; ProtocolId::COUNT] = PROTOCOL_TAG_TABLES.0;
const PROTOCOL_TAGS_SORTED: [&str; ProtocolId::COUNT] = PROTOCOL_TAG_TABLES.1;

#[inline]
const fn chain_bit(chain: Chain) -> u8 {
    match chain {
        Chain::EthereumMainnet => 1,
        Chain::Optimism => 2,
        Chain::Base => 4,
        Chain::ArbitrumOne => 8,
    }
}

#[inline]
fn write_canonical_chains(w: &mut CanonicalWriter, chains: &BTreeSet<Chain>) {
    if chains.is_empty() {
        return;
    }
    let mut mask = 0u8;
    for &chain in chains {
        mask |= chain_bit(chain);
    }
    if (mask & 1) != 0 {
        w.write_u64(Chain::EthereumMainnet.chain_id().0);
    }
    if (mask & 2) != 0 {
        w.write_u64(Chain::Optimism.chain_id().0);
    }
    if (mask & 4) != 0 {
        w.write_u64(Chain::Base.chain_id().0);
    }
    if (mask & 8) != 0 {
        w.write_u64(Chain::ArbitrumOne.chain_id().0);
    }
}

impl RiskMandate {
    /// Computes the canonical, domain-separated BLAKE3 digest of this mandate.
    ///
    /// Immune to JSON formatting, field order, set insertion order, and Rust enum discriminants.
    #[must_use]
    pub fn canonical_hash(&self) -> B256 {
        let mut w = CanonicalWriter::new("hpm.dev/v1/risk-mandate");
        w.write_str(&self.name);

        // Write chains in ascending numeric EVM chain_id order via 4-bit mask (zero BTree probes).
        w.write_u32(u32::try_from(self.chains.len()).unwrap_or(u32::MAX));
        write_canonical_chains(&mut w, &self.chains);

        // Emit protocols in precomputed lexicographic tag order via O(K) u128 rank bitmask
        // (zero heap allocations and zero runtime string sorting).
        let mut proto_mask = 0u128;
        for &proto in &self.protocols {
            if let Some(&rank) = PROTOCOL_RANK_BY_ID.get(usize::from(proto.as_u8())) {
                proto_mask |= 1u128.wrapping_shl(u32::from(rank));
            }
        }
        w.write_u32(proto_mask.count_ones());
        while proto_mask != 0 {
            let rank = proto_mask.trailing_zeros();
            proto_mask &= proto_mask.wrapping_sub(1);
            if let Some(&tag) = usize::try_from(rank)
                .ok()
                .and_then(|idx| PROTOCOL_TAGS_SORTED.get(idx))
            {
                w.write_str(tag);
            }
        }

        w.write_u32(self.max_slippage_bps.raw());
        w.write_u32(self.max_drain_bps.raw());
        w.write_u32(self.health.target_bps());
        w.write_u32(self.health.tolerance_bps());
        w.write_u32(self.health.intermediate_floor_bps());

        match self.health.borrow() {
            BorrowAuthority::Forbidden => {
                w.write_u8(0);
            }
            BorrowAuthority::Permitted { cap } => {
                w.write_u8(1);
                match cap {
                    None => {
                        w.write_u8(0);
                    }
                    Some(q) => {
                        w.write_u8(1);
                        w.write_asset_id(q.asset());
                        w.write_u256(q.raw());
                    }
                }
            }
        }

        w.write_u8(match self.mode {
            MandateMode::Passive => 0,
            MandateMode::Authorised => 1,
        });
        w.write_u8(match self.raw_calldata {
            RawCalldataPolicy::Disallowed => 0,
            RawCalldataPolicy::Allowed => 1,
        });
        w.write_u8(match self.metamorphic {
            MetamorphicPolicy::RejectSelfDestruct => 0,
            MetamorphicPolicy::AllowExplicitlyWaived => 1,
        });

        w.finalize()
    }
}

/// Custom visitor rejecting duplicate elements in JSON arrays for sets (`chains`, `protocols`,
/// Safe owners and modules).
pub(crate) fn deserialize_unique_set<'de, D, T>(deserializer: D) -> Result<BTreeSet<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Ord + fmt::Display,
{
    struct UniqueSetVisitor<T>(core::marker::PhantomData<T>);

    impl<'de, T> de::Visitor<'de> for UniqueSetVisitor<T>
    where
        T: Deserialize<'de> + Ord + fmt::Display,
    {
        type Value = BTreeSet<T>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a sequence with no duplicate entries")
        }

        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: de::SeqAccess<'de>,
        {
            let mut set = BTreeSet::new();
            while let Some(elem) = seq.next_element::<T>()? {
                if set.contains(&elem) {
                    return Err(de::Error::custom(format_args!("duplicate entry `{elem}`")));
                }
                set.insert(elem);
            }
            Ok(set)
        }
    }

    deserializer.deserialize_seq(UniqueSetVisitor(core::marker::PhantomData))
}

/// Custom visitor rejecting duplicate keys in JSON objects (`recipients`), where serde's default
/// map would keep the last value silently.
fn deserialize_unique_map<'de, D, K, V>(deserializer: D) -> Result<BTreeMap<K, V>, D::Error>
where
    D: Deserializer<'de>,
    K: Deserialize<'de> + Ord + fmt::Display,
    V: Deserialize<'de>,
{
    struct UniqueMapVisitor<K, V>(core::marker::PhantomData<(K, V)>);

    impl<'de, K, V> de::Visitor<'de> for UniqueMapVisitor<K, V>
    where
        K: Deserialize<'de> + Ord + fmt::Display,
        V: Deserialize<'de>,
    {
        type Value = BTreeMap<K, V>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a map with no duplicate keys")
        }

        fn visit_map<A>(self, mut access: A) -> Result<Self::Value, A::Error>
        where
            A: de::MapAccess<'de>,
        {
            let mut map = BTreeMap::new();
            while let Some((key, value)) = access.next_entry::<K, V>()? {
                if map.contains_key(&key) {
                    return Err(de::Error::custom(format_args!("duplicate key `{key}`")));
                }
                map.insert(key, value);
            }
            Ok(map)
        }
    }

    deserializer.deserialize_map(UniqueMapVisitor(core::marker::PhantomData))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RiskMandateWire {
    name: String,
    #[serde(deserialize_with = "deserialize_unique_set")]
    chains: BTreeSet<Chain>,
    #[serde(deserialize_with = "deserialize_unique_set")]
    protocols: BTreeSet<ProtocolId>,
    max_slippage_bps: Bps,
    max_drain_bps: Bps,
    health: HealthBand,
    mode: MandateMode,
    #[serde(default = "default_raw_calldata")]
    raw_calldata: RawCalldataPolicy,
    #[serde(default = "default_metamorphic")]
    metamorphic: MetamorphicPolicy,
}

const fn default_raw_calldata() -> RawCalldataPolicy {
    RawCalldataPolicy::Disallowed
}

const fn default_metamorphic() -> MetamorphicPolicy {
    MetamorphicPolicy::RejectSelfDestruct
}

impl<'de> Deserialize<'de> for RiskMandate {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let w = RiskMandateWire::deserialize(deserializer)?;
        if w.name.trim().is_empty() {
            return Err(de::Error::custom("risk mandate name cannot be empty"));
        }
        Ok(Self {
            name: w.name,
            chains: w.chains,
            protocols: w.protocols,
            max_slippage_bps: w.max_slippage_bps,
            max_drain_bps: w.max_drain_bps,
            health: w.health,
            mode: w.mode,
            raw_calldata: w.raw_calldata,
            metamorphic: w.metamorphic,
        })
    }
}

/// Schema 2.0.0 risk mandate (design §4.1). The v1 [`RiskMandate`] is unchanged.
///
/// Protocols are provider-module slugs hashed in full, so two custom protocols never share a
/// hash. A `recipient` is payable only if listed in `recipients` (`E5031`) with at least one
/// outflow cap (`E5035`).
///
/// A mandate exists only through [`MandateV2::new`] (deserialisation included), so it always
/// holds its invariants: a name that is not blank, no empty protocol slug, no two recipient names
/// for one chain and address (outflows are counted per address), and outflow caps that each name
/// a listed recipient, cap an asset on that recipient's chain over a period of at least one
/// second, and are unique per recipient and asset (DD-27). The caps keep their input order, so
/// JSON round-trips unchanged; two mandates whose caps differ only in order are `!=` but hash
/// alike, because [`MandateV2::canonical_hash`] sorts them (design §4.1).
#[derive(Clone, Serialize, Deserialize)]
#[serde(try_from = "MandateV2Parts", into = "MandateV2Parts")]
pub struct MandateV2 {
    parts: MandateV2Parts,
    canonical_hash: OnceLock<B256>,
}

impl PartialEq for MandateV2 {
    fn eq(&self, other: &Self) -> bool {
        self.parts == other.parts
    }
}

impl Eq for MandateV2 {}

#[expect(
    clippy::missing_fields_in_debug,
    reason = "omit lazy canonical_hash cache so Debug output is deterministic and cache-state independent"
)]
impl fmt::Debug for MandateV2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MandateV2")
            .field("parts", &self.parts)
            .finish()
    }
}

/// The fields of a [`MandateV2`] before [`MandateV2::new`] checks them; also its JSON form.
///
/// Deserialising the parts already refuses unknown fields and duplicate chains, protocols or
/// recipient names, which a set or map would otherwise drop silently.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MandateV2Parts {
    /// Mandate label (not blank).
    pub name: String,
    /// Chains positions may sit on.
    #[serde(deserialize_with = "deserialize_unique_set")]
    pub chains: BTreeSet<Chain>,
    /// Protocol slugs of the provider modules positions may use (none empty).
    #[serde(deserialize_with = "deserialize_unique_set")]
    pub protocols: BTreeSet<String>,
    /// Maximum swap slippage.
    pub max_slippage_bps: Bps,
    /// Maximum net base-currency drain of a step.
    pub max_drain_bps: Bps,
    /// Maximum deviation of an execution price from the reference price.
    pub max_price_deviation_bps: Bps,
    /// TWAP window of reference prices, in seconds.
    pub twap_window_secs: u32,
    /// Whether contracts with metamorphic or `SELFDESTRUCT` bytecode are allowed (`E3033`).
    pub allow_metamorphic: bool,
    /// Lending health band, if the mandate allows lending positions.
    pub health: Option<HealthBand>,
    /// External recipients by name; a name declared twice is rejected, never overwritten, and so
    /// are two names for one chain and address.
    #[serde(deserialize_with = "deserialize_unique_map")]
    pub recipients: BTreeMap<String, RecipientDecl>,
    /// Outflow caps, at most one per recipient and asset, in any order.
    pub outflow_caps: Vec<OutflowCap>,
}

/// External address a compound policy may pay, declared by a `recipient` block.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecipientDecl {
    /// Chain the recipient is paid on.
    pub chain: Chain,
    /// Recipient address.
    pub address: Address,
}

/// Maximum amount of one asset a recipient may receive per rolling period.
///
/// A recipient has at most one cap per asset (DD-27): the observed outflow is one sum per
/// recipient address and asset over the cap's period (design §4.2), so a second cap on the same
/// asset, over any period, is rejected ([`MandateError::DuplicateCap`]).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutflowCap {
    /// Recipient name (a key of the mandate's recipients).
    pub recipient: String,
    /// Capped asset, on the recipient's chain.
    pub asset: AssetId,
    /// Maximum amount per period, in the asset's smallest units.
    pub amount: U256,
    /// Period length in seconds (at least one).
    pub period_secs: u64,
}

/// A [`MandateV2Parts`] that breaks a mandate invariant.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum MandateError {
    /// The mandate name is empty or blank.
    #[error("risk mandate name cannot be blank")]
    BlankName,
    /// A protocol slug is empty.
    #[error("protocol slug cannot be empty")]
    EmptyProtocolSlug,
    /// Two recipient names declare the same address on the same chain. Outflows are counted per
    /// address, so the names would share one outflow sum under different caps.
    #[error("recipients `{first}` and `{second}` both name {address} on {chain}")]
    AliasedRecipient {
        /// First of the two names, in name order.
        first: String,
        /// Second of the two names.
        second: String,
        /// Chain both names are paid on.
        chain: Chain,
        /// Address both names declare.
        address: Address,
    },
    /// An outflow cap names a recipient the mandate does not list.
    #[error("outflow cap names recipient `{recipient}`, which the mandate does not list")]
    UnlistedRecipient {
        /// Recipient name of the cap.
        recipient: String,
    },
    /// An outflow cap's asset is not on its recipient's chain.
    #[error(
        "outflow cap of `{recipient}` caps {asset}, which is not on the recipient's chain {chain}"
    )]
    CapOffRecipientChain {
        /// Recipient name of the cap.
        recipient: String,
        /// Capped asset.
        asset: AssetId,
        /// Chain the recipient is paid on.
        chain: Chain,
    },
    /// An outflow cap's period is zero seconds long, so it bounds no rolling window.
    #[error("outflow cap of `{recipient}` for {asset} has a zero-length period")]
    ZeroPeriod {
        /// Recipient name of the cap.
        recipient: String,
        /// Capped asset.
        asset: AssetId,
    },
    /// Two outflow caps share a recipient and asset, whatever their periods.
    #[error("two outflow caps of `{recipient}` for {asset}; a recipient has one cap per asset")]
    DuplicateCap {
        /// Recipient name of the caps.
        recipient: String,
        /// Capped asset.
        asset: AssetId,
    },
}

impl MandateError {
    /// Stable diagnostic code for this failure.
    #[must_use]
    pub const fn diag_code(&self) -> DiagCode {
        match self {
            Self::BlankName | Self::EmptyProtocolSlug => DiagCode::E2002,
            Self::UnlistedRecipient { .. } => DiagCode::E5031,
            Self::CapOffRecipientChain { .. } => DiagCode::E3020,
            Self::ZeroPeriod { .. } => DiagCode::E5049,
            Self::AliasedRecipient { .. } | Self::DuplicateCap { .. } => DiagCode::E2001,
        }
    }
}

impl MandateV2 {
    /// Checks `parts` and builds the mandate, keeping its outflow caps in input order.
    ///
    /// # Errors
    ///
    /// Returns [`MandateError::BlankName`] or [`MandateError::EmptyProtocolSlug`] (`E2002`),
    /// [`MandateError::AliasedRecipient`] (`E2001`), [`MandateError::UnlistedRecipient`]
    /// (`E5031`), [`MandateError::CapOffRecipientChain`] (`E3020`), [`MandateError::ZeroPeriod`]
    /// (`E5049`) or [`MandateError::DuplicateCap`] (`E2001`).
    pub fn new(mut parts: MandateV2Parts) -> Result<Self, MandateError> {
        const INLINE_LIMIT: usize = 16;

        if parts.name.trim().is_empty() {
            return Err(MandateError::BlankName);
        }
        if parts.protocols.first().is_some_and(String::is_empty) {
            return Err(MandateError::EmptyProtocolSlug);
        }

        if parts.recipients.len() <= INLINE_LIMIT && parts.outflow_caps.len() <= INLINE_LIMIT {
            return validate_mandate_v2_inline(parts);
        }

        match validate_mandate_v2_fused(&parts.recipients, &parts.outflow_caps) {
            FusedCheck::Valid => Ok(Self::from_validated(parts)),
            FusedCheck::Aliased(decl) => {
                Err(alias_error(core::mem::take(&mut parts.recipients), decl))
            }
            FusedCheck::CapIssue => validate_caps_canonical(parts),
        }
    }

    const fn from_validated(parts: MandateV2Parts) -> Self {
        Self {
            parts,
            canonical_hash: OnceLock::new(),
        }
    }

    /// The checked fields, outflow caps in input order.
    #[must_use]
    pub fn into_parts(self) -> MandateV2Parts {
        self.parts
    }

    /// Mandate label.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.parts.name
    }

    /// Chains positions may sit on.
    #[must_use]
    pub const fn chains(&self) -> &BTreeSet<Chain> {
        &self.parts.chains
    }

    /// Protocol slugs of the provider modules positions may use.
    #[must_use]
    pub const fn protocols(&self) -> &BTreeSet<String> {
        &self.parts.protocols
    }

    /// Maximum swap slippage.
    #[must_use]
    pub const fn max_slippage_bps(&self) -> Bps {
        self.parts.max_slippage_bps
    }

    /// Maximum net base-currency drain of a step.
    #[must_use]
    pub const fn max_drain_bps(&self) -> Bps {
        self.parts.max_drain_bps
    }

    /// Maximum deviation of an execution price from the reference price.
    #[must_use]
    pub const fn max_price_deviation_bps(&self) -> Bps {
        self.parts.max_price_deviation_bps
    }

    /// TWAP window of reference prices, in seconds.
    #[must_use]
    pub const fn twap_window_secs(&self) -> u32 {
        self.parts.twap_window_secs
    }

    /// Whether contracts with metamorphic or `SELFDESTRUCT` bytecode are allowed (`E3033`).
    #[must_use]
    pub const fn allow_metamorphic(&self) -> bool {
        self.parts.allow_metamorphic
    }

    /// Lending health band, if the mandate allows lending positions.
    #[must_use]
    pub const fn health(&self) -> Option<&HealthBand> {
        self.parts.health.as_ref()
    }

    /// External recipients by name.
    #[must_use]
    pub const fn recipients(&self) -> &BTreeMap<String, RecipientDecl> {
        &self.parts.recipients
    }

    /// Outflow caps in input order; [`MandateV2::canonical_hash`] sorts them.
    #[must_use]
    pub fn outflow_caps(&self) -> &[OutflowCap] {
        &self.parts.outflow_caps
    }

    /// Computes the canonical, domain-separated BLAKE3 digest of this mandate
    /// (`CanonicalWriter("hpm.dev/v2/mandate")`).
    ///
    /// Chains are written by ascending chain id, protocols and recipients by name and outflow
    /// caps by `(recipient, chain id, asset address, amount, period)`, so neither insertion order
    /// nor Rust enum declaration order changes the digest.
    #[must_use]
    pub fn canonical_hash(&self) -> B256 {
        *self
            .canonical_hash
            .get_or_init(|| self.compute_canonical_hash())
    }

    fn compute_canonical_hash(&self) -> B256 {
        let parts = &self.parts;
        let mut w = CanonicalWriter::new("hpm.dev/v2/mandate");
        w.write_str(&parts.name);

        w.write_len(parts.chains.len());
        write_canonical_chains(&mut w, &parts.chains);

        w.write_len(parts.protocols.len());
        for slug in &parts.protocols {
            w.write_str(slug);
        }

        w.write_u32(parts.max_slippage_bps.raw())
            .write_u32(parts.max_drain_bps.raw())
            .write_u32(parts.max_price_deviation_bps.raw())
            .write_u32(parts.twap_window_secs)
            .write_u8(u8::from(parts.allow_metamorphic));
        match &parts.health {
            None => {
                w.write_u8(0);
            }
            Some(band) => {
                w.write_u8(1);
                write_health_band(&mut w, band);
            }
        }

        let caps_slice = parts.outflow_caps.as_slice();
        let caps_sorted = caps_slice.len() <= 1
            || caps_slice
                .windows(2)
                .all(|pair| matches!(pair, [a, b] if cap_canonical_cmp(a, b) != Ordering::Greater));

        if !caps_sorted && caps_slice.len() > 32 {
            write_recipients_and_caps_counting_sorted(&mut w, &parts.recipients, caps_slice);
        } else {
            w.write_len(parts.recipients.len());
            for (name, recipient) in &parts.recipients {
                w.write_str(name);
                recipient.write_canonical(&mut w);
            }
            w.write_len(caps_slice.len());
            if caps_sorted {
                for cap in caps_slice {
                    cap.write_canonical(&mut w);
                }
            } else {
                let mut caps: SmallVec<[&OutflowCap; 32]> =
                    SmallVec::with_capacity(caps_slice.len());
                caps.extend(caps_slice.iter());
                caps.sort_unstable_by(|a, b| cap_canonical_cmp(a, b));
                for cap in caps {
                    cap.write_canonical(&mut w);
                }
            }
        }

        w.finalize()
    }
}

impl TryFrom<MandateV2Parts> for MandateV2 {
    type Error = MandateError;

    fn try_from(parts: MandateV2Parts) -> Result<Self, MandateError> {
        Self::new(parts)
    }
}

impl From<MandateV2> for MandateV2Parts {
    fn from(mandate: MandateV2) -> Self {
        mandate.into_parts()
    }
}

impl RecipientDecl {
    /// Writes the chain id, then the address.
    pub fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_u64(self.chain.chain_id().0)
            .write_address(self.address);
    }
}

impl OutflowCap {
    /// Writes the recipient name, asset, amount and period.
    pub fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_str(&self.recipient);
        write_asset(w, self.asset);
        w.write_u256(self.amount).write_u64(self.period_secs);
    }

    /// What is wrong with this cap on its own: a recipient not in `recipients`, an asset off the
    /// recipient's chain, or a zero period.
    fn fault(&self, recipients: &BTreeMap<String, RecipientDecl>) -> Option<CapFault> {
        let Some(recipient) = recipients.get(&self.recipient) else {
            return Some(CapFault::UnlistedRecipient);
        };
        if self.asset.chain != recipient.chain {
            return Some(CapFault::OffRecipientChain(recipient.chain));
        }
        (self.period_secs == 0).then_some(CapFault::ZeroPeriod)
    }

    /// What a cap limits: its recipient and asset (chain id, then native or token). No two caps
    /// of a mandate share it, whatever their periods (DD-27).
    fn identity(&self) -> (&str, u64, Option<Address>) {
        (
            &self.recipient,
            self.asset.chain.chain_id().0,
            token_of(self.asset),
        )
    }
}

/// Sentinel value marking an unoccupied slot in flat open-addressed `Vec<u64>` index tables.
const EMPTY_SLOT: u64 = u64::MAX;

/// Short-circuit canonical ordering of two outflow caps without allocating intermediate tuples.
#[inline]
fn cap_canonical_cmp(a: &OutflowCap, b: &OutflowCap) -> Ordering {
    a.recipient
        .cmp(&b.recipient)
        .then_with(|| a.asset.chain.chain_id().0.cmp(&b.asset.chain.chain_id().0))
        .then_with(|| token_of(a.asset).cmp(&token_of(b.asset)))
        .then_with(|| a.amount.cmp(&b.amount))
        .then_with(|| a.period_secs.cmp(&b.period_secs))
}

#[inline]
const fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[inline]
const fn mix_block_32(
    block: &[u8; 32],
    h0: u64,
    h1: u64,
    h2: u64,
    h3: u64,
) -> (u64, u64, u64, u64) {
    const K1: u64 = 0x9e37_79b9_7f4a_7c15;
    const K2: u64 = 0xbf58_476d_1ce4_e5b9;
    const K3: u64 = 0x94d0_49bb_1331_11eb;
    const K4: u64 = 0xd6e8_feb8_6659_fd93;

    let [
        a0,
        a1,
        a2,
        a3,
        a4,
        a5,
        a6,
        a7,
        b0,
        b1,
        b2,
        b3,
        b4,
        b5,
        b6,
        b7,
        c0,
        c1,
        c2,
        c3,
        c4,
        c5,
        c6,
        c7,
        d0,
        d1,
        d2,
        d3,
        d4,
        d5,
        d6,
        d7,
    ] = *block;
    (
        (h0 ^ u64::from_le_bytes([a0, a1, a2, a3, a4, a5, a6, a7])).wrapping_mul(K1),
        (h1 ^ u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7])).wrapping_mul(K2),
        (h2 ^ u64::from_le_bytes([c0, c1, c2, c3, c4, c5, c6, c7])).wrapping_mul(K3),
        (h3 ^ u64::from_le_bytes([d0, d1, d2, d3, d4, d5, d6, d7])).wrapping_mul(K4),
    )
}

#[inline]
fn hash_str_64(bytes: &[u8]) -> u64 {
    const K1: u64 = 0x9e37_79b9_7f4a_7c15;
    const K2: u64 = 0xbf58_476d_1ce4_e5b9;
    const K3: u64 = 0x94d0_49bb_1331_11eb;
    const K4: u64 = 0xd6e8_feb8_6659_fd93;

    let len = bytes.len();
    let seed = u64::try_from(len).unwrap_or(0).wrapping_mul(K1) ^ K2;

    if len <= 16 {
        let (a, b) = if let (Some((head, _)), Some((_, tail))) = (
            bytes.split_first_chunk::<8>(),
            bytes.split_last_chunk::<8>(),
        ) {
            (u64::from_le_bytes(*head), u64::from_le_bytes(*tail))
        } else if let (Some((head, _)), Some((_, tail))) = (
            bytes.split_first_chunk::<4>(),
            bytes.split_last_chunk::<4>(),
        ) {
            (
                u64::from(u32::from_le_bytes(*head)),
                u64::from(u32::from_le_bytes(*tail)),
            )
        } else if let Some(&first) = bytes.first() {
            let mid = bytes.get(len >> 1).copied().unwrap_or(0);
            let last = bytes.last().copied().unwrap_or(0);
            (
                u64::from(first) | (u64::from(mid) << 8) | (u64::from(last) << 16),
                0,
            )
        } else {
            (0, 0)
        };
        return splitmix64((a ^ seed).wrapping_mul(K1) ^ (b ^ K3).wrapping_mul(K2));
    }

    if len <= 32
        && let (Some((head, _)), Some((_, tail))) = (
            bytes.split_first_chunk::<16>(),
            bytes.split_last_chunk::<16>(),
        )
    {
        let [
            a0,
            a1,
            a2,
            a3,
            a4,
            a5,
            a6,
            a7,
            b0,
            b1,
            b2,
            b3,
            b4,
            b5,
            b6,
            b7,
        ] = *head;
        let [
            c0,
            c1,
            c2,
            c3,
            c4,
            c5,
            c6,
            c7,
            d0,
            d1,
            d2,
            d3,
            d4,
            d5,
            d6,
            d7,
        ] = *tail;
        let h0 = (seed ^ u64::from_le_bytes([a0, a1, a2, a3, a4, a5, a6, a7])).wrapping_mul(K1);
        let h1 =
            ((seed ^ K1) ^ u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7])).wrapping_mul(K2);
        let h2 =
            ((seed ^ K3) ^ u64::from_le_bytes([c0, c1, c2, c3, c4, c5, c6, c7])).wrapping_mul(K3);
        let h3 =
            ((seed ^ K4) ^ u64::from_le_bytes([d0, d1, d2, d3, d4, d5, d6, d7])).wrapping_mul(K4);
        return splitmix64(h0 ^ h1.rotate_left(17) ^ h2.rotate_left(31) ^ h3.rotate_left(47));
    }

    let mut h0 = seed;
    let mut h1 = seed ^ K1;
    let mut h2 = seed ^ K3;
    let mut h3 = seed ^ K4;
    let (blocks, rem) = bytes.as_chunks::<32>();
    for block in blocks {
        (h0, h1, h2, h3) = mix_block_32(block, h0, h1, h2, h3);
    }
    if !rem.is_empty()
        && let Some((_, tail)) = bytes.split_last_chunk::<32>()
    {
        (h0, h1, h2, h3) = mix_block_32(tail, h0, h1, h2, h3);
    }
    splitmix64(h0 ^ h1.rotate_left(17) ^ h2.rotate_left(31) ^ h3.rotate_left(47))
}

#[inline]
fn mix_address_64(address: Address, seed: u64) -> u64 {
    let [
        a0,
        a1,
        a2,
        a3,
        a4,
        a5,
        a6,
        a7,
        b0,
        b1,
        b2,
        b3,
        b4,
        b5,
        b6,
        b7,
        c0,
        c1,
        c2,
        c3,
    ] = address.0.0;
    let lo = u64::from_le_bytes([a0, a1, a2, a3, a4, a5, a6, a7]);
    let mid = u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]);
    let hi = u64::from(u32::from_le_bytes([c0, c1, c2, c3]));
    splitmix64(lo ^ mid.rotate_left(17) ^ hi.rotate_left(37) ^ seed)
}

#[inline]
fn hash_address_64(chain: Chain, address: Address) -> u64 {
    mix_address_64(address, chain.chain_id().0.rotate_left(5))
}

#[inline]
fn hash_cap_identity_64(recip_idx: u32, kind: AssetKind) -> u64 {
    match kind {
        AssetKind::Native => splitmix64(u64::from(recip_idx).wrapping_shl(1) ^ 1),
        AssetKind::Erc20(addr) => mix_address_64(addr, u64::from(recip_idx).wrapping_shl(32)),
    }
}

#[inline]
const fn table_slot_cap(count: usize) -> usize {
    let doubled = count.saturating_mul(2);
    let min_cap = if doubled < 16 { 16 } else { doubled };
    min_cap.next_power_of_two()
}

#[inline]
fn pack_slot(hash: u64, idx: u32) -> u64 {
    (hash & 0xffff_ffff_0000_0000) | u64::from(idx)
}

#[inline]
fn slot_pos(hash: u64, mask: usize) -> usize {
    let low = u32::try_from(hash & 0xffff_ffff).unwrap_or(0);
    usize::try_from(low).unwrap_or(0) & mask
}

#[inline]
fn unpack_idx(entry: u64) -> usize {
    let low = u32::try_from(entry & 0xffff_ffff).unwrap_or(u32::MAX);
    usize::try_from(low).unwrap_or(usize::MAX)
}

enum FusedCheck {
    Valid,
    Aliased(RecipientDecl),
    CapIssue,
}

/// Zero-allocation stack path for small mandates (`<= 16` recipients and `<= 16` caps).
fn validate_mandate_v2_inline(mut parts: MandateV2Parts) -> Result<MandateV2, MandateError> {
    const INLINE_LIMIT: usize = 16;
    let empty_decl = RecipientDecl {
        chain: Chain::EthereumMainnet,
        address: Address::ZERO,
    };
    let mut recips = [("", empty_decl); INLINE_LIMIT];
    let mut r_len = 0usize;
    let mut first_alias: Option<RecipientDecl> = None;

    for (name, &decl) in &parts.recipients {
        if recips
            .get(..r_len)
            .is_some_and(|prefix| prefix.iter().any(|(_, existing)| *existing == decl))
        {
            first_alias = Some(decl);
            break;
        }
        if let Some(slot) = recips.get_mut(r_len) {
            *slot = (name.as_str(), decl);
            r_len = r_len.saturating_add(1);
        }
    }
    if let Some(decl) = first_alias {
        return Err(alias_error(core::mem::take(&mut parts.recipients), decl));
    }

    let recip_slice = recips.get(..r_len).unwrap_or(&[]);
    let mut cap_keys = [(0usize, AssetKind::Native); INLINE_LIMIT];
    let mut cap_issue = false;
    for (cap_idx, cap) in parts.outflow_caps.iter().enumerate() {
        let Some(r_idx) = recip_slice
            .iter()
            .position(|(name, _)| *name == cap.recipient.as_str())
        else {
            cap_issue = true;
            break;
        };
        let recip_chain = recip_slice
            .get(r_idx)
            .map_or(Chain::EthereumMainnet, |(_, d)| d.chain);
        if cap.asset.chain != recip_chain || cap.period_secs == 0 {
            cap_issue = true;
            break;
        }
        let key = (r_idx, cap.asset.kind);
        if cap_keys
            .get(..cap_idx)
            .is_some_and(|prefix| prefix.contains(&key))
        {
            cap_issue = true;
            break;
        }
        if let Some(slot) = cap_keys.get_mut(cap_idx) {
            *slot = key;
        }
    }
    if cap_issue {
        return validate_caps_canonical(parts);
    }
    Ok(MandateV2::from_validated(parts))
}

/// Fused `O(R + C)` validator for larger mandates using flat open-addressed `Vec<u64>` index
/// tables (zero `BTreeMap::get` string lookups and zero `O(C log C)` sorting on valid inputs).
#[expect(
    clippy::too_many_lines,
    reason = "single fused linear pass across recipients and caps keeping flat probe tables local"
)]
fn validate_mandate_v2_fused(
    recipients: &BTreeMap<String, RecipientDecl>,
    caps: &[OutflowCap],
) -> FusedCheck {
    let r_len = recipients.len();
    let c_len = caps.len();
    if r_len == 0 {
        return if c_len == 0 {
            FusedCheck::Valid
        } else {
            FusedCheck::CapIssue
        };
    }
    if u32::try_from(r_len).is_err() || u32::try_from(c_len).is_err() {
        return FusedCheck::CapIssue;
    }

    let r_cap = table_slot_cap(r_len);
    let r_mask = r_cap.wrapping_sub(1);
    let c_cap = if c_len > 1 { table_slot_cap(c_len) } else { 0 };
    let name_cap = if c_len > 0 { r_cap } else { 0 };
    let scratch_cap = r_cap.max(c_cap);
    let Some(total_slots) = name_cap.checked_add(scratch_cap) else {
        return FusedCheck::CapIssue;
    };

    let mut recips: Vec<(&str, RecipientDecl)> = Vec::with_capacity(r_len);
    let mut tables: Vec<u64> = vec![EMPTY_SLOT; total_slots];
    let (name_slots, scratch_slots) = tables.split_at_mut(name_cap);

    {
        let Some(addr_slots) = scratch_slots.get_mut(..r_cap) else {
            return FusedCheck::CapIssue;
        };
        for (idx, (name, &decl)) in recipients.iter().enumerate() {
            let Some(idx_u32) = u32::try_from(idx).ok().filter(|&v| v < u32::MAX) else {
                return FusedCheck::CapIssue;
            };

            // Detect aliased (chain, address) in ascending BTreeMap name order: the very first hit
            // matches `first_aliased_recipient` verbatim.
            let addr_h = hash_address_64(decl.chain, decl.address);
            let addr_tag = addr_h & 0xffff_ffff_0000_0000;
            let mut pos = slot_pos(addr_h, r_mask);
            for _ in 0..r_cap {
                let Some(slot) = addr_slots.get_mut(pos) else {
                    break;
                };
                let entry = *slot;
                if entry == EMPTY_SLOT {
                    *slot = pack_slot(addr_h, idx_u32);
                    break;
                }
                if (entry & 0xffff_ffff_0000_0000) == addr_tag
                    && recips
                        .get(unpack_idx(entry))
                        .is_some_and(|&(_, existing)| existing == decl)
                {
                    return FusedCheck::Aliased(decl);
                }
                pos = pos.wrapping_add(1) & r_mask;
            }

            if c_len > 0 {
                let name_h = hash_str_64(name.as_bytes());
                let mut npos = slot_pos(name_h, r_mask);
                for _ in 0..r_cap {
                    let Some(slot) = name_slots.get_mut(npos) else {
                        break;
                    };
                    if *slot == EMPTY_SLOT {
                        *slot = pack_slot(name_h, idx_u32);
                        break;
                    }
                    npos = npos.wrapping_add(1) & r_mask;
                }
            }

            recips.push((name.as_str(), decl));
        }
    }

    if c_len == 0 {
        return FusedCheck::Valid;
    }

    let c_mask = c_cap.wrapping_sub(1);
    if c_len > 1
        && let Some(used) = scratch_slots.get_mut(..r_cap)
    {
        used.fill(EMPTY_SLOT);
    }
    let Some(cap_slots) = scratch_slots.get_mut(..c_cap) else {
        return FusedCheck::CapIssue;
    };
    let mut last_recip: Option<(&str, u32, Chain)> = None;

    for (cap_idx, cap) in caps.iter().enumerate() {
        let (r_idx, r_chain) = if let Some((last_name, idx, chain)) = last_recip
            && last_name == cap.recipient.as_str()
        {
            (idx, chain)
        } else {
            let Some((found_idx, chain)) = lookup_recip_slot(name_slots, &recips, &cap.recipient)
            else {
                return FusedCheck::CapIssue;
            };
            last_recip = Some((cap.recipient.as_str(), found_idx, chain));
            (found_idx, chain)
        };

        if cap.asset.chain != r_chain || cap.period_secs == 0 {
            return FusedCheck::CapIssue;
        }

        if c_len > 1 {
            let Some(cap_idx_u32) = u32::try_from(cap_idx).ok().filter(|&v| v < u32::MAX) else {
                return FusedCheck::CapIssue;
            };
            let cap_h = hash_cap_identity_64(r_idx, cap.asset.kind);
            let cap_tag = cap_h & 0xffff_ffff_0000_0000;
            let mut pos = slot_pos(cap_h, c_mask);
            for _ in 0..c_cap {
                let Some(slot) = cap_slots.get_mut(pos) else {
                    break;
                };
                let entry = *slot;
                if entry == EMPTY_SLOT {
                    *slot = pack_slot(cap_h, cap_idx_u32);
                    break;
                }
                if (entry & 0xffff_ffff_0000_0000) == cap_tag {
                    let existing = unpack_idx(entry);
                    if caps.get(existing).is_some_and(|other| {
                        other.asset.kind == cap.asset.kind && other.recipient == cap.recipient
                    }) {
                        return FusedCheck::CapIssue;
                    }
                }
                pos = pos.wrapping_add(1) & c_mask;
            }
        }
    }

    FusedCheck::Valid
}

#[inline]
fn lookup_recip_slot(
    name_slots: &[u64],
    recips: &[(&str, RecipientDecl)],
    target: &str,
) -> Option<(u32, Chain)> {
    let cap = name_slots.len();
    if cap == 0 {
        return None;
    }
    let mask = cap.wrapping_sub(1);
    let h = hash_str_64(target.as_bytes());
    let tag = h & 0xffff_ffff_0000_0000;
    let mut pos = slot_pos(h, mask);
    for _ in 0..cap {
        let entry = name_slots.get(pos).copied().unwrap_or(EMPTY_SLOT);
        if entry == EMPTY_SLOT {
            return None;
        }
        if (entry & 0xffff_ffff_0000_0000) == tag {
            let idx = unpack_idx(entry);
            if let Some(&(name, decl)) = recips.get(idx)
                && name == target
            {
                return u32::try_from(idx).ok().map(|i| (i, decl.chain));
            }
        }
        pos = pos.wrapping_add(1) & mask;
    }
    None
}

#[inline]
fn lookup_name_slot(name_slots: &[u64], recip_names: &[&str], target: &str) -> Option<u32> {
    let cap = name_slots.len();
    if cap == 0 {
        return None;
    }
    let mask = cap.wrapping_sub(1);
    let h = hash_str_64(target.as_bytes());
    let tag = h & 0xffff_ffff_0000_0000;
    let mut pos = slot_pos(h, mask);
    for _ in 0..cap {
        let entry = name_slots.get(pos).copied().unwrap_or(EMPTY_SLOT);
        if entry == EMPTY_SLOT {
            return None;
        }
        if (entry & 0xffff_ffff_0000_0000) == tag {
            let idx = unpack_idx(entry);
            if recip_names.get(idx).copied() == Some(target) {
                return u32::try_from(idx).ok();
            }
        }
        pos = pos.wrapping_add(1) & mask;
    }
    None
}

/// Single-pass recipient writer + `O(R + C)` counting-sort canonical cap writer for unsorted
/// mandates with `> 32` caps.
///
/// Writes each `(name, recipient)` into `w` while hashing `name` hot out of L1 cache into a flat
/// open-addressed lookup table, exploiting the invariant that `recipients` (`BTreeMap`) is already
/// sorted by recipient name and every valid cap references a listed recipient on that chain.
#[expect(
    clippy::too_many_lines,
    reason = "single fused recipient-write + O(R+C) counting-sort pipeline with per-bucket sort"
)]
fn write_recipients_and_caps_counting_sorted(
    w: &mut CanonicalWriter,
    recipients: &BTreeMap<String, RecipientDecl>,
    caps: &[OutflowCap],
) {
    let r_len = recipients.len();
    let c_len = caps.len();
    w.write_len(r_len);
    let bounds_ok = u32::try_from(r_len).is_ok_and(|v| v < u32::MAX)
        && u32::try_from(c_len).is_ok_and(|v| v < u32::MAX);
    let total_u32 = r_len.checked_add(c_len).and_then(|n| n.checked_add(c_len));
    let Some(total_u32) = total_u32.filter(|_| bounds_ok) else {
        for (name, recipient) in recipients {
            w.write_str(name);
            recipient.write_canonical(w);
        }
        w.write_len(c_len);
        write_caps_fallback_sort(w, caps);
        return;
    };

    let r_cap = table_slot_cap(r_len);
    let r_mask = r_cap.wrapping_sub(1);
    let mut recip_names: Vec<&str> = Vec::with_capacity(r_len);
    let mut name_slots: Vec<u64> = vec![EMPTY_SLOT; r_cap];

    for (idx, (name, recipient)) in recipients.iter().enumerate() {
        w.write_str(name);
        recipient.write_canonical(w);
        let Some(idx_u32) = u32::try_from(idx).ok() else {
            // Remaining recipients must still be written before falling back.
            for (rem_name, rem_recip) in recipients.iter().skip(idx.saturating_add(1)) {
                w.write_str(rem_name);
                rem_recip.write_canonical(w);
            }
            w.write_len(c_len);
            write_caps_fallback_sort(w, caps);
            return;
        };
        let h = hash_str_64(name.as_bytes());
        let mut pos = slot_pos(h, r_mask);
        for _ in 0..r_cap {
            let Some(slot) = name_slots.get_mut(pos) else {
                break;
            };
            if *slot == EMPTY_SLOT {
                *slot = pack_slot(h, idx_u32);
                break;
            }
            pos = pos.wrapping_add(1) & r_mask;
        }
        recip_names.push(name.as_str());
    }

    w.write_len(c_len);

    let mut scratch_u32: Vec<u32> = vec![0u32; total_u32];
    let (write_cursors, rest) = scratch_u32.split_at_mut(r_len);
    let (cap_ranks, ordered) = rest.split_at_mut(c_len);

    let mut last_recip: Option<(&str, u32)> = None;
    for (cap, rank_slot) in caps.iter().zip(cap_ranks.iter_mut()) {
        let rank = if let Some((last_name, idx)) = last_recip
            && last_name == cap.recipient.as_str()
        {
            idx
        } else {
            let Some(found) = lookup_name_slot(&name_slots, &recip_names, &cap.recipient) else {
                write_caps_fallback_sort(w, caps);
                return;
            };
            last_recip = Some((cap.recipient.as_str(), found));
            found
        };
        if let Some(cnt) = write_cursors.get_mut(usize::try_from(rank).unwrap_or(usize::MAX)) {
            *cnt = cnt.saturating_add(1);
        }
        *rank_slot = rank;
    }

    let mut running = 0u32;
    for slot in write_cursors.iter_mut() {
        let cnt = *slot;
        *slot = running;
        running = running.saturating_add(cnt);
    }

    for (cap_idx, &rank) in cap_ranks.iter().enumerate() {
        let Some(cap_u32) = u32::try_from(cap_idx).ok() else {
            write_caps_fallback_sort(w, caps);
            return;
        };
        if let Some(cursor) = write_cursors.get_mut(usize::try_from(rank).unwrap_or(usize::MAX)) {
            let dst = usize::try_from(*cursor).unwrap_or(usize::MAX);
            if let Some(slot) = ordered.get_mut(dst) {
                *slot = cap_u32;
            }
            *cursor = cursor.saturating_add(1);
        }
    }

    // After scattering every cap, `write_cursors[i]` holds the exclusive end index of bucket `i`.
    let mut start = 0usize;
    for &end_u32 in write_cursors.iter() {
        let end = usize::try_from(end_u32).unwrap_or(start);
        if start < end
            && let Some(bucket) = ordered.get_mut(start..end)
        {
            if bucket.len() > 1 {
                bucket.sort_unstable_by(|&ia, &ib| {
                    match (
                        caps.get(usize::try_from(ia).unwrap_or(usize::MAX)),
                        caps.get(usize::try_from(ib).unwrap_or(usize::MAX)),
                    ) {
                        (Some(a), Some(b)) => token_of(a.asset)
                            .cmp(&token_of(b.asset))
                            .then_with(|| a.amount.cmp(&b.amount))
                            .then_with(|| a.period_secs.cmp(&b.period_secs)),
                        (None, None) => Ordering::Equal,
                        (None, Some(_)) => Ordering::Less,
                        (Some(_), None) => Ordering::Greater,
                    }
                });
            }
            for &cap_u32 in bucket.iter() {
                if let Some(cap) = caps.get(usize::try_from(cap_u32).unwrap_or(usize::MAX)) {
                    cap.write_canonical(w);
                }
            }
        }
        start = end;
    }
}

#[cold]
fn write_caps_fallback_sort(w: &mut CanonicalWriter, caps: &[OutflowCap]) {
    let mut sorted: Vec<&OutflowCap> = caps.iter().collect();
    sorted.sort_unstable_by(|a, b| cap_canonical_cmp(a, b));
    for cap in sorted {
        cap.write_canonical(w);
    }
}

/// Cold-path canonical-order cap validator preserving exact deterministic error precedence across
/// multiple simultaneous cap faults and duplicates regardless of input order.
#[cold]
fn validate_caps_canonical(mut parts: MandateV2Parts) -> Result<MandateV2, MandateError> {
    let mut order: Vec<usize> = (0..parts.outflow_caps.len()).collect();
    order.sort_unstable_by(|&ia, &ib| {
        match (parts.outflow_caps.get(ia), parts.outflow_caps.get(ib)) {
            (Some(a), Some(b)) => (a.identity(), a.period_secs).cmp(&(b.identity(), b.period_secs)),
            (None, None) => Ordering::Equal,
            (None, Some(_)) => Ordering::Less,
            (Some(_), None) => Ordering::Greater,
        }
    });
    let mut prev_idx: Option<usize> = None;
    let mut first_error: Option<(usize, CapFault)> = None;
    for &idx in &order {
        let Some(cap) = parts.outflow_caps.get(idx) else {
            continue;
        };
        if let Some(fault) = cap.fault(&parts.recipients) {
            first_error = Some((idx, fault));
            break;
        }
        if let Some(prev) = prev_idx
            && parts
                .outflow_caps
                .get(prev)
                .is_some_and(|previous| previous.identity() == cap.identity())
        {
            first_error = Some((idx, CapFault::Duplicate));
            break;
        }
        prev_idx = Some(idx);
    }
    if let Some((bad_idx, fault)) = first_error
        && bad_idx < parts.outflow_caps.len()
    {
        let cap = parts.outflow_caps.swap_remove(bad_idx);
        return Err(fault.into_error(cap));
    }
    Ok(MandateV2::from_validated(parts))
}

/// [`MandateError::AliasedRecipient`] for `decl`, with the first two names that declare it moved
/// out of `recipients`, so no name is cloned.
fn alias_error(recipients: BTreeMap<String, RecipientDecl>, decl: RecipientDecl) -> MandateError {
    let mut names = recipients
        .into_iter()
        .filter(|(_, other)| *other == decl)
        .map(|(name, _)| name);
    let first = names.next().unwrap_or_default();
    let second = names.next().unwrap_or_default();
    MandateError::AliasedRecipient {
        first,
        second,
        chain: decl.chain,
        address: decl.address,
    }
}

/// Why [`MandateV2::new`] refuses an outflow cap; [`CapFault::into_error`] moves the cap into the
/// error, so no name is cloned.
#[derive(Clone, Copy, Debug)]
enum CapFault {
    UnlistedRecipient,
    OffRecipientChain(Chain),
    ZeroPeriod,
    Duplicate,
}

impl CapFault {
    fn into_error(self, cap: OutflowCap) -> MandateError {
        let OutflowCap {
            recipient, asset, ..
        } = cap;
        match self {
            Self::UnlistedRecipient => MandateError::UnlistedRecipient { recipient },
            Self::OffRecipientChain(chain) => MandateError::CapOffRecipientChain {
                recipient,
                asset,
                chain,
            },
            Self::ZeroPeriod => MandateError::ZeroPeriod { recipient, asset },
            Self::Duplicate => MandateError::DuplicateCap { recipient, asset },
        }
    }
}

/// `None` for the native asset, else the token address.
const fn token_of(asset: AssetId) -> Option<Address> {
    match asset.kind {
        AssetKind::Native => None,
        AssetKind::Erc20(address) => Some(address),
    }
}

/// Writes the chain id, then `0` for the native asset or `1` and the token address.
fn write_asset(w: &mut CanonicalWriter, asset: AssetId) {
    w.write_u64(asset.chain.chain_id().0);
    match asset.kind {
        AssetKind::Native => {
            w.write_u8(0);
        }
        AssetKind::Erc20(address) => {
            w.write_u8(1).write_address(address);
        }
    }
}

/// Writes the band's three thresholds, then its borrow authority and optional cap.
fn write_health_band(w: &mut CanonicalWriter, band: &HealthBand) {
    w.write_u32(band.target_bps())
        .write_u32(band.tolerance_bps())
        .write_u32(band.intermediate_floor_bps());
    match band.borrow() {
        BorrowAuthority::Forbidden => {
            w.write_u8(0);
        }
        BorrowAuthority::Permitted { cap: None } => {
            w.write_u8(1).write_u8(0);
        }
        BorrowAuthority::Permitted { cap: Some(cap) } => {
            w.write_u8(1).write_u8(1);
            write_asset(w, cap.asset());
            w.write_u256(cap.raw());
        }
    }
}

#[cfg(test)]
mod mandate_v2_tests {
    use alloy_primitives::{address, b256};
    use proptest::prelude::{Just, Strategy, prop_assert_eq, proptest};

    use super::*;

    const TREASURY: Address = address!("0x7777777777777777777777777777777777777777");
    const OPS: Address = address!("0x8888888888888888888888888888888888888888");
    const USDC: Address = address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    const WETH: Address = address!("0x4200000000000000000000000000000000000006");

    fn bps(raw: u32) -> Bps {
        Bps::new(raw).expect("valid bps")
    }

    fn cap(recipient: &str, amount: u64, period_secs: u64) -> OutflowCap {
        OutflowCap {
            recipient: recipient.to_owned(),
            asset: AssetId::erc20(Chain::Base, USDC),
            amount: U256::from(amount),
            period_secs,
        }
    }

    /// A cap on Base ETH.
    fn native_cap(recipient: &str, amount: u64, period_secs: u64) -> OutflowCap {
        OutflowCap {
            asset: AssetId::native(Chain::Base),
            ..cap(recipient, amount, period_secs)
        }
    }

    fn parts() -> MandateV2Parts {
        MandateV2Parts {
            name: "guard".to_owned(),
            chains: BTreeSet::from([Chain::Base, Chain::EthereumMainnet]),
            protocols: BTreeSet::from(["lending".to_owned(), "vault".to_owned()]),
            max_slippage_bps: bps(50),
            max_drain_bps: bps(50),
            max_price_deviation_bps: bps(50),
            twap_window_secs: 1_800,
            allow_metamorphic: false,
            health: None,
            recipients: BTreeMap::from([
                (
                    "treasury".to_owned(),
                    RecipientDecl {
                        chain: Chain::Base,
                        address: TREASURY,
                    },
                ),
                (
                    "ops".to_owned(),
                    RecipientDecl {
                        chain: Chain::Base,
                        address: OPS,
                    },
                ),
            ]),
            outflow_caps: vec![
                cap("treasury", 1_000, 86_400),
                native_cap("treasury", 5_000, 604_800),
                cap("ops", 10, 86_400),
            ],
        }
    }

    fn mandate() -> MandateV2 {
        MandateV2::new(parts()).expect("valid mandate")
    }

    /// Hash of the mandate `parts` build, or `None` if they are invalid.
    fn hash_of(parts: MandateV2Parts) -> Option<B256> {
        MandateV2::new(parts).ok().map(|m| m.canonical_hash())
    }

    fn band(borrow: BorrowAuthority) -> HealthBand {
        HealthBand::new(15_000, 1_000, 12_000, borrow).expect("valid band")
    }

    /// Renames recipient `from` to `to`, together with its caps.
    fn rename_recipient(p: &mut MandateV2Parts, from: &str, to: &str) {
        if let Some(decl) = p.recipients.remove(from) {
            p.recipients.insert(to.to_owned(), decl);
        }
        for cap in &mut p.outflow_caps {
            if cap.recipient == from {
                to.clone_into(&mut cap.recipient);
            }
        }
    }

    #[test]
    fn mandate_v2_hash_changes_with_any_recipient_address_cap_or_protocol() {
        let base = mandate().canonical_hash();
        let edits: [fn(&mut MandateV2Parts); 23] = [
            |m| m.name = "other".to_owned(),
            |m| {
                m.chains.remove(&Chain::EthereumMainnet);
            },
            |m| {
                m.protocols.remove("vault");
                m.protocols.insert("vault2".to_owned());
            },
            |m| {
                m.protocols.insert("custom_slug".to_owned());
            },
            |m| m.max_slippage_bps = bps(49),
            |m| m.max_drain_bps = bps(49),
            |m| m.max_price_deviation_bps = bps(49),
            |m| m.twap_window_secs = 900,
            |m| m.allow_metamorphic = true,
            |m| m.health = Some(band(BorrowAuthority::Forbidden)),
            |m| m.health = Some(band(BorrowAuthority::Permitted { cap: None })),
            |m| {
                if let Some(r) = m.recipients.get_mut("treasury") {
                    r.address = address!("0x7777777777777777777777777777777777777778");
                }
            },
            |m| {
                if let Some(r) = m.recipients.get_mut("ops") {
                    r.chain = Chain::Optimism;
                }
                for c in &mut m.outflow_caps {
                    if c.recipient == "ops" {
                        c.asset = AssetId::erc20(Chain::Optimism, USDC);
                    }
                }
            },
            |m| rename_recipient(m, "ops", "ops2"),
            |m| {
                m.recipients.remove("ops");
                m.outflow_caps.retain(|c| c.recipient != "ops");
            },
            |m| {
                if let Some(c) = m.outflow_caps.first_mut() {
                    c.amount = U256::from(1_001_u64);
                }
            },
            |m| {
                if let Some(c) = m.outflow_caps.first_mut() {
                    c.period_secs = 86_401;
                }
            },
            |m| {
                if let Some(c) = m.outflow_caps.first_mut() {
                    c.asset = AssetId::erc20(Chain::Base, WETH);
                }
            },
            |m| {
                if let Some(c) = m.outflow_caps.get_mut(1) {
                    c.recipient = "ops".to_owned();
                }
            },
            |m| m.outflow_caps.push(native_cap("ops", 10, 3_600)),
            |m| {
                m.outflow_caps.pop();
            },
            |m| {
                m.chains.insert(Chain::Optimism);
            },
            |m| m.outflow_caps.clear(),
        ];
        for (i, edit) in edits.iter().enumerate() {
            let mut edited = parts();
            edit(&mut edited);
            let hash = hash_of(edited);
            assert!(hash.is_some(), "edit #{i} is a valid mandate");
            assert_ne!(hash, Some(base), "edit #{i}");
        }

        let mut no_ops_caps = parts();
        no_ops_caps.outflow_caps.retain(|c| c.recipient != "ops");
        let mut moved = no_ops_caps.clone();
        if let Some(r) = moved.recipients.get_mut("ops") {
            r.chain = Chain::Optimism;
        }
        assert_ne!(hash_of(no_ops_caps), hash_of(moved), "recipient chain");
        let mut forbidden = parts();
        forbidden.health = Some(band(BorrowAuthority::Forbidden));
        let mut permitted = parts();
        permitted.health = Some(band(BorrowAuthority::Permitted { cap: None }));
        assert_ne!(hash_of(forbidden), hash_of(permitted), "borrow authority");
    }

    #[test]
    fn mandate_v2_hash_ignores_insertion_order() {
        let mut reordered = parts();
        reordered.chains = BTreeSet::from([Chain::EthereumMainnet, Chain::Base]);
        reordered.protocols = BTreeSet::from(["vault".to_owned(), "lending".to_owned()]);
        let mut recipients = BTreeMap::new();
        for (name, decl) in parts().recipients.into_iter().rev() {
            recipients.insert(name, decl);
        }
        reordered.recipients = recipients;
        reordered.outflow_caps.reverse();
        assert_ne!(reordered, parts(), "caps reordered");
        let reordered = MandateV2::new(reordered).expect("valid mandate");
        assert_ne!(reordered, mandate(), "the caps keep their input order");
        assert_eq!(reordered.canonical_hash(), mandate().canonical_hash());
        let mut expected = parts().outflow_caps;
        expected.reverse();
        assert_eq!(
            reordered.outflow_caps(),
            expected.as_slice(),
            "input order is kept"
        );
    }

    proptest! {
        #[test]
        fn mandate_v2_hash_ignores_cap_order_and_input_order_is_kept(
            caps in Just(parts().outflow_caps).prop_shuffle()
        ) {
            let mut shuffled = parts();
            shuffled.outflow_caps = caps.clone();
            let shuffled = MandateV2::new(shuffled).expect("valid mandate");
            prop_assert_eq!(shuffled.outflow_caps(), caps.as_slice());
            prop_assert_eq!(shuffled.canonical_hash(), mandate().canonical_hash());
            prop_assert_eq!(shuffled == mandate(), caps == parts().outflow_caps);
            let json = serde_json::to_string(&shuffled).expect("serialise");
            let back: MandateV2 = serde_json::from_str(&json).expect("deserialise");
            prop_assert_eq!(&back, &shuffled);
        }
    }

    #[test]
    fn mandate_v2_hash_golden() {
        assert_eq!(
            mandate().canonical_hash(),
            b256!("0x2b9782e3a9a590740f4568389d7ec94056e3f3a8de13ad6e127be7a31a9dea7b"),
            "golden"
        );
    }

    #[test]
    fn mandate_v2_serde_json_round_trip_and_strictness() {
        let mut with_band = parts();
        with_band.health = Some(band(BorrowAuthority::Permitted {
            cap: Some(Quantity::new(
                AssetId::erc20(Chain::Base, USDC),
                U256::from(9_u64),
            )),
        }));
        let with_band = MandateV2::new(with_band).expect("valid mandate");
        for value in [mandate(), with_band] {
            let text = serde_json::to_string(&value).expect("serialises");
            let back: MandateV2 = serde_json::from_str(&text).expect("deserialises");
            assert_eq!(back, value, "{text}");
            assert_eq!(back.canonical_hash(), value.canonical_hash());
        }

        let mut json = serde_json::to_value(mandate()).expect("serialises");
        if let Some(chains) = json.get_mut("chains") {
            *chains = serde_json::json!(["base", "base"]);
        }
        assert!(
            serde_json::from_value::<MandateV2>(json).is_err(),
            "duplicate chain"
        );
        let mut json = serde_json::to_value(mandate()).expect("serialises");
        if let Some(object) = json.as_object_mut() {
            object.insert("allow_raw_calldata".to_owned(), serde_json::json!(true));
        }
        assert!(
            serde_json::from_value::<MandateV2>(json).is_err(),
            "unknown field"
        );

        for (field, value) in [
            ("name", serde_json::json!("  ")),
            ("protocols", serde_json::json!(["", "lending"])),
            ("protocols", serde_json::json!(["vault", "vault"])),
        ] {
            let mut json = serde_json::to_value(mandate()).expect("serialises");
            if let Some(object) = json.as_object_mut() {
                object.insert(field.to_owned(), value.clone());
            }
            assert!(
                serde_json::from_value::<MandateV2>(json).is_err(),
                "{field} = {value}"
            );
        }
        let mut blank = parts();
        blank.name = " ".to_owned();
        assert_eq!(
            MandateV2::new(blank).err().map(|e| e.diag_code()),
            Some(DiagCode::E2002),
            "blank name"
        );
        let mut empty_slug = parts();
        empty_slug.protocols.insert(String::new());
        assert_eq!(
            MandateV2::new(empty_slug).err().map(|e| e.diag_code()),
            Some(DiagCode::E2002),
            "empty slug"
        );
    }

    /// `mandate()` as JSON with `extra` appended to its outflow caps.
    fn json_with_extra_cap(extra: &OutflowCap) -> serde_json::Value {
        let mut json = serde_json::to_value(mandate()).expect("serialises");
        if let Some(caps) = json
            .get_mut("outflow_caps")
            .and_then(serde_json::Value::as_array_mut)
        {
            caps.push(serde_json::to_value(extra).expect("serialises"));
        }
        json
    }

    #[test]
    fn mandate_v2_rejects_inconsistent_outflow_caps() {
        let off_chain = OutflowCap {
            asset: AssetId::erc20(Chain::Optimism, USDC),
            ..cap("treasury", 1, 86_400)
        };
        let cases = [
            ("a cap for an unlisted recipient", cap("savings", 1, 86_400)),
            ("an asset on another chain than its recipient", off_chain),
            ("a zero-length period", cap("ops", 1, 0)),
            (
                "a second cap for the same recipient, asset and period",
                cap("treasury", 2_000, 86_400),
            ),
            (
                "a second cap for the same recipient and asset over another period",
                cap("ops", 50, 604_800),
            ),
            ("a repeated cap", cap("ops", 10, 86_400)),
        ];
        for (why, extra) in cases {
            assert!(
                serde_json::from_value::<MandateV2>(json_with_extra_cap(&extra)).is_err(),
                "{why}"
            );
        }
    }

    #[test]
    fn mandate_v2_reports_a_zero_period_before_a_duplicate_in_any_order() {
        let orders: [[u64; 3]; 6] = [
            [60, 120, 0],
            [60, 0, 120],
            [120, 60, 0],
            [120, 0, 60],
            [0, 60, 120],
            [0, 120, 60],
        ];
        for order in orders {
            let mut with_caps = parts();
            with_caps.outflow_caps.retain(|c| c.recipient != "ops");
            for period in order {
                with_caps.outflow_caps.push(cap("ops", 1, period));
            }
            assert_eq!(
                MandateV2::new(with_caps).err().map(|e| e.diag_code()),
                Some(DiagCode::E5049),
                "periods in order {order:?}"
            );
        }
    }

    #[test]
    fn mandate_v2_new_names_the_broken_cap_rule() {
        let off_chain = OutflowCap {
            asset: AssetId::native(Chain::Optimism),
            ..cap("ops", 1, 86_400)
        };
        let cases = [
            (cap("savings", 1, 86_400), DiagCode::E5031),
            (off_chain, DiagCode::E3020),
            (cap("ops", 1, 0), DiagCode::E5049),
            (cap("treasury", 2_000, 86_400), DiagCode::E2001),
            (cap("ops", 50, 604_800), DiagCode::E2001),
            (native_cap("treasury", 1, 3_600), DiagCode::E2001),
        ];
        for (extra, code) in cases {
            let mut with_extra = parts();
            with_extra.outflow_caps.push(extra.clone());
            assert_eq!(
                MandateV2::new(with_extra).err().map(|e| e.diag_code()),
                Some(code),
                "{extra:?}"
            );
        }
        // DD-27: one cap per recipient and asset. The observed outflow is one sum per recipient
        // address and asset (design §4.2), so a weekly cap next to a daily one would be checked
        // against a single window.
        let err = MandateV2::new({
            let mut p = parts();
            p.outflow_caps.push(cap("ops", 50, 604_800));
            p
        })
        .expect_err("a daily and a weekly cap");
        assert_eq!(
            err.to_string(),
            format!(
                "two outflow caps of `ops` for {}; a recipient has one cap per asset",
                AssetId::erc20(Chain::Base, USDC)
            ),
            "the conflict is named"
        );
        // `parts()` caps one recipient on two assets and one asset for two recipients.
        assert_eq!(mandate().outflow_caps().len(), 3);
    }

    #[test]
    fn mandate_v2_rejects_two_names_for_one_recipient_address() {
        let ops_big = RecipientDecl {
            chain: Chain::Base,
            address: OPS,
        };
        let mut aliased = parts();
        aliased.recipients.insert("ops_big".to_owned(), ops_big);
        let err = MandateV2::new(aliased.clone()).expect_err("an alias without a cap");
        assert_eq!(err.diag_code(), DiagCode::E2001, "duplicate declaration");
        assert_eq!(
            err.to_string(),
            format!("recipients `ops` and `ops_big` both name {OPS} on base"),
            "both names are given"
        );
        // Outflows are counted per address, so the larger cap would be the real one.
        aliased.outflow_caps.push(cap("ops_big", 1_000_000, 86_400));
        assert_eq!(
            MandateV2::new(aliased).err().map(|e| e.diag_code()),
            Some(DiagCode::E2001),
            "an alias with a larger cap"
        );

        let mut json = serde_json::to_value(mandate()).expect("serialises");
        if let Some(recipients) = json
            .get_mut("recipients")
            .and_then(serde_json::Value::as_object_mut)
        {
            recipients.insert(
                "ops_big".to_owned(),
                serde_json::to_value(ops_big).expect("serialises"),
            );
        }
        assert!(
            serde_json::from_value::<MandateV2>(json).is_err(),
            "an alias in JSON"
        );

        let mut other_chain = parts();
        other_chain.recipients.insert(
            "ops_mainnet".to_owned(),
            RecipientDecl {
                chain: Chain::EthereumMainnet,
                address: OPS,
            },
        );
        assert!(
            MandateV2::new(other_chain).is_ok(),
            "one address on another chain is another recipient"
        );
    }

    #[test]
    fn mandate_v2_rejects_a_recipient_declared_twice() {
        let text = serde_json::to_string(&mandate()).expect("serialises");
        let first = serde_json::to_string(&RecipientDecl {
            chain: Chain::Base,
            address: TREASURY,
        })
        .expect("serialises");
        let duplicated = text.replacen(
            "\"recipients\":{",
            &format!("\"recipients\":{{\"ops\":{first},"),
            1,
        );
        assert_ne!(duplicated, text, "the recipients object was found");
        let err = serde_json::from_str::<MandateV2>(&duplicated).expect_err("duplicate key");
        assert!(err.to_string().contains("duplicate key `ops`"), "{err}");
    }

    fn synth_addr(index: u32) -> Address {
        let mut bytes = [0u8; 20];
        let be = index.to_be_bytes();
        if let Some(first) = bytes.first_mut() {
            *first = 0x22;
        }
        if let Some(tail) = bytes.get_mut(16..20) {
            tail.copy_from_slice(&be);
        }
        Address::from(bytes)
    }

    #[test]
    fn mandate_v2_multi_error_precedence_is_canonical_across_inline_and_large_paths() {
        // Multi-fault precedence: caps sorted by (recipient, chain_id, token, period_secs).
        // "aaa" (unlisted) sorts before "ops" (off-chain), which sorts before "treasury"
        // (zero-period / duplicate), regardless of input order or total cap count (> 16).
        let mut base = parts();
        for i in 0u32..24 {
            base.outflow_caps.push(OutflowCap {
                recipient: "treasury".to_owned(),
                asset: AssetId::erc20(Chain::Base, synth_addr(i.saturating_add(100))),
                amount: U256::from(u64::from(i).saturating_add(1)),
                period_secs: 3_600,
            });
        }
        let unlisted = cap("aaa_unlisted", 1, 86_400);
        let off_chain = OutflowCap {
            asset: AssetId::erc20(Chain::Optimism, USDC),
            ..cap("ops", 1, 86_400)
        };
        let zero_period = cap("treasury", 1, 0);
        let dup_treasury = cap("treasury", 2_000, 3_600);

        // Place later-sorting faults first to verify canonical sorting wins.
        let mut all_faults = base.clone();
        all_faults.outflow_caps.insert(0, dup_treasury.clone());
        all_faults.outflow_caps.insert(0, zero_period.clone());
        all_faults.outflow_caps.insert(0, off_chain.clone());
        all_faults.outflow_caps.push(unlisted);
        assert_eq!(
            MandateV2::new(all_faults),
            Err(MandateError::UnlistedRecipient {
                recipient: "aaa_unlisted".to_owned(),
            }),
            "unlisted recipient sorting earliest must be reported first"
        );

        let mut without_unlisted = base.clone();
        without_unlisted.outflow_caps.insert(0, dup_treasury);
        without_unlisted.outflow_caps.insert(0, zero_period);
        without_unlisted.outflow_caps.push(off_chain);
        assert_eq!(
            MandateV2::new(without_unlisted),
            Err(MandateError::CapOffRecipientChain {
                recipient: "ops".to_owned(),
                asset: AssetId::erc20(Chain::Optimism, USDC),
                chain: Chain::Base,
            }),
            "off-chain fault on `ops` sorts before `treasury` zero-period/duplicate"
        );

        // Duplicate cap (> 16 caps) when all per-cap faults are absent.
        let mut only_dup = base;
        only_dup.outflow_caps.push(OutflowCap {
            recipient: "treasury".to_owned(),
            asset: AssetId::erc20(Chain::Base, synth_addr(112)),
            amount: U256::from(999_u64),
            period_secs: 604_800,
        });
        assert_eq!(
            MandateV2::new(only_dup),
            Err(MandateError::DuplicateCap {
                recipient: "treasury".to_owned(),
                asset: AssetId::erc20(Chain::Base, synth_addr(112)),
            }),
            "large (>16) index-sort path must report exact duplicate cap"
        );
    }

    #[test]
    fn mandate_v2_aliased_recipients_preserve_exact_name_order_above_inline_threshold() {
        // Build 25 recipients (> 16 threshold) with two distinct aliased pairs:
        // - r_00 ("a_first") and r_05 ("f_second") share addr(0x200) -> second occurrence at r_05
        // - r_01 ("b_first") and r_20 ("u_second") share addr(0x100) -> smaller address, later name
        // Canonical name-order scan MUST report (a_first, f_second) even though addr(0x100) < addr(0x200).
        let mut p = parts();
        p.recipients.clear();
        p.outflow_caps.clear();
        for i in 0u32..25 {
            p.recipients.insert(
                format!("r_{i:02}"),
                RecipientDecl {
                    chain: Chain::Base,
                    address: synth_addr(i.saturating_add(500)),
                },
            );
        }
        let addr_high = synth_addr(0x200);
        let addr_low = synth_addr(0x100);
        p.recipients.insert(
            "r_00".to_owned(),
            RecipientDecl {
                chain: Chain::Base,
                address: addr_high,
            },
        );
        p.recipients.insert(
            "r_05".to_owned(),
            RecipientDecl {
                chain: Chain::Base,
                address: addr_high,
            },
        );
        p.recipients.insert(
            "r_01".to_owned(),
            RecipientDecl {
                chain: Chain::Base,
                address: addr_low,
            },
        );
        p.recipients.insert(
            "r_20".to_owned(),
            RecipientDecl {
                chain: Chain::Base,
                address: addr_low,
            },
        );
        assert_eq!(
            MandateV2::new(p),
            Err(MandateError::AliasedRecipient {
                first: "r_00".to_owned(),
                second: "r_05".to_owned(),
                chain: Chain::Base,
                address: addr_high,
            }),
            "first duplicate in name order must win over lexicographically smaller address"
        );
    }

    #[test]
    fn mandate_v2_thousand_cap_parity_and_hash_invariance() {
        let mut p = parts();
        p.recipients.clear();
        p.outflow_caps.clear();
        for r in 0u32..100 {
            p.recipients.insert(
                format!("recip_{r:03}"),
                RecipientDecl {
                    chain: Chain::Base,
                    address: synth_addr(r.saturating_add(1)),
                },
            );
        }
        for i in 0u32..1_000 {
            let r = i.checked_rem(100).unwrap_or(0);
            p.outflow_caps.push(OutflowCap {
                recipient: format!("recip_{r:03}"),
                asset: AssetId::erc20(Chain::Base, synth_addr(i.saturating_add(10_000))),
                amount: U256::from(u64::from(i).saturating_add(1)),
                period_secs: 86_400,
            });
        }
        let mut rev = p.clone();
        rev.outflow_caps.reverse();
        let m_fwd = MandateV2::new(p.clone()).expect("1000 forward caps valid");
        let m_rev = MandateV2::new(rev).expect("1000 reversed caps valid");
        assert_eq!(
            m_fwd.outflow_caps(),
            p.outflow_caps.as_slice(),
            "1000-cap input order preserved"
        );
        assert_eq!(
            m_fwd.canonical_hash(),
            m_rev.canonical_hash(),
            "1000-cap canonical hash must be order-independent"
        );

        // RiskMandate canonical_hash matches across all subsets of Chain::ALL.
        let mut r1 = RiskMandate {
            name: "r1".to_owned(),
            chains: BTreeSet::from([
                Chain::ArbitrumOne,
                Chain::Base,
                Chain::Optimism,
                Chain::EthereumMainnet,
            ]),
            protocols: BTreeSet::from([ProtocolId::UniswapV3, ProtocolId::AaveV3]),
            max_slippage_bps: bps(50),
            max_drain_bps: bps(100),
            health: band(BorrowAuthority::Forbidden),
            mode: MandateMode::Passive,
            raw_calldata: RawCalldataPolicy::Disallowed,
            metamorphic: MetamorphicPolicy::RejectSelfDestruct,
        };
        let mut r2 = r1.clone();
        r2.chains = BTreeSet::from([
            Chain::EthereumMainnet,
            Chain::Optimism,
            Chain::Base,
            Chain::ArbitrumOne,
        ]);
        assert_eq!(
            r1.canonical_hash(),
            r2.canonical_hash(),
            "RiskMandate canonical hash invariant to chain insertion order"
        );
        r1.chains.clear();
        assert_ne!(
            r1.canonical_hash(),
            r2.canonical_hash(),
            "empty chain set hashes distinctly"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies const rank tables, OnceLock eq/debug invariance, and counting-sort hash parity"
    )]
    fn mandate_v2_cache_eq_debug_and_protocol_rank_table_parity() {
        // 1. Verify const PROTOCOL_RANK_BY_ID / PROTOCOL_TAGS_SORTED match runtime sort exactly.
        let mut expected_tags: Vec<&'static str> =
            ProtocolId::ALL.iter().map(|p| p.tag()).collect();
        expected_tags.sort_unstable();
        assert_eq!(PROTOCOL_TAGS_SORTED.as_slice(), expected_tags.as_slice());
        for &p in &ProtocolId::ALL {
            let rank = usize::from(
                PROTOCOL_RANK_BY_ID
                    .get(usize::from(p.as_u8()))
                    .copied()
                    .expect("protocol rank"),
            );
            assert_eq!(PROTOCOL_TAGS_SORTED.get(rank).copied(), Some(p.tag()));
        }

        // Full-catalog RiskMandate matches reference canonical sort across all 93 protocols.
        let full_risk = RiskMandate {
            name: "full-catalog".to_owned(),
            chains: Chain::ALL.into_iter().collect(),
            protocols: ProtocolId::ALL.into_iter().collect(),
            max_slippage_bps: bps(50),
            max_drain_bps: bps(100),
            health: band(BorrowAuthority::Forbidden),
            mode: MandateMode::Passive,
            raw_calldata: RawCalldataPolicy::Disallowed,
            metamorphic: MetamorphicPolicy::RejectSelfDestruct,
        };
        let mut ref_w = CanonicalWriter::new("hpm.dev/v1/risk-mandate");
        ref_w.write_str(&full_risk.name);
        ref_w.write_u32(4);
        for c in Chain::ALL {
            ref_w.write_u64(c.chain_id().0);
        }
        ref_w.write_u32(u32::try_from(expected_tags.len()).expect("len"));
        for tag in &expected_tags {
            ref_w.write_str(tag);
        }
        ref_w.write_u32(50);
        ref_w.write_u32(100);
        ref_w.write_u32(full_risk.health.target_bps());
        ref_w.write_u32(full_risk.health.tolerance_bps());
        ref_w.write_u32(full_risk.health.intermediate_floor_bps());
        ref_w.write_u8(0);
        ref_w.write_u8(0);
        ref_w.write_u8(0);
        ref_w.write_u8(0);
        assert_eq!(full_risk.canonical_hash(), ref_w.finalize());

        // 2. MandateV2 PartialEq / Eq / Debug must be independent of OnceLock cache hydration.
        let p = parts();
        let m_cold = MandateV2::new(p.clone()).expect("valid");
        let m_warm = MandateV2::new(p).expect("valid");
        let h1 = m_warm.canonical_hash();
        assert_eq!(m_cold, m_warm, "PartialEq ignores cached hash state");
        assert_eq!(format!("{m_cold:?}"), format!("{m_warm:?}"));
        assert_eq!(m_cold.canonical_hash(), h1);
        assert_eq!(m_warm.canonical_hash(), h1);

        // 3. Multi-chain native + ERC-20 + multi-cap-per-recipient counting sort parity vs
        //    direct sort_unstable_by(cap_canonical_cmp) across 200 recipients x 600 caps.
        let mut big = parts();
        big.recipients.clear();
        big.outflow_caps.clear();
        for r in 0u32..200 {
            let chain = Chain::ALL
                .get(usize::try_from(r % 4).expect("chain idx"))
                .copied()
                .expect("chain");
            big.recipients.insert(
                format!("r_{:03}", 199 - r),
                RecipientDecl {
                    chain,
                    address: synth_addr(r.saturating_add(1)),
                },
            );
        }
        for r in 0u32..200 {
            let chain = Chain::ALL
                .get(usize::try_from(r % 4).expect("chain idx"))
                .copied()
                .expect("chain");
            let name = format!("r_{:03}", 199 - r);
            big.outflow_caps.push(OutflowCap {
                recipient: name.clone(),
                asset: AssetId::native(chain),
                amount: U256::from(100u64),
                period_secs: 3_600,
            });
            big.outflow_caps.push(OutflowCap {
                recipient: name.clone(),
                asset: AssetId::erc20(chain, synth_addr(r.saturating_add(50_000))),
                amount: U256::from(200u64),
                period_secs: 7_200,
            });
            big.outflow_caps.push(OutflowCap {
                recipient: name,
                asset: AssetId::erc20(chain, synth_addr(r.saturating_add(10_000))),
                amount: U256::from(300u64),
                period_secs: 86_400,
            });
        }
        // Deterministically shuffle caps via stride coprime to 600.
        let mut shuffled = big.clone();
        let n = shuffled.outflow_caps.len();
        shuffled.outflow_caps = (0..n)
            .map(|i| {
                big.outflow_caps
                    .get((i * 137) % n)
                    .expect("cap index")
                    .clone()
            })
            .collect();
        let mut sorted_parts = big.clone();
        sorted_parts.outflow_caps.sort_by(cap_canonical_cmp);

        let m_sorted = MandateV2::new(sorted_parts).expect("sorted valid");
        let m_shuf = MandateV2::new(shuffled).expect("shuffled valid");
        assert_eq!(m_sorted.canonical_hash(), m_shuf.canonical_hash());
        assert_ne!(m_sorted, m_shuf, "distinct cap orders remain !=");
    }

    #[test]
    fn word_hash_covers_every_byte_position_across_all_length_tiers() {
        for len in 1..=140usize {
            let base: Vec<u8> = (0..len)
                .map(|i| u8::try_from((i.wrapping_mul(37).wrapping_add(11)) & 0x7f).expect("byte"))
                .collect();
            let h_base = hash_str_64(&base);
            for pos in 0..len {
                let mut mutated = base.clone();
                if let Some(byte) = mutated.get_mut(pos) {
                    *byte ^= 0x01;
                }
                assert_ne!(
                    hash_str_64(&mutated),
                    h_base,
                    "hash_str_64 missed byte flip at pos={pos} for len={len}"
                );
            }
        }
        assert_ne!(hash_str_64(b""), hash_str_64(b"\0"));
        assert_ne!(hash_str_64(b"a"), hash_str_64(b"a\0"));
        assert_ne!(hash_str_64(b"aaaaaaaa"), hash_str_64(b"aaaaaaaaa"));
    }

    fn build_tiered_mandate_parts() -> (MandateV2Parts, Vec<String>) {
        let mut p = parts();
        p.recipients.clear();
        p.outflow_caps.clear();
        let mut names = Vec::with_capacity(48);
        for i in 0u32..48 {
            let name = match i % 4 {
                0 => format!("r{i}"),
                1 => format!("short_rec_{i:02}"),
                2 => format!("medium_treasury_acct_{i:03}"),
                _ => format!(
                    "long_institutional_vault_recipient_identifier_mainnet_segment_{i:04}_padding_end"
                ),
            };
            p.recipients.insert(
                name.clone(),
                RecipientDecl {
                    chain: Chain::Base,
                    address: synth_addr(i.saturating_add(100)),
                },
            );
            names.push(name);
        }
        (p, names)
    }

    #[test]
    fn fused_mandate_handles_zero_one_and_many_caps_across_name_tiers() {
        let (p, names) = build_tiered_mandate_parts();
        let name_at = |idx: usize| names.get(idx).expect("recipient name").clone();

        let m_zero_caps = MandateV2::new(p.clone()).expect("zero-cap fused path");
        assert_eq!(m_zero_caps.outflow_caps().len(), 0);

        let mut p_one = p.clone();
        p_one.outflow_caps.push(OutflowCap {
            recipient: name_at(47),
            asset: AssetId::erc20(Chain::Base, USDC),
            amount: U256::from(500u64),
            period_secs: 3_600,
        });
        assert_eq!(
            MandateV2::new(p_one)
                .expect("single-cap fused path")
                .outflow_caps()
                .len(),
            1
        );

        let mut p_many = p;
        for (i, name) in names.iter().enumerate() {
            let idx = u32::try_from(i).expect("idx");
            let rev_idx = names.len().saturating_sub(1).saturating_sub(i);
            p_many.outflow_caps.push(OutflowCap {
                recipient: name_at(rev_idx),
                asset: AssetId::erc20(Chain::Base, synth_addr(idx.saturating_add(5_000))),
                amount: U256::from(1_000u64 + u64::from(idx)),
                period_secs: 86_400,
            });
            p_many.outflow_caps.push(OutflowCap {
                recipient: name.clone(),
                asset: AssetId::native(Chain::Base),
                amount: U256::from(2_000u64 + u64::from(idx)),
                period_secs: 43_200,
            });
        }
        let mut p_many_sorted = p_many.clone();
        p_many_sorted.outflow_caps.sort_by(cap_canonical_cmp);
        assert_eq!(
            MandateV2::new(p_many)
                .expect("unsorted valid")
                .canonical_hash(),
            MandateV2::new(p_many_sorted)
                .expect("sorted valid")
                .canonical_hash()
        );
    }

    #[test]
    fn fused_mandate_rejects_duplicate_alias_unlisted_off_chain_and_zero_period() {
        let (mut p_many, names) = build_tiered_mandate_parts();
        let name_at = |idx: usize| names.get(idx).expect("recipient name").clone();
        for (i, name) in names.iter().enumerate() {
            let idx = u32::try_from(i).expect("idx");
            p_many.outflow_caps.push(OutflowCap {
                recipient: name.clone(),
                asset: AssetId::native(Chain::Base),
                amount: U256::from(2_000u64 + u64::from(idx)),
                period_secs: 43_200,
            });
        }

        let mut p_dup = p_many.clone();
        p_dup.outflow_caps.push(OutflowCap {
            recipient: name_at(3),
            asset: AssetId::native(Chain::Base),
            amount: U256::from(999u64),
            period_secs: 7_200,
        });
        assert!(matches!(
            MandateV2::new(p_dup),
            Err(MandateError::DuplicateCap { .. })
        ));

        let mut p_alias = p_many.clone();
        p_alias.recipients.insert(
            "zzz_alias_name".to_owned(),
            RecipientDecl {
                chain: Chain::Base,
                address: synth_addr(105),
            },
        );
        assert!(matches!(
            MandateV2::new(p_alias),
            Err(MandateError::AliasedRecipient { .. })
        ));

        let mut p_unlisted = p_many.clone();
        p_unlisted.outflow_caps.push(OutflowCap {
            recipient: "missing_recipient_long_name_for_32b_hash_tier_verification".to_owned(),
            asset: AssetId::native(Chain::Base),
            amount: U256::from(1u64),
            period_secs: 60,
        });
        assert!(matches!(
            MandateV2::new(p_unlisted),
            Err(MandateError::UnlistedRecipient { .. })
        ));

        let mut p_off_chain = p_many.clone();
        p_off_chain.outflow_caps.push(OutflowCap {
            recipient: name_at(7),
            asset: AssetId::native(Chain::Optimism),
            amount: U256::from(1u64),
            period_secs: 60,
        });
        assert!(matches!(
            MandateV2::new(p_off_chain),
            Err(MandateError::CapOffRecipientChain { .. })
        ));

        let mut p_zero = p_many;
        p_zero.outflow_caps.push(OutflowCap {
            recipient: name_at(11),
            asset: AssetId::erc20(Chain::Base, WETH),
            amount: U256::from(1u64),
            period_secs: 0,
        });
        assert!(matches!(
            MandateV2::new(p_zero),
            Err(MandateError::ZeroPeriod { .. })
        ));
    }
}
