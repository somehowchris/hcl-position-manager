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

impl RiskMandate {
    /// Computes the canonical, domain-separated BLAKE3 digest of this mandate.
    ///
    /// Immune to JSON formatting, field order, set insertion order, and Rust enum discriminants.
    #[must_use]
    pub fn canonical_hash(&self) -> B256 {
        let mut w = CanonicalWriter::new("hpm.dev/v1/risk-mandate");
        w.write_str(&self.name);

        // Write chains in ascending numeric EVM chain_id order without heap allocation.
        w.write_u32(u32::try_from(self.chains.len()).unwrap_or(u32::MAX));
        if !self.chains.is_empty() {
            for chain in Chain::ALL {
                if self.chains.contains(&chain) {
                    w.write_u64(chain.chain_id().0);
                }
            }
        }

        // Sort protocols explicitly by stable string tag (stack-resident up to 16 protocols).
        let mut proto_tags: SmallVec<[&'static str; 16]> =
            self.protocols.iter().map(|p| p.tag()).collect();
        proto_tags.sort_unstable();
        w.write_u32(u32::try_from(proto_tags.len()).unwrap_or(u32::MAX));
        for tag in proto_tags {
            w.write_str(tag);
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
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "MandateV2Parts", into = "MandateV2Parts")]
pub struct MandateV2 {
    parts: MandateV2Parts,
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
        if parts.name.trim().is_empty() {
            return Err(MandateError::BlankName);
        }
        if parts.protocols.iter().any(String::is_empty) {
            return Err(MandateError::EmptyProtocolSlug);
        }
        if has_aliased_recipient(&parts.recipients)
            && let Some(decl) = first_aliased_recipient(&parts.recipients)
        {
            return Err(alias_error(core::mem::take(&mut parts.recipients), decl));
        }

        // Fast path: validate per-cap faults in place without moving `OutflowCap` values, then
        // check cap-identity uniqueness using stack pairwise scan (<= 16 caps, 0 heap allocs) or
        // a single compact `Vec<usize>` index sort (> 16 caps, 8 B/cap). Any fault or duplicate
        // falls back to `validate_caps_canonical` to preserve exact deterministic error ordering.
        if parts
            .outflow_caps
            .iter()
            .any(|cap| cap.fault(&parts.recipients).is_some())
            || has_duplicate_cap_identity(&parts.outflow_caps)
        {
            return validate_caps_canonical(parts);
        }
        Ok(Self { parts })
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
        let parts = &self.parts;
        let mut w = CanonicalWriter::new("hpm.dev/v2/mandate");
        w.write_str(&parts.name);

        w.write_len(parts.chains.len());
        if !parts.chains.is_empty() {
            for chain in Chain::ALL {
                if parts.chains.contains(&chain) {
                    w.write_u64(chain.chain_id().0);
                }
            }
        }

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

        w.write_len(parts.recipients.len());
        for (name, recipient) in &parts.recipients {
            w.write_str(name);
            recipient.write_canonical(&mut w);
        }

        let caps_slice = parts.outflow_caps.as_slice();
        w.write_len(caps_slice.len());
        if caps_slice.len() <= 1
            || (caps_slice.len() <= 32
                && caps_slice
                    .windows(2)
                    .all(|pair| matches!(pair, [a, b] if a.sort_key() <= b.sort_key())))
        {
            for cap in caps_slice {
                cap.write_canonical(&mut w);
            }
        } else {
            let mut caps: SmallVec<[&OutflowCap; 16]> = SmallVec::with_capacity(caps_slice.len());
            caps.extend(caps_slice.iter());
            caps.sort_unstable_by(|a, b| a.sort_key().cmp(&b.sort_key()));
            for cap in caps {
                cap.write_canonical(&mut w);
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

    /// Hash order of the caps (design §4.1): recipient, chain id, native or token, amount,
    /// period.
    fn sort_key(&self) -> (&str, u64, Option<Address>, U256, u64) {
        (
            &self.recipient,
            self.asset.chain.chain_id().0,
            token_of(self.asset),
            self.amount,
            self.period_secs,
        )
    }
}

/// Stack-friendly check for whether any two recipients declare the same `(chain, address)`.
///
/// Uses zero heap allocations for `<= 16` recipients and a single flat `Vec<(Chain, Address)>`
/// sort for larger maps. When an alias exists, [`first_aliased_recipient`] reproduces the exact
/// name-order error precedence on the cold error path.
fn has_aliased_recipient(recipients: &BTreeMap<String, RecipientDecl>) -> bool {
    const INLINE_LIMIT: usize = 16;
    let len = recipients.len();
    if len <= 1 {
        return false;
    }
    if len <= INLINE_LIMIT {
        let mut seen = [(Chain::EthereumMainnet, Address::ZERO); INLINE_LIMIT];
        let mut count = 0usize;
        for decl in recipients.values() {
            let key = (decl.chain, decl.address);
            if seen
                .get(..count)
                .is_some_and(|prefix| prefix.contains(&key))
            {
                return true;
            }
            if let Some(slot) = seen.get_mut(count) {
                *slot = key;
                count = count.saturating_add(1);
            }
        }
        return false;
    }
    let mut keys: Vec<(Chain, Address)> = Vec::with_capacity(len);
    for decl in recipients.values() {
        keys.push((decl.chain, decl.address));
    }
    keys.sort_unstable();
    keys.windows(2).any(|pair| matches!(pair, [a, b] if a == b))
}

/// Cold-path name-order scan returning the first recipient declaration that an earlier name
/// already declares, preserving exact deterministic [`MandateError::AliasedRecipient`] ordering.
#[cold]
fn first_aliased_recipient(recipients: &BTreeMap<String, RecipientDecl>) -> Option<RecipientDecl> {
    let mut seen = BTreeSet::new();
    recipients
        .values()
        .find(|decl| !seen.insert((decl.chain, decl.address)))
        .copied()
}

/// Checks whether any two outflow caps share an identity (`(recipient, chain_id, token)`).
///
/// Uses a zero-allocation pairwise scan for `<= 16` caps and a single compact `Vec<usize>` index
/// sort (`8 B/cap`) for larger inputs without moving any `OutflowCap` values.
fn has_duplicate_cap_identity(caps: &[OutflowCap]) -> bool {
    const INLINE_LIMIT: usize = 16;
    let len = caps.len();
    if len <= 1 {
        return false;
    }
    if len <= INLINE_LIMIT {
        for (i, a) in caps.iter().enumerate() {
            let id_a = a.identity();
            if caps
                .get(i.saturating_add(1)..)
                .is_some_and(|rest| rest.iter().any(|b| b.identity() == id_a))
            {
                return true;
            }
        }
        return false;
    }
    let mut order: Vec<usize> = (0..len).collect();
    order.sort_unstable_by(|&ia, &ib| match (caps.get(ia), caps.get(ib)) {
        (Some(a), Some(b)) => a.identity().cmp(&b.identity()),
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Less,
        (Some(_), None) => Ordering::Greater,
    });
    order.windows(2).any(|pair| {
        matches!(
            (
                pair.first().and_then(|&i| caps.get(i)),
                pair.get(1).and_then(|&i| caps.get(i)),
            ),
            (Some(a), Some(b)) if a.identity() == b.identity()
        )
    })
}

/// Cold-path canonical-order cap validator preserving exact deterministic error precedence across
/// multiple simultaneous cap faults and duplicates regardless of input order.
#[cold]
fn validate_caps_canonical(mut parts: MandateV2Parts) -> Result<MandateV2, MandateError> {
    let mut caps: Vec<(usize, OutflowCap)> = core::mem::take(&mut parts.outflow_caps)
        .into_iter()
        .enumerate()
        .collect();
    caps.sort_unstable_by(|(_, a), (_, b)| {
        (a.identity(), a.period_secs).cmp(&(b.identity(), b.period_secs))
    });
    let mut checked: Vec<(usize, OutflowCap)> = Vec::with_capacity(caps.len());
    for (position, cap) in caps {
        if let Some(fault) = cap.fault(&parts.recipients) {
            return Err(fault.into_error(cap));
        }
        if checked
            .last()
            .is_some_and(|(_, previous)| previous.identity() == cap.identity())
        {
            return Err(CapFault::Duplicate.into_error(cap));
        }
        checked.push((position, cap));
    }
    checked.sort_unstable_by_key(|(position, _)| *position);
    parts.outflow_caps = checked.into_iter().map(|(_, cap)| cap).collect();
    Ok(MandateV2 { parts })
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
}
