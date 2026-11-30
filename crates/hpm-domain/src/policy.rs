//! Risk mandates, borrow authority, health bands, and deterministic canonical mandate hashing.
//!
//! Enforces strict fail-closed deserialization invariants:
//! - `BorrowAuthorityWire::Forbidden {}` rejects extra keys on unit-like tagged variants even
//!   under serde's internally tagged representation.
//! - Duplicate entries in `chains` / `protocols` JSON arrays are rejected rather than silently
//!   deduplicated.
//! - `RiskMandate::canonical_hash` writes sorted stable tags (`chain_id`, `protocol.tag()`) via
//!   domain-separated BLAKE3, independent of JSON formatting or enum declaration order.
//! - Schema 2.0.0 [`MandateV2`] rejects unknown fields, an empty name or protocol slug, and
//!   duplicate chains, protocols or recipient names. `MandateV2::canonical_hash` writes chains by
//!   ascending chain id, protocol slugs in full, recipients by name and outflow caps sorted, so
//!   neither insertion order nor enum declaration order changes it.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{Address, B256, U256};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use crate::amount::{Bps, Quantity};
use crate::canonical::CanonicalWriter;
use crate::chain::Chain;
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

        // Sort chains explicitly by numeric EVM chain_id.
        let mut chain_ids: Vec<u64> = self.chains.iter().map(|c| c.chain_id().0).collect();
        chain_ids.sort_unstable();
        w.write_u32(u32::try_from(chain_ids.len()).unwrap_or(u32::MAX));
        for id in chain_ids {
            w.write_u64(id);
        }

        // Sort protocols explicitly by stable string tag.
        let mut proto_tags: Vec<&'static str> = self.protocols.iter().map(|p| p.tag()).collect();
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
                        w.write_str(&q.asset().to_string());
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

/// Deserialises a mandate name, rejecting an empty or blank one.
fn deserialize_mandate_name<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<String, D::Error> {
    let name = String::deserialize(deserializer)?;
    if name.trim().is_empty() {
        return Err(de::Error::custom("risk mandate name cannot be empty"));
    }
    Ok(name)
}

/// Deserialises protocol slugs with [`deserialize_unique_set`], rejecting an empty slug.
fn deserialize_protocol_slugs<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeSet<String>, D::Error> {
    let slugs: BTreeSet<String> = deserialize_unique_set(deserializer)?;
    if slugs.iter().any(String::is_empty) {
        return Err(de::Error::custom("protocol slug cannot be empty"));
    }
    Ok(slugs)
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
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MandateV2 {
    /// Mandate label (not blank).
    #[serde(deserialize_with = "deserialize_mandate_name")]
    pub name: String,
    /// Chains positions may sit on.
    #[serde(deserialize_with = "deserialize_unique_set")]
    pub chains: BTreeSet<Chain>,
    /// Protocol slugs of the provider modules positions may use (none empty).
    #[serde(deserialize_with = "deserialize_protocol_slugs")]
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
    /// External recipients by name; a name declared twice is rejected, never overwritten.
    #[serde(deserialize_with = "deserialize_unique_map")]
    pub recipients: BTreeMap<String, RecipientDecl>,
    /// Outflow caps per recipient and asset.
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
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutflowCap {
    /// Recipient name (a key of [`MandateV2::recipients`]).
    pub recipient: String,
    /// Capped asset.
    pub asset: AssetId,
    /// Maximum amount per period, in the asset's smallest units.
    pub amount: U256,
    /// Period length in seconds.
    pub period_secs: u64,
}

impl MandateV2 {
    /// Computes the canonical, domain-separated BLAKE3 digest of this mandate
    /// (`CanonicalWriter("hpm.dev/v2/mandate")`).
    ///
    /// Chains are written by ascending chain id, protocols and recipients by name and outflow
    /// caps by `(recipient, chain id, asset address, amount, period)`, so neither insertion order
    /// nor Rust enum declaration order changes the digest.
    #[must_use]
    pub fn canonical_hash(&self) -> B256 {
        let mut w = CanonicalWriter::new("hpm.dev/v2/mandate");
        w.write_str(&self.name);

        let mut chain_ids: Vec<u64> = self.chains.iter().map(|c| c.chain_id().0).collect();
        chain_ids.sort_unstable();
        write_len(&mut w, chain_ids.len());
        for id in chain_ids {
            w.write_u64(id);
        }

        write_len(&mut w, self.protocols.len());
        for slug in &self.protocols {
            w.write_str(slug);
        }

        w.write_u32(self.max_slippage_bps.raw())
            .write_u32(self.max_drain_bps.raw())
            .write_u32(self.max_price_deviation_bps.raw())
            .write_u32(self.twap_window_secs)
            .write_u8(u8::from(self.allow_metamorphic));
        match &self.health {
            None => {
                w.write_u8(0);
            }
            Some(band) => {
                w.write_u8(1);
                write_health_band(&mut w, band);
            }
        }

        write_len(&mut w, self.recipients.len());
        for (name, recipient) in &self.recipients {
            w.write_str(name);
            recipient.write_canonical(&mut w);
        }

        let mut caps: Vec<&OutflowCap> = self.outflow_caps.iter().collect();
        caps.sort_unstable_by_key(|cap| cap.sort_key());
        write_len(&mut w, caps.len());
        for cap in caps {
            cap.write_canonical(&mut w);
        }

        w.finalize()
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

    fn sort_key(&self) -> (&str, u64, Option<Address>, U256, u64) {
        let token = match self.asset.kind {
            AssetKind::Native => None,
            AssetKind::Erc20(address) => Some(address),
        };
        (
            &self.recipient,
            self.asset.chain.chain_id().0,
            token,
            self.amount,
            self.period_secs,
        )
    }
}

/// Writes a collection count as a `u32`, the width of every count in the v1 mandate hash and
/// the intent id (design §5.4.4).
pub(crate) fn write_len(w: &mut CanonicalWriter, len: usize) {
    w.write_u32(u32::try_from(len).unwrap_or(u32::MAX));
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

    use super::*;

    const TREASURY: Address = address!("0x7777777777777777777777777777777777777777");
    const OPS: Address = address!("0x8888888888888888888888888888888888888888");
    const USDC: Address = address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");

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

    fn mandate() -> MandateV2 {
        MandateV2 {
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
                cap("treasury", 5_000, 604_800),
                cap("ops", 10, 86_400),
            ],
        }
    }

    #[test]
    fn mandate_v2_hash_changes_with_any_recipient_address_cap_or_protocol() {
        let base = mandate().canonical_hash();
        let band =
            HealthBand::new(15_000, 1_000, 12_000, BorrowAuthority::Forbidden).expect("valid band");
        let edits: [fn(&mut MandateV2); 21] = [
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
            |m| {
                if let Some(r) = m.recipients.get_mut("treasury") {
                    r.address = address!("0x7777777777777777777777777777777777777778");
                }
            },
            |m| {
                if let Some(r) = m.recipients.get_mut("treasury") {
                    r.chain = Chain::Optimism;
                }
            },
            |m| {
                if let Some(r) = m.recipients.remove("ops") {
                    m.recipients.insert("ops2".to_owned(), r);
                }
            },
            |m| {
                m.recipients.remove("ops");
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
                    c.asset = AssetId::native(Chain::Base);
                }
            },
            |m| {
                if let Some(c) = m.outflow_caps.first_mut() {
                    c.recipient = "ops".to_owned();
                }
            },
            |m| m.outflow_caps.push(cap("ops", 10, 86_400)),
            |m| {
                m.outflow_caps.pop();
            },
            |m| {
                m.chains.insert(Chain::Optimism);
            },
            |m| m.outflow_caps.clear(),
        ];
        for (i, edit) in edits.iter().enumerate() {
            let mut edited = mandate();
            edit(&mut edited);
            assert_ne!(edited.canonical_hash(), base, "edit #{i}");
        }

        let mut with_band = mandate();
        with_band.health = Some(band);
        assert_ne!(with_band.canonical_hash(), base, "health band");
        let mut permitted = mandate();
        permitted.health = Some(
            HealthBand::new(
                15_000,
                1_000,
                12_000,
                BorrowAuthority::Permitted { cap: None },
            )
            .expect("valid band"),
        );
        assert_ne!(
            permitted.canonical_hash(),
            with_band.canonical_hash(),
            "borrow authority"
        );
    }

    #[test]
    fn mandate_v2_hash_ignores_insertion_order() {
        let mut reordered = mandate();
        reordered.chains = BTreeSet::from([Chain::EthereumMainnet, Chain::Base]);
        reordered.protocols = BTreeSet::from(["vault".to_owned(), "lending".to_owned()]);
        let mut recipients = BTreeMap::new();
        for (name, decl) in mandate().recipients.into_iter().rev() {
            recipients.insert(name, decl);
        }
        reordered.recipients = recipients;
        reordered.outflow_caps.reverse();
        assert_ne!(
            reordered.outflow_caps,
            mandate().outflow_caps,
            "caps reordered"
        );
        assert_eq!(reordered.canonical_hash(), mandate().canonical_hash());
    }

    #[test]
    fn mandate_v2_hash_golden() {
        assert_eq!(
            mandate().canonical_hash(),
            b256!("0x681e428ed4bb333df02755c4122db6d266e8c1629e54e9f195bfcec65978521a"),
            "golden"
        );
    }

    #[test]
    fn mandate_v2_serde_json_round_trip_and_strictness() {
        let mut with_band = mandate();
        with_band.health = Some(
            HealthBand::new(
                15_000,
                1_000,
                12_000,
                BorrowAuthority::Permitted {
                    cap: Some(Quantity::new(
                        AssetId::erc20(Chain::Base, USDC),
                        U256::from(9_u64),
                    )),
                },
            )
            .expect("valid band"),
        );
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
}
