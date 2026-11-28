//! Risk mandates, borrow authority, health bands, and deterministic canonical mandate hashing.
//!
//! Preserves and strengthens `.reference/hcl-parser-inline` defensive serde:
//! - `BorrowAuthorityWire::Forbidden {}` rejects extra keys on unit-like tagged variants even
//!   under serde's internally tagged quirk.
//! - Duplicate entries in `chains` / `protocols` JSON arrays are rejected rather than silently
//!   deduplicated.
//! - `RiskMandate::canonical_hash` writes sorted stable tags (`chain_id`, `protocol.tag()`) via
//!   domain-separated BLAKE3, independent of JSON formatting or enum declaration order.

use core::fmt;
use std::collections::BTreeSet;

use alloy_primitives::B256;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use crate::amount::{Bps, Quantity};
use crate::canonical::CanonicalWriter;
use crate::chain::Chain;
use crate::error::DomainError;
use crate::ids::{AssetId, ProtocolId};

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

/// Custom visitor rejecting duplicate elements in JSON arrays for sets (`chains`, `protocols`).
fn deserialize_unique_set<'de, D, T>(deserializer: D) -> Result<BTreeSet<T>, D::Error>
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
                if !set.insert(elem) {
                    return Err(de::Error::custom("duplicate entry in mandate set"));
                }
            }
            Ok(set)
        }
    }

    deserializer.deserialize_seq(UniqueSetVisitor(core::marker::PhantomData))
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
