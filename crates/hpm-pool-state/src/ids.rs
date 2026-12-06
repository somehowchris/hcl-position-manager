//! Dense integer pool/token handles, aligned POD wrappers for `rkyv` zero-copy snapshots,
//! bitflags (zero struct bools), and [`PoolStateError`].

#![expect(
    clippy::exhaustive_enums,
    reason = "closed pool-state ontologies and rkyv Archive-generated mirror enums"
)]

use alloy_primitives::{Address, B256, I256, U256};
use hpm_domain::{ProtocolId, ProtocolVersion, SwapWireAbi};
use rkyv::rancor::{Fallible, Source};
use rkyv::with::{ArchiveWith, DeserializeWith, SerializeWith};
use rkyv::{Archive, Deserialize as RkyvDeserialize, Place, Serialize as RkyvSerialize};
use serde::{Deserialize, Serialize};

/// Dense 4-byte token handle replacing 20-byte EVM addresses on the hot routing path.
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
#[serde(transparent)]
pub struct TokenId(pub u32);

/// Dense 4-byte pool handle indexing CSR and Roaring bitmaps.
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
#[serde(transparent)]
pub struct PoolId(pub u32);

/// Compact `(start, len)` slice range into flat tick or multi-coin arrays.
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub struct RangeU32 {
    /// Inclusive start index.
    pub start: u32,
    /// Element count.
    pub len: u32,
}

/// Zero-copy 20-byte EVM address wrapper for `rkyv` snapshots.
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub struct AddressBytes(pub [u8; 20]);

impl AddressBytes {
    /// Converts to `alloy_primitives::Address`.
    #[must_use]
    pub const fn to_address(self) -> Address {
        Address::new(self.0)
    }
}

impl From<Address> for AddressBytes {
    fn from(value: Address) -> Self {
        Self(value.into_array())
    }
}

/// Zero-copy 32-byte digest wrapper for `rkyv` snapshots.
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub struct B256Bytes(pub [u8; 32]);

impl B256Bytes {
    /// Converts to `alloy_primitives::B256`.
    #[must_use]
    pub const fn to_b256(self) -> B256 {
        B256::new(self.0)
    }
}

impl From<B256> for B256Bytes {
    fn from(value: B256) -> Self {
        Self(value.0)
    }
}

impl core::fmt::Display for B256Bytes {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.to_b256())
    }
}

/// Zero-copy big-endian 32-byte `U256` wrapper for `rkyv` snapshots.
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub struct U256Bytes(pub [u8; 32]);

impl U256Bytes {
    /// Converts to `alloy_primitives::U256`.
    #[must_use]
    pub const fn to_u256(self) -> U256 {
        U256::from_be_bytes(self.0)
    }
}

impl From<U256> for U256Bytes {
    fn from(value: U256) -> Self {
        Self(value.to_be_bytes::<32>())
    }
}

/// Zero-copy two's-complement big-endian 32-byte signed `I256` wrapper for `rkyv` snapshots
/// (used for Gyroscope E-CLP fixed-point parameters).
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub struct I256Bytes(pub [u8; 32]);

impl I256Bytes {
    /// Converts to `alloy_primitives::I256`.
    #[must_use]
    pub const fn to_i256(self) -> I256 {
        I256::from_be_bytes(self.0)
    }
}

impl From<I256> for I256Bytes {
    fn from(value: I256) -> Self {
        Self(value.to_be_bytes::<32>())
    }
}

/// Compact 8-bit token hazard bitflags (zero struct bools).
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
#[serde(transparent)]
pub struct TokenFlags(u8);

impl TokenFlags {
    /// Empty token flags.
    pub const NONE: Self = Self(0);
    /// Bit 0: token levies a fee on transfer.
    pub const FEE_ON_TRANSFER: u8 = 1 << 0;
    /// Bit 1: token balance rebases dynamically (e.g., stETH / aToken).
    pub const REBASING: u8 = 1 << 1;
    /// Bit 2: token transfers can be paused by admin.
    pub const PAUSABLE: u8 = 1 << 2;

    /// Constructs flags from raw bits.
    #[must_use]
    pub const fn new(bits: u8) -> Self {
        Self(bits)
    }

    /// Raw bitmask.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Returns `true` iff every bit in `mask` is set.
    #[must_use]
    pub const fn contains(self, mask: u8) -> bool {
        (self.0 & mask) == mask
    }
}

/// Token custody classification (`SPEC-06 §3.1`).
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum CustodyKind {
    /// Native gas currency.
    Native,
    /// Standard fungible ERC-20 token.
    FungibleErc20,
    /// ERC-4626 or auto-compounding vault share token.
    VaultShare,
}

/// Dense token metadata stored in a flat contiguous `Vec<TokenMeta>` indexed by [`TokenId`].
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub struct TokenMeta {
    /// 20-byte token contract address (`Address::ZERO` for native ETH).
    pub address: AddressBytes,
    /// ERC-20 token decimals.
    pub decimals: u8,
    /// Hazard flags (`FEE_ON_TRANSFER | REBASING | PAUSABLE`).
    pub flags: TokenFlags,
    /// Custody classification.
    pub custody_kind: CustodyKind,
    /// Rough base-currency price hint scaled by `1e18` for liquidity-tier pruning ONLY
    /// (never used for calldata or accounting).
    pub base_price_hint_e18: u128,
}

/// Closed protocol family tag partitioning `SoA` buffers (`SPEC-06 §3.2`).
#[repr(u8)]
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub enum PoolKindTag {
    /// Uniswap v2 / Sushi v2 / Pancake v2 / Camelot v2 / Fraxswap constant product (`x*y=k`).
    UniV2 = 0,
    /// Aerodrome / Velodrome / Aero.xyz / Ramses v2 volatile & stable AMM.
    AeroV2 = 1,
    /// Uniswap v3 / Pancake v3 / Sushi v3 / Algebra / Ambient / Ekubo CLMM.
    UniV3 = 2,
    /// Aerodrome / Velodrome / Aero.xyz Slipstream CLMM.
    AeroCl = 3,
    /// Uniswap v4 / `PancakeSwap` Infinity CL singleton `PoolManager` + hooks.
    UniV4 = 4,
    /// Curve v1 / StableSwap-NG / `MetaPool` / `PancakeSwap` `StableSwap`.
    CurveNg = 5,
    /// Balancer v2 / v3 weighted, stable, `StableSurge`, `ReClamm`, and `CoW` AMM pools.
    Balancer = 6,
    /// Pendle v3/v4 logit AMM market.
    Pendle = 7,
    /// ERC-4626 / LST / Balancer buffer / Convex directed conversion edge.
    Erc4626 = 8,
    /// Curve `CryptoSwap` v2 / TwoCrypto-NG / TriCrypto-NG (`newton_d`/`newton_y`).
    CurveCrypto = 9,
    /// Gyroscope 2-CLP / 3-CLP / E-CLP elliptic concentrated liquidity pool.
    GyroElliptic = 10,
    /// Discrete constant-sum bin AMM (Trader Joe / LFJ LB, Maverick v1/v2, `PancakeSwap` Infinity Bin).
    DiscreteBin = 11,
    /// Proactive / oracle-guided market maker (DODO DVM/DPP/DSP, `WOOFi` sPMM).
    ProactivePmm = 12,
    /// Shifted / virtual-reserve constant product (Fluid DEX, `KyberSwap` DMM, `SmarDex`, Bancor v3, Carbon).
    ShiftedCp = 13,
}

impl PoolKindTag {
    /// Total number of protocol `SoA` partitions (fits in `u16` protocol bitmask).
    pub const COUNT: usize = 14;

    /// Converts tag into its zero-based array index (`0..14`).
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::UniV2 => 0,
            Self::AeroV2 => 1,
            Self::UniV3 => 2,
            Self::AeroCl => 3,
            Self::UniV4 => 4,
            Self::CurveNg => 5,
            Self::Balancer => 6,
            Self::Pendle => 7,
            Self::Erc4626 => 8,
            Self::CurveCrypto => 9,
            Self::GyroElliptic => 10,
            Self::DiscreteBin => 11,
            Self::ProactivePmm => 12,
            Self::ShiftedCp => 13,
        }
    }

    /// Single-bit mask `(1 << self.index())` for O(1) protocol filtering.
    #[must_use]
    pub const fn mask_bit(self) -> u16 {
        match self {
            Self::UniV2 => 1 << 0,
            Self::AeroV2 => 1 << 1,
            Self::UniV3 => 1 << 2,
            Self::AeroCl => 1 << 3,
            Self::UniV4 => 1 << 4,
            Self::CurveNg => 1 << 5,
            Self::Balancer => 1 << 6,
            Self::Pendle => 1 << 7,
            Self::Erc4626 => 1 << 8,
            Self::CurveCrypto => 1 << 9,
            Self::GyroElliptic => 1 << 10,
            Self::DiscreteBin => 1 << 11,
            Self::ProactivePmm => 1 << 12,
            Self::ShiftedCp => 1 << 13,
        }
    }

    /// All protocol tags in dense index order.
    pub const ALL: [Self; Self::COUNT] = [
        Self::UniV2,
        Self::AeroV2,
        Self::UniV3,
        Self::AeroCl,
        Self::UniV4,
        Self::CurveNg,
        Self::Balancer,
        Self::Pendle,
        Self::Erc4626,
        Self::CurveCrypto,
        Self::GyroElliptic,
        Self::DiscreteBin,
        Self::ProactivePmm,
        Self::ShiftedCp,
    ];

    /// Text form of this pool kind: the snake-case variant name.
    ///
    /// This is the only provider-facing text form of a pool kind; its serde form is a different
    /// one, the variant name (`AeroCl`), and is left as it is. Provider modules name the
    /// kinds a venue serves by these slugs, and code outside this crate compares slugs as data
    /// instead of matching on a variant.
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::UniV2 => "uni_v2",
            Self::AeroV2 => "aero_v2",
            Self::UniV3 => "uni_v3",
            Self::AeroCl => "aero_cl",
            Self::UniV4 => "uni_v4",
            Self::CurveNg => "curve_ng",
            Self::Balancer => "balancer",
            Self::Pendle => "pendle",
            Self::Erc4626 => "erc4626",
            Self::CurveCrypto => "curve_crypto",
            Self::GyroElliptic => "gyro_eclp",
            Self::DiscreteBin => "discrete_bin",
            Self::ProactivePmm => "proactive_pmm",
            Self::ShiftedCp => "shifted_cp",
        }
    }

    /// Parses a slug that [`Self::slug`] returns. Any other text, including another case or
    /// surrounding whitespace, is `None`.
    #[must_use]
    pub fn from_slug(slug: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.slug() == slug)
    }
}

/// Compact 8-bit pool eligibility bitflags.
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
#[serde(transparent)]
pub struct PoolFlags(u8);

impl PoolFlags {
    /// Bit 0: pool is active with non-zero liquidity.
    pub const ACTIVE: u8 = 1 << 0;
    /// Bit 1: runtime bytecode matched expected factory/manifest codehash.
    pub const VERIFIED_CODEHASH: u8 = 1 << 1;
    /// Bit 2: pool is hookless or uses an allowlisted safe hook.
    pub const HOOK_SAFE: u8 = 1 << 2;
    /// Bit 3: pool is paused onchain.
    pub const PAUSED: u8 = 1 << 3;

    /// Constructs flags from raw bits.
    #[must_use]
    pub const fn new(bits: u8) -> Self {
        Self(bits)
    }

    /// Raw bitmask.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Returns `true` iff every bit in `mask` is set.
    #[must_use]
    pub const fn contains(self, mask: u8) -> bool {
        (self.0 & mask) == mask
    }
}

/// Flat 8-byte locator mapping [`PoolId`] -> `(PoolKindTag, PoolFlags, row_index)`.
#[repr(C)]
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub struct PoolLocator {
    /// Owning `SoA` protocol partition.
    pub protocol_tag: PoolKindTag,
    /// Active / verified / hook-safe / paused flags.
    pub flags: PoolFlags,
    /// Dense row index within the protocol's `SoA` table.
    pub row_index: u32,
}

/// Zero-`unsafe` `rkyv::with` adapter archiving [`ProtocolId`] as its compact `u8` discriminant
/// while keeping `hpm-domain` free of `rkyv` (preserving a lean `wasm32` build).
#[derive(Debug)]
pub struct ProtocolIdRkyv;

impl ArchiveWith<ProtocolId> for ProtocolIdRkyv {
    type Archived = u8;
    type Resolver = ();

    fn resolve_with(field: &ProtocolId, resolver: Self::Resolver, out: Place<Self::Archived>) {
        field.as_u8().resolve(resolver, out);
    }
}

impl<S: Fallible + ?Sized> SerializeWith<ProtocolId, S> for ProtocolIdRkyv {
    fn serialize_with(field: &ProtocolId, serializer: &mut S) -> Result<Self::Resolver, S::Error> {
        RkyvSerialize::serialize(&field.as_u8(), serializer)
    }
}

impl<D: Fallible + ?Sized> DeserializeWith<u8, ProtocolId, D> for ProtocolIdRkyv
where
    D::Error: Source,
{
    fn deserialize_with(field: &u8, _deserializer: &mut D) -> Result<ProtocolId, D::Error> {
        ProtocolId::from_u8(*field).ok_or_else(|| {
            Source::new(PoolStateError::Archive(format!(
                "invalid archived ProtocolId discriminant {field}"
            )))
        })
    }
}

/// Zero-`unsafe` `rkyv::with` adapter archiving [`ProtocolVersion`] as its compact `u8` discriminant.
#[derive(Debug)]
pub struct ProtocolVersionRkyv;

impl ArchiveWith<ProtocolVersion> for ProtocolVersionRkyv {
    type Archived = u8;
    type Resolver = ();

    fn resolve_with(field: &ProtocolVersion, resolver: Self::Resolver, out: Place<Self::Archived>) {
        field.as_u8().resolve(resolver, out);
    }
}

impl<S: Fallible + ?Sized> SerializeWith<ProtocolVersion, S> for ProtocolVersionRkyv {
    fn serialize_with(
        field: &ProtocolVersion,
        serializer: &mut S,
    ) -> Result<Self::Resolver, S::Error> {
        RkyvSerialize::serialize(&field.as_u8(), serializer)
    }
}

impl<D: Fallible + ?Sized> DeserializeWith<u8, ProtocolVersion, D> for ProtocolVersionRkyv
where
    D::Error: Source,
{
    fn deserialize_with(field: &u8, _deserializer: &mut D) -> Result<ProtocolVersion, D::Error> {
        ProtocolVersion::from_u8(*field).ok_or_else(|| {
            Source::new(PoolStateError::Archive(format!(
                "invalid archived ProtocolVersion discriminant {field}"
            )))
        })
    }
}

/// Zero-`unsafe` `rkyv::with` adapter archiving [`SwapWireAbi`] as its compact `u8` discriminant.
#[derive(Debug)]
pub struct SwapWireAbiRkyv;

impl ArchiveWith<SwapWireAbi> for SwapWireAbiRkyv {
    type Archived = u8;
    type Resolver = ();

    fn resolve_with(field: &SwapWireAbi, resolver: Self::Resolver, out: Place<Self::Archived>) {
        field.as_u8().resolve(resolver, out);
    }
}

impl<S: Fallible + ?Sized> SerializeWith<SwapWireAbi, S> for SwapWireAbiRkyv {
    fn serialize_with(field: &SwapWireAbi, serializer: &mut S) -> Result<Self::Resolver, S::Error> {
        RkyvSerialize::serialize(&field.as_u8(), serializer)
    }
}

impl<D: Fallible + ?Sized> DeserializeWith<u8, SwapWireAbi, D> for SwapWireAbiRkyv
where
    D::Error: Source,
{
    fn deserialize_with(field: &u8, _deserializer: &mut D) -> Result<SwapWireAbi, D::Error> {
        SwapWireAbi::from_u8(*field).ok_or_else(|| {
            Source::new(PoolStateError::Archive(format!(
                "invalid archived SwapWireAbi discriminant {field}"
            )))
        })
    }
}

/// Compact 32-byte orthogonal venue metadata row (1:1 with `csr.pool_locator`).
///
/// Preserves exact protocol brand, release generation, calldata wire ABI, factory/vault anchor,
/// and gas model end-to-end into routing and execution lowering.
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub struct PoolVenueMeta {
    /// Exact originating protocol brand (e.g., `SushiSwapV2` vs. `UniswapV2`).
    #[rkyv(with = ProtocolIdRkyv)]
    pub protocol_id: ProtocolId,
    /// Protocol release / curve generation.
    #[rkyv(with = ProtocolVersionRkyv)]
    pub version: ProtocolVersion,
    /// Concrete on-chain swap calldata wire ABI family.
    #[rkyv(with = SwapWireAbiRkyv)]
    pub wire_abi: SwapWireAbi,
    /// Factory, vault, or singleton `PoolManager` anchor address for router resolution & grouping.
    pub venue_anchor: AddressBytes,
    /// Base cold swap execution gas units for one leg on this venue.
    pub base_gas_units: u32,
    /// Incremental gas units per crossed tick, bin, or step.
    pub per_step_gas_units: u16,
    /// Non-zero singleton vault/manager group ID (`0` = standalone pool; matching non-zero IDs
    /// receive flash-accounting warm gas discounts across multi-hop legs).
    pub singleton_group: u16,
}

impl ArchivedPoolVenueMeta {
    /// Decodes the archived [`ProtocolId`] byte discriminant.
    #[must_use]
    pub const fn protocol_id(&self) -> Option<ProtocolId> {
        ProtocolId::from_u8(self.protocol_id)
    }

    /// Decodes the archived [`ProtocolVersion`] byte discriminant.
    #[must_use]
    pub const fn version(&self) -> Option<ProtocolVersion> {
        ProtocolVersion::from_u8(self.version)
    }

    /// Decodes the archived [`SwapWireAbi`] byte discriminant.
    #[must_use]
    pub const fn wire_abi(&self) -> Option<SwapWireAbi> {
        SwapWireAbi::from_u8(self.wire_abi)
    }
}

/// Uniswap v4 hook safety classification (`SPEC-05 §4.10`).
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum HookPolicy {
    /// `hooks == address(0)` and static fee: exact analytic CLMM tick walk.
    Hookless,
    /// Verified allowlisted deterministic hook contract ID.
    AllowlistedDeterministic(u32),
    /// Bounded hook requiring local REVM simulation before selection.
    SimulationBounded,
    /// Unverified or arbitrary return-delta hook excluded from router bitmaps.
    Denied,
}

/// Concrete error enum for `hpm-pool-state` construction, persistence, and journal operations.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PoolStateError {
    /// Index, token count, or pool count exceeded `u32::MAX`.
    #[error("pool-state capacity exceeded u32::MAX")]
    CapacityExceeded,
    /// Invalid CSR construction input (e.g., out-of-bounds token ID or mismatched locator count).
    #[error("invalid CSR graph construction: {0}")]
    InvalidGraph(&'static str),
    /// Out-of-bounds row or pool ID referenced during delta rollback.
    #[error("invalid pool/row reference: {0}")]
    InvalidReference(String),
    /// `rkyv` serialization or validation failure.
    #[error("rkyv archive error: {0}")]
    Archive(String),
    /// Roaring bitmap serialization or deserialization failure.
    #[error("roaring bitmap I/O error: {0}")]
    BitmapIo(String),
    /// Filesystem I/O failure.
    #[error("filesystem I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Embedded `redb` ACID database failure.
    #[error("redb journal error: {0}")]
    Journal(String),
    /// Journal integrity violation (mismatched header/delta tuple, missing delta, or state mismatch).
    #[error("journal integrity violation: {0}")]
    JournalIntegrity(String),
    /// Block parent hash did not match local journal tip (chain reorg detected!).
    #[error(
        "reorg detected at block {block_number}: expected parent {expected_parent}, observed {observed_parent}"
    )]
    ParentHashMismatch {
        /// Incoming block number.
        block_number: u64,
        /// Tip block hash expected as parent.
        expected_parent: B256Bytes,
        /// Observed incoming parent hash.
        observed_parent: B256Bytes,
    },
    /// Underlying domain validation error.
    #[error("domain error: {0}")]
    Domain(#[from] hpm_domain::DomainError),
    /// A table records fee caps for some of its pools but not all ([`crate::soa::FeeCaps`]).
    #[error("{} records {caps} fee caps for {pools} pools", .kind.slug())]
    FeeCapColumnLength {
        /// The table's pool kind.
        kind: PoolKindTag,
        /// Rows of the fee-cap column.
        caps: usize,
        /// Rows of the fee column.
        pools: usize,
    },
    /// A row's fee cap is below the fee its pool charges at the snapshot's block.
    #[error(
        "{} row {row}: fee cap {fee_cap_ppm} ppm is below the pinned fee {fee_ppm} ppm",
        .kind.slug()
    )]
    FeeCapBelowFee {
        /// The table's pool kind.
        kind: PoolKindTag,
        /// The row.
        row: usize,
        /// The row's fee cap.
        fee_cap_ppm: u32,
        /// The row's pinned fee.
        fee_ppm: u32,
    },
    /// A row's fee cap is 100 % or more ([`crate::soa::PPM_DENOMINATOR`]).
    #[error(
        "{} row {row}: fee cap {fee_cap_ppm} ppm is not below {} ppm",
        .kind.slug(),
        crate::soa::PPM_DENOMINATOR
    )]
    FeeCapOutOfRange {
        /// The table's pool kind.
        kind: PoolKindTag,
        /// The row.
        row: usize,
        /// The row's fee cap.
        fee_cap_ppm: u32,
    },
}

#[cfg(test)]
mod tests {
    use core::mem::size_of;

    use alloy_primitives::{Address, I256};
    use hpm_domain::{ProtocolId, ProtocolVersion, SwapWireAbi};

    use super::{AddressBytes, I256Bytes, PoolKindTag, PoolVenueMeta};

    #[test]
    fn slug_round_trips_every_pool_kind() {
        for kind in PoolKindTag::ALL {
            assert_eq!(
                PoolKindTag::from_slug(kind.slug()),
                Some(kind),
                "slug {} must parse back to {kind:?}",
                kind.slug()
            );
        }
    }

    #[test]
    fn slugs_are_distinct_snake_case_and_match_the_documented_forms() {
        let slugs = PoolKindTag::ALL.map(PoolKindTag::slug);
        assert_eq!(
            slugs,
            [
                "uni_v2",
                "aero_v2",
                "uni_v3",
                "aero_cl",
                "uni_v4",
                "curve_ng",
                "balancer",
                "pendle",
                "erc4626",
                "curve_crypto",
                "gyro_eclp",
                "discrete_bin",
                "proactive_pmm",
                "shifted_cp",
            ],
            "slugs are the provider-facing contract (design §2.2) and must not drift"
        );
        let unique: std::collections::BTreeSet<&str> = slugs.iter().copied().collect();
        assert_eq!(unique.len(), PoolKindTag::COUNT, "slugs must be distinct");
        assert!(
            slugs.iter().all(|slug| slug
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')),
            "slugs are lowercase snake case"
        );
    }

    #[test]
    fn pool_kind_indices_and_mask_bits_are_dense_and_fit_u16() {
        let mut combined = 0u16;
        for (i, kind) in PoolKindTag::ALL.into_iter().enumerate() {
            assert_eq!(kind.index(), i);
            let bit = kind.mask_bit();
            assert_eq!(bit.count_ones(), 1);
            assert_eq!(combined & bit, 0, "duplicate mask bit for {kind:?}");
            combined |= bit;
        }
        assert_eq!(
            combined.count_ones(),
            u32::try_from(PoolKindTag::COUNT).unwrap()
        );
    }

    #[test]
    fn unknown_slug_is_refused() {
        for text in [
            "", "aero", "AERO_CL", "Aero_Cl", "aero-cl", " aero_cl", "aero_cl ", "AeroCl",
            "uni_v5", "erc_4626", "pool", "uni_v3\0",
        ] {
            assert_eq!(
                PoolKindTag::from_slug(text),
                None,
                "{text:?} is not a pool-kind slug"
            );
        }
    }

    #[test]
    fn pool_venue_meta_is_compact_32_bytes_and_rkyv_round_trips() {
        assert_eq!(
            size_of::<PoolVenueMeta>(),
            32,
            "PoolVenueMeta must remain compact 32B"
        );
        let meta = PoolVenueMeta {
            protocol_id: ProtocolId::TraderJoeLb,
            version: ProtocolVersion::V2_2,
            wire_abi: SwapWireAbi::LiquidityBook,
            venue_anchor: AddressBytes::from(Address::repeat_byte(0xAB)),
            base_gas_units: 125_000,
            per_step_gas_units: 18_500,
            singleton_group: 7,
        };
        let bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&meta).unwrap();
        let archived =
            rkyv::access::<super::ArchivedPoolVenueMeta, rkyv::rancor::Error>(bytes.as_slice())
                .unwrap();
        assert_eq!(archived.protocol_id(), Some(ProtocolId::TraderJoeLb));
        assert_eq!(archived.version(), Some(ProtocolVersion::V2_2));
        assert_eq!(archived.wire_abi(), Some(SwapWireAbi::LiquidityBook));
        let restored: PoolVenueMeta =
            rkyv::deserialize::<PoolVenueMeta, rkyv::rancor::Error>(archived).unwrap();
        assert_eq!(restored, meta);
    }

    #[test]
    fn i256_bytes_preserves_signed_extremes() {
        for val in [
            I256::ZERO,
            I256::ONE,
            I256::MINUS_ONE,
            I256::MIN,
            I256::MAX,
            I256::try_from(-1_000_000_000_000_000_000_i128).unwrap(),
        ] {
            assert_eq!(I256Bytes::from(val).to_i256(), val);
        }
    }
}
