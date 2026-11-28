//! Dense integer pool/token handles, aligned POD wrappers for `rkyv` zero-copy snapshots,
//! bitflags (zero struct bools), and [`PoolStateError`].

#![expect(
    clippy::exhaustive_enums,
    reason = "closed pool-state ontologies and rkyv Archive-generated mirror enums"
)]

use alloy_primitives::{Address, B256, U256};
use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};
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
    /// Uniswap v2 / Sushi v2 constant product (`x*y=k`).
    UniV2 = 0,
    /// Aerodrome / Velodrome v2 volatile & stable AMM.
    AeroV2 = 1,
    /// Uniswap v3 / Pancake v3 CLMM.
    UniV3 = 2,
    /// Aerodrome / Velodrome Slipstream CLMM.
    AeroCl = 3,
    /// Uniswap v4 singleton `PoolManager` + hooks.
    UniV4 = 4,
    /// Curve StableSwap-NG / `CryptoSwap`.
    CurveNg = 5,
    /// Balancer v2 / v3 weighted & stable pools.
    Balancer = 6,
    /// Pendle v3/v4 logit AMM market.
    Pendle = 7,
    /// ERC-4626 / LST directed conversion edge.
    Erc4626 = 8,
}

impl PoolKindTag {
    /// Total number of protocol `SoA` partitions.
    pub const COUNT: usize = 9;

    /// Converts tag into its zero-based array index (`0..9`).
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
    ];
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
}
