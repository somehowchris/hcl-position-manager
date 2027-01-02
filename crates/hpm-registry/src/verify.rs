//! Live bytecode verification, 6-kind proxy resolution, native-precompile code identity (Base B20
//! tokens), CREATE2 `SELFDESTRUCT` scanner (`E3033`), and EIP-7702 delegated EOA detector
//! (`E3034`).

use std::cell::RefCell;

use alloy_primitives::{Address, B256, KECCAK256_EMPTY, b256, keccak256};
use hpm_domain::{DiagCode, MetamorphicPolicy};
use serde::{Deserialize, Serialize};

use crate::registry::RegistryError;

/// Canonical 3-byte EIP-7702 delegation designator prefix (`0xef0100`).
pub const EIP7702_DESIGNATOR_PREFIX: [u8; 3] = [0xef, 0x01, 0x00];

/// Returns `true` iff `hash` is either `B256::ZERO` or `keccak256("")` (empty account codehash).
#[must_use]
pub fn is_empty_or_zero_codehash(hash: B256) -> bool {
    hash.is_zero() || hash == KECCAK256_EMPTY
}

/// Builds the canonical 23-byte EIP-7702 delegation designator (`0xef0100 || delegate`).
#[must_use]
pub fn eip7702_designator_bytes(delegate: Address) -> [u8; 23] {
    let mut out = [0u8; 23];
    out[0] = EIP7702_DESIGNATOR_PREFIX[0];
    out[1] = EIP7702_DESIGNATOR_PREFIX[1];
    out[2] = EIP7702_DESIGNATOR_PREFIX[2];
    let addr_bytes = delegate.into_array();
    let mut i: usize = 0;
    while i < 20 {
        if let Some(dst) = out.get_mut(i.saturating_add(3))
            && let Some(&src) = addr_bytes.get(i)
        {
            *dst = src;
        }
        i = i.saturating_add(1);
    }
    out
}

/// Computes `keccak256(0xef0100 || delegate)` for pinning an EIP-7702 designator (`FC-02`).
#[must_use]
pub fn eip7702_designator_codehash(delegate: Address) -> B256 {
    keccak256(eip7702_designator_bytes(delegate))
}

/// Verifies that `runtime_bytecode` is the exact 23-byte EIP-7702 designator
/// (`0xef0100 || expected_delegate`) for a non-zero `expected_delegate` and returns its
/// `keccak256` hash.
///
/// # Errors
///
/// Returns [`RegistryError::VerificationFailed`] with [`DiagCode::E3034`] if `expected_delegate`
/// is zero, `runtime_bytecode` is not a valid 23-byte EIP-7702 designator, or the embedded
/// delegate address differs from `expected_delegate`.
pub fn verify_eip7702_designator_bytes(
    address: Address,
    runtime_bytecode: &[u8],
    expected_delegate: Address,
) -> Result<B256, RegistryError> {
    if expected_delegate.is_zero() {
        return Err(RegistryError::VerificationFailed {
            code: DiagCode::E3034,
            address,
            detail: "expected EIP-7702 delegate address must be non-zero".to_owned(),
        });
    }
    let expected_bytes = eip7702_designator_bytes(expected_delegate);
    if runtime_bytecode != expected_bytes.as_slice() {
        return Err(RegistryError::VerificationFailed {
            code: DiagCode::E3034,
            address,
            detail: format!(
                "EIP-7702 designator bytes mismatch for expected delegate {expected_delegate}"
            ),
        });
    }
    Ok(keccak256(runtime_bytecode))
}

/// EIP-1967 implementation storage slot: `bytes32(uint256(keccak256('eip1967.proxy.implementation')) - 1)`.
pub const EIP1967_IMPLEMENTATION_SLOT: B256 =
    b256!("360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc");

/// EIP-1967 beacon storage slot: `bytes32(uint256(keccak256('eip1967.proxy.beacon')) - 1)`.
pub const EIP1967_BEACON_SLOT: B256 =
    b256!("a3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50");

/// Compound/Moonwell `Unitroller` storage slot 2 (`comptrollerImplementation`).
pub const COMPOUND_UNITROLLER_IMPL_SLOT: B256 =
    b256!("0000000000000000000000000000000000000000000000000000000000000002");

/// 4-byte selector for `implementation()` (`0x5c60da1b`).
pub const IMPLEMENTATION_SELECTOR: [u8; 4] = [0x5c, 0x60, 0xda, 0x1b];

/// 4-byte selector for `comptrollerImplementation()` (`0xbb82aa5e`).
pub const COMPTROLLER_IMPL_SELECTOR: [u8; 4] = [0xbb, 0x82, 0xaa, 0x5e];

/// 4-byte selector for EIP-2535 `facetAddress(bytes4)` (`0xcdffacc6`).
pub const FACET_ADDRESS_SELECTOR: [u8; 4] = [0xcd, 0xff, 0xac, 0xc6];

/// The whole runtime code of a native precompile account: the one byte `0xef`, which EIP-3541
/// forbids any deployment from writing, so only the node sets it (design Appendix A.2).
pub const NATIVE_PRECOMPILE_CODE: [u8; 1] = [0xef];

/// `keccak256(0xef)`, the codehash of every native precompile account (design Appendix A.2).
pub const NATIVE_PRECOMPILE_CODEHASH: B256 =
    b256!("309b8896ee4c1ff7ec1966155373dee42663b6b40c3fedc70ba501684848d2a3");

/// Closed enum matching all proxy kinds present in `contracts/manifest.toml`.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed ontology covering all 6 live proxy architectures, non-proxy code and native precompiles"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ProxyKind {
    /// Direct non-proxy deployment.
    None,
    /// EIP-1967 transparent / UUPS proxy.
    Eip1967,
    /// EIP-1967 beacon proxy.
    Eip1967Beacon,
    /// EIP-1167 minimal clone proxy.
    Eip1167Clone,
    /// EIP-2535 Diamond proxy (e.g., Pendle Router v4).
    Eip2535Diamond,
    /// Compound/Moonwell `Unitroller`.
    CompoundUnitroller,
    /// Compound/Moonwell `MErc20Delegator`.
    CompoundMTokenDelegator,
    /// An account the node runs natively (a Base B20 token): its code is exactly
    /// [`NATIVE_PRECOMPILE_CODE`] and its address belongs to a [`PrecompileClass`]. There is no
    /// implementation to pin; what it runs changes only with a network upgrade (design §5.9).
    NativePrecompile,
}

/// Which addresses the node runs as one kind of native precompile (design §5.9 "Code identity").
#[expect(
    clippy::exhaustive_enums,
    reason = "Base's B20 tokens are the only native precompile class this change pins"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrecompileClass {
    /// A Base B20 token: the address is `0xb2`, nine zero bytes, then a variant byte the node
    /// dispatches to a token precompile (`0x00` asset, `0x01` stablecoin), exactly the addresses
    /// `B20Variant::from_address` accepts in `base/base@990694f`
    /// (`crates/common/precompiles/src/b20_factory/variant.rs`, the rev `base-common-evm` pins).
    /// An address with an unknown variant byte holds the structural prefix but runs no
    /// precompile, so it is not of this class.
    B20,
}

impl PrecompileClass {
    /// The class whose precompile the node runs at `address`, if any.
    #[must_use]
    pub const fn of_address(address: Address) -> Option<Self> {
        if is_b20_token_address(address) {
            Some(Self::B20)
        } else {
            None
        }
    }

    /// Whether the node runs `address` as a precompile of this class.
    #[must_use]
    pub const fn contains(self, address: Address) -> bool {
        match self {
            Self::B20 => is_b20_token_address(address),
        }
    }
}

/// `0xb2`, nine zero bytes, then the asset (`0x00`) or stablecoin (`0x01`) variant byte.
const fn is_b20_token_address(address: Address) -> bool {
    matches!(
        address.0.0,
        [0xb2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00 | 0x01, ..]
    )
}

/// Pinned EIP-2535 Diamond selector -> `(facet_address, facet_codehash)` commitment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DiamondFacetPin {
    /// Invoked 4-byte function selector.
    pub selector: [u8; 4],
    /// Expected facet contract address returned by `facetAddress(bytes4)`.
    pub expected_facet_address: Address,
    /// Expected `keccak256` runtime bytecode hash at `expected_facet_address`.
    pub expected_facet_codehash: B256,
}

/// Closed verification mode covering all 6 live proxy kinds, direct bytecode, EIP-7702 EOAs and
/// native precompile accounts.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed proxy verification ontology aligned 1:1 with SPEC-01 and SPEC-05"
)]
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "proxy_kind", rename_all = "snake_case")]
pub enum ProxyVerificationMode {
    /// Non-proxy contract: verify `keccak256(runtime_bytecode)` directly.
    None,
    /// EIP-1967 implementation slot verification.
    Eip1967 {
        /// Pinned runtime codehash of the implementation contract.
        expected_impl_codehash: B256,
    },
    /// EIP-1967 beacon -> `implementation()` verification.
    Eip1967Beacon {
        /// Pinned runtime codehash of the beacon's active implementation.
        expected_impl_codehash: B256,
    },
    /// EIP-1167 minimal clone target extraction & verification.
    Eip1167Clone {
        /// Pinned runtime codehash of the clone target.
        expected_impl_codehash: B256,
    },
    /// EIP-2535 Diamond per-selector facet resolution & verification.
    Eip2535Diamond {
        /// Pinned `(selector, facet_address, facet_codehash)` commitments for every invoked selector.
        selector_facets: Vec<DiamondFacetPin>,
    },
    /// Compound/Moonwell `MErc20Delegator` (`implementation()`).
    CompoundMTokenDelegator {
        /// Pinned runtime codehash of the delegate implementation.
        expected_impl_codehash: B256,
    },
    /// Compound/Moonwell `Unitroller` (`comptrollerImplementation()` + slot 2 cross-check).
    CompoundUnitroller {
        /// Pinned runtime codehash of the Comptroller implementation.
        expected_impl_codehash: B256,
    },
    /// Explicitly declared EIP-7702 delegated EOA (`0xef0100 || 20-byte delegate`).
    Eip7702DelegatedEoa {
        /// Pinned runtime codehash of the authorized delegate contract.
        expected_delegate_codehash: B256,
    },
    /// Native precompile account (design §5.9 "Code identity"): the code is exactly
    /// [`NATIVE_PRECOMPILE_CODE`] and the address belongs to `class`.
    NativePrecompile {
        /// The class the address must belong to.
        class: PrecompileClass,
    },
}

impl ProxyVerificationMode {
    /// The native-precompile mode for `address`, if the node runs a precompile there.
    #[must_use]
    pub const fn native_precompile_at(address: Address) -> Option<Self> {
        match PrecompileClass::of_address(address) {
            Some(class) => Some(Self::NativePrecompile { class }),
            None => None,
        }
    }
}

/// Policy governing how upgraded mutable proxy implementations are handled.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed mutable-proxy policy switch"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MutableProxyPolicy {
    /// Default fail-closed: halt with `E3032` on any implementation codehash drift.
    PinImplementationStrict,
    /// Explicit per-contract opt-in: still records drift and requires fresh REVM sim + re-approval.
    AllowUpgradedWithReapproval,
}

/// Observed Diamond facet returned by live eRPC `facetAddress(selector)` + `eth_getCode`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedDiamondFacet {
    /// Queried 4-byte selector.
    pub selector: [u8; 4],
    /// Live facet address returned onchain.
    pub facet_address: Address,
    /// Live runtime bytecode fetched from `facet_address`.
    pub facet_runtime_bytecode: Vec<u8>,
}

/// Live RPC-observed bytecode and proxy implementation data passed into [`verify_live_contract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveContractObservation<'a> {
    /// Target contract address.
    pub address: Address,
    /// Expected runtime bytecode hash of `address` (from manifest or HCL `ContractSource`).
    pub expected_codehash: B256,
    /// Live runtime bytecode returned by pinned `eth_getCode(address)`.
    pub runtime_bytecode: &'a [u8],
    /// Live resolved implementation address (for EIP-1967 / Beacon / Unitroller / `MToken` / EIP-7702).
    pub observed_implementation: Option<Address>,
    /// Live runtime bytecode of the resolved implementation (for single-implementation proxies).
    pub implementation_runtime_bytecode: Option<&'a [u8]>,
    /// Optional Unitroller slot-2 cross-check address (must match `observed_implementation`).
    pub unitroller_slot2_address: Option<Address>,
    /// Live observed Diamond facets (for `ProxyVerificationMode::Eip2535Diamond`).
    pub diamond_facets: &'a [ObservedDiamondFacet],
}

/// Verified cryptographic receipt produced after all bytecode & proxy checks succeed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveVerificationReceipt {
    /// Target contract address.
    pub address: Address,
    /// Verified runtime codehash at `address` (for EIP-7702, `keccak256(0xef0100 || delegate)`).
    pub verified_codehash: B256,
    /// Verified implementation address (if proxy or EIP-7702 delegate).
    pub verified_implementation: Option<Address>,
    /// Verified implementation codehash (if single-implementation proxy or EIP-7702 delegate).
    pub verified_impl_codehash: Option<B256>,
    /// Verified EIP-2535 Diamond selector -> `(facet_address, facet_codehash)` entries.
    pub verified_facets: Vec<DiamondFacetPin>,
    /// Whether proxy implementation drifted under `AllowUpgradedWithReapproval` (requires re-sim!).
    pub requires_reapproval: bool,
}

/// Extracts the 20-byte clone implementation address from EIP-1167 minimal proxy runtime bytecode.
///
/// Matches canonical 45-byte EIP-1167 bytecode:
/// `363d3d373d3d3d363d73 <20-byte-target> 5af43d82803e903d91602b57fd5bf3`.
#[must_use]
pub fn extract_eip1167_clone_target(runtime_bytecode: &[u8]) -> Option<Address> {
    const PREFIX: [u8; 10] = [0x36, 0x3d, 0x3d, 0x37, 0x3d, 0x3d, 0x3d, 0x36, 0x3d, 0x73];
    const SUFFIX: [u8; 15] = [
        0x5a, 0xf4, 0x3d, 0x82, 0x80, 0x3e, 0x90, 0x3d, 0x91, 0x60, 0x2b, 0x57, 0xfd, 0x5b, 0xf3,
    ];
    if runtime_bytecode.len() != 45 {
        return None;
    }
    if runtime_bytecode.get(0..10) != Some(PREFIX.as_slice()) {
        return None;
    }
    if runtime_bytecode.get(30..45) != Some(SUFFIX.as_slice()) {
        return None;
    }
    let addr_bytes = runtime_bytecode.get(10..30)?;
    Some(Address::from_slice(addr_bytes))
}

/// Extracts the 20-byte delegate address from an EIP-7702 delegated EOA designator
/// (`0xef0100 || 20-byte-delegate`, exact length 23 bytes).
#[must_use]
pub fn extract_eip7702_delegate(runtime_bytecode: &[u8]) -> Option<Address> {
    const EIP7702_PREFIX: [u8; 3] = [0xef, 0x01, 0x00];
    if runtime_bytecode.len() != 23 {
        return None;
    }
    if runtime_bytecode.get(0..3) != Some(EIP7702_PREFIX.as_slice()) {
        return None;
    }
    let addr_bytes = runtime_bytecode.get(3..23)?;
    Some(Address::from_slice(addr_bytes))
}

const SELFDESTRUCT_CACHE_SETS: usize = 1024;
const SELFDESTRUCT_CACHE_WAYS: usize = 4;
const DIAMOND_INLINE_CAP: usize = 8;

#[inline]
const fn mix64(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[inline]
fn slot_from_hash(hash: u64, mask: usize) -> usize {
    let mask_u64 = u64::try_from(mask).unwrap_or(u64::MAX);
    usize::try_from(hash & mask_u64).unwrap_or(0)
}

#[inline]
const fn hash_b256(hash: B256) -> u64 {
    let (chunks, _) = hash.as_slice().as_chunks::<8>();
    if let [c0, c1, c2, c3] = chunks {
        let w0 = u64::from_le_bytes(*c0);
        let w1 = u64::from_le_bytes(*c1);
        let w2 = u64::from_le_bytes(*c2);
        let w3 = u64::from_le_bytes(*c3);
        mix64(w0 ^ w1.rotate_left(13) ^ w2.rotate_left(29) ^ w3.rotate_left(47))
    } else {
        0
    }
}

#[inline]
fn selfdestruct_cache_set_index(code_hash: B256) -> usize {
    let (chunks, _) = code_hash.as_slice().as_chunks::<8>();
    if let [c0, c1, c2, c3] = chunks {
        let w0 = u64::from_le_bytes(*c0);
        let w1 = u64::from_le_bytes(*c1);
        let w2 = u64::from_le_bytes(*c2);
        let w3 = u64::from_le_bytes(*c3);
        let mixed = (w0 ^ w1.rotate_left(11) ^ w2.rotate_left(23) ^ w3.rotate_left(37))
            .wrapping_mul(0x9e37_79b9_7f4a_7c15);
        usize::try_from(mixed >> 54).unwrap_or(0)
    } else {
        0
    }
}

#[inline]
const fn hash_address(addr: Address) -> u64 {
    let [
        b0,
        b1,
        b2,
        b3,
        b4,
        b5,
        b6,
        b7,
        b8,
        b9,
        b10,
        b11,
        b12,
        b13,
        b14,
        b15,
        b16,
        b17,
        b18,
        b19,
    ] = addr.0.0;
    let w0 = u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]);
    let w1 = u64::from_le_bytes([b8, b9, b10, b11, b12, b13, b14, b15]);
    let w2 = u64::from_le_bytes([b16, b17, b18, b19, 0, 0, 0, 0]);
    mix64(w0 ^ w1.rotate_left(17) ^ w2.rotate_left(37))
}

#[inline]
const fn hash_selector(selector: [u8; 4]) -> u64 {
    let mut h = u32::from_le_bytes(selector);
    h ^= h >> 16;
    h = h.wrapping_mul(0x7feb_352d);
    h ^= h >> 15;
    h = h.wrapping_mul(0x846c_a68b);
    h ^= h >> 16;
    let [b0, b1, b2, b3] = h.to_le_bytes();
    u64::from_le_bytes([b0, b1, b2, b3, 0, 0, 0, 0])
}

#[inline]
fn same_bytecode(a: &[u8], b: &[u8]) -> bool {
    (a.len() == b.len() && core::ptr::eq(a.as_ptr(), b.as_ptr())) || a == b
}

#[derive(Clone, Copy)]
enum SelfDestructCacheState {
    Empty,
    Clean,
    HasSelfDestruct,
}

#[derive(Clone, Copy)]
struct SelfDestructCacheEntry {
    hash: B256,
    state: SelfDestructCacheState,
}

impl SelfDestructCacheEntry {
    const EMPTY: Self = Self {
        hash: B256::ZERO,
        state: SelfDestructCacheState::Empty,
    };
}

#[derive(Clone, Copy)]
struct SelfDestructCacheSet {
    ways: [SelfDestructCacheEntry; SELFDESTRUCT_CACHE_WAYS],
    next_victim: u8,
}

impl SelfDestructCacheSet {
    const EMPTY: Self = Self {
        ways: [SelfDestructCacheEntry::EMPTY; SELFDESTRUCT_CACHE_WAYS],
        next_victim: 0,
    };

    #[inline]
    fn lookup(&self, code_hash: B256) -> Option<bool> {
        for entry in &self.ways {
            if entry.hash == code_hash {
                return match entry.state {
                    SelfDestructCacheState::Empty => None,
                    SelfDestructCacheState::Clean => Some(false),
                    SelfDestructCacheState::HasSelfDestruct => Some(true),
                };
            }
        }
        None
    }

    #[inline]
    fn insert(&mut self, code_hash: B256, state: SelfDestructCacheState) {
        let mut empty_slot: Option<usize> = None;
        for (idx, entry) in self.ways.iter_mut().enumerate() {
            if !matches!(entry.state, SelfDestructCacheState::Empty) && entry.hash == code_hash {
                entry.state = state;
                return;
            }
            if empty_slot.is_none() && matches!(entry.state, SelfDestructCacheState::Empty) {
                empty_slot = Some(idx);
            }
        }
        let target_idx = empty_slot.unwrap_or_else(|| {
            let victim = usize::from(self.next_victim & 0x03);
            self.next_victim = self.next_victim.wrapping_add(1) & 0x03;
            victim
        });
        if let Some(entry) = self.ways.get_mut(target_idx) {
            *entry = SelfDestructCacheEntry {
                hash: code_hash,
                state,
            };
        }
    }
}

thread_local! {
    static SELFDESTRUCT_CACHE: RefCell<Option<Box<[SelfDestructCacheSet]>>> =
        const { RefCell::new(None) };
}

const SWAR_ONES: u128 = 0x0101_0101_0101_0101_0101_0101_0101_0101;
const SWAR_HIGHS: u128 = 0x8080_8080_8080_8080_8080_8080_8080_8080;
const SWAR_PUSH_MASK: u128 = 0xE0E0_E0E0_E0E0_E0E0_E0E0_E0E0_E0E0_E0E0;
const SWAR_PUSH_VAL: u128 = 0x6060_6060_6060_6060_6060_6060_6060_6060;

#[inline]
const fn ff_mask_16_arr(arr: &[u8; 16]) -> u128 {
    let x = u128::from_le_bytes(*arr);
    (!x).wrapping_sub(SWAR_ONES) & x & SWAR_HIGHS
}

/// Returns a bitmask with bit `8*i + 7` set iff `arr[i]` is a `PUSH1..PUSH32` (`0x60..=0x7F`).
/// Exact across all 16 lanes simultaneously: every non-zero lane of `masked` is a multiple of
/// `0x20` (`>= 2`), so cross-lane subtraction borrows never create false positives or negatives.
#[inline]
const fn push_mask_16_arr(arr: &[u8; 16]) -> u128 {
    let x = u128::from_le_bytes(*arr);
    let masked = (x & SWAR_PUSH_MASK) ^ SWAR_PUSH_VAL;
    masked.wrapping_sub(SWAR_ONES) & !masked & SWAR_HIGHS
}

#[inline]
fn ff_mask_16(chunk: &[u8]) -> u128 {
    <[u8; 16]>::try_from(chunk).map_or(0, |arr| ff_mask_16_arr(&arr))
}

#[inline]
const fn is_cbor_terminator(opcode: u8) -> bool {
    matches!(opcode, 0x00 | 0x56 | 0xf3 | 0xfd | 0xfe)
}

#[inline]
fn opcode_step(opcode: u8) -> usize {
    if (0x60..=0x7F).contains(&opcode) {
        usize::from(opcode.wrapping_sub(0x60)).saturating_add(2)
    } else {
        1
    }
}

#[inline]
fn opcode_step_u32(opcode: u8) -> u32 {
    if (0x60..=0x7F).contains(&opcode) {
        u32::from(opcode.wrapping_sub(0x60)).saturating_add(2)
    } else {
        1
    }
}

/// Forward-scans `bytes` for the lowest index containing `0xFF` using 4× unrolled 16-byte SWAR
/// (64 bytes/iter) with zero `unsafe`, zero raw `as` casts, and zero unchecked indexing.
#[inline]
fn find_first_ff(bytes: &[u8]) -> Option<usize> {
    let (chunks64, rem64) = bytes.as_chunks::<64>();
    let mut base = 0usize;
    for blk in chunks64 {
        let (lanes, _) = blk.as_chunks::<16>();
        if let [c0, c1, c2, c3] = lanes
            && (ff_mask_16_arr(c0) | ff_mask_16_arr(c1) | ff_mask_16_arr(c2) | ff_mask_16_arr(c3))
                != 0
        {
            for (i, &b) in blk.iter().enumerate() {
                if b == 0xFF {
                    return Some(base.saturating_add(i));
                }
            }
        }
        base = base.saturating_add(64);
    }
    let (chunks16, rem16) = rem64.as_chunks::<16>();
    for chunk in chunks16 {
        let m = ff_mask_16_arr(chunk);
        if m != 0
            && let Ok(byte_off) = usize::try_from(m.trailing_zeros() >> 3)
        {
            return Some(base.saturating_add(byte_off));
        }
        base = base.saturating_add(16);
    }
    for (i, &b) in rem16.iter().enumerate() {
        if b == 0xFF {
            return Some(base.saturating_add(i));
        }
    }
    None
}

/// Reverse-scans `bytes` for the highest index containing `0xFF` using 4× unrolled 16-byte SWAR
/// (64 bytes/iter) with zero `unsafe`, zero raw `as` casts, and zero unchecked indexing.
#[inline]
fn find_last_ff(bytes: &[u8]) -> Option<usize> {
    let chunks64 = bytes.rchunks_exact(64);
    let rem64 = chunks64.remainder();
    let mut base = bytes.len();
    for blk in chunks64 {
        base = base.saturating_sub(64);
        if let (Some(c0), Some(c1), Some(c2), Some(c3)) = (
            blk.get(0..16),
            blk.get(16..32),
            blk.get(32..48),
            blk.get(48..64),
        ) && (ff_mask_16(c3) | ff_mask_16(c2) | ff_mask_16(c1) | ff_mask_16(c0)) != 0
        {
            for (i, &b) in blk.iter().enumerate().rev() {
                if b == 0xFF {
                    return Some(base.saturating_add(i));
                }
            }
        }
    }
    let chunks16 = rem64.rchunks_exact(16);
    let rem16 = chunks16.remainder();
    base = rem64.len();
    for chunk in chunks16 {
        base = base.saturating_sub(16);
        if ff_mask_16(chunk) != 0 {
            for (i, &b) in chunk.iter().enumerate().rev() {
                if b == 0xFF {
                    return Some(base.saturating_add(i));
                }
            }
        }
    }
    for (i, &b) in rem16.iter().enumerate().rev() {
        if b == 0xFF {
            return Some(i);
        }
    }
    None
}

/// Outcome of local `u64`-bitmask opcode-boundary synchronization for `target`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConvergeOutcome {
    /// Proven that `target` is an exact opcode boundary reachable from `pc = 0`.
    Hit,
    /// Proven that `target` is NOT an opcode boundary (lies strictly inside a PUSH immediate),
    /// and no opcode boundary exists in `[target, next_min)`.
    Skipped(usize),
    /// Proven that `target` is NOT an opcode boundary AND `next_pc` is the exact next opcode
    /// boundary reachable from `pc = 0` (`next_pc > target`).
    SkippedSingleton(usize),
    /// Window did not uniquely resolve `target` within `step_budget`; caller may widen or
    /// fall back to linear scan.
    Ambiguous,
}

#[inline]
fn seed_lookback_16(arr: &[u8; 16], base_back: usize, mask: &mut u64) {
    let mut pm = push_mask_16_arr(arr);
    while pm != 0 {
        let tz = pm.trailing_zeros();
        pm &= pm.wrapping_sub(1);
        if let Ok(idx) = usize::try_from(tz >> 3)
            && let Some(&b) = arr.get(idx)
        {
            let back = base_back.saturating_sub(idx);
            let step = usize::from(b.wrapping_sub(0x60)).saturating_add(2);
            if step > back
                && let Ok(shift) = u32::try_from(step.saturating_sub(back))
            {
                *mask |= 1u64.wrapping_shl(shift);
            }
        }
    }
}

/// Proves whether `target` (`< code.len()`) is an opcode boundary reachable from `pc = 0` by
/// tracking an exact superset bitmask of all opcode landings at or after `target - window`.
///
/// Because max `PUSH32` step is 33, every valid parse from `0` lands at `start` or at
/// `start + (step - back) <= start + 32` for some `PUSH` byte at `start - back` (`1 <= back <= 32`).
/// Advancing the lowest active bit `base < target` by `opcode_step(code[base]) <= 33` keeps the
/// maximum active bit `<= 33` (`< 64`) at all times; on real EVM code all hypotheses merge to a
/// single boundary (`mask == 1`) within ~10–30 opcodes.
fn converge_target(
    code: &[u8],
    target: usize,
    window: usize,
    steps_used: &mut usize,
    step_budget: usize,
) -> ConvergeOutcome {
    let start = target.saturating_sub(window);
    let mut mask: u64 = 1;
    if start >= 32
        && let Some(lb) = code.get(start.saturating_sub(32)..start)
        && let ([lo16, hi16], _) = lb.as_chunks::<16>()
    {
        seed_lookback_16(lo16, 32, &mut mask);
        seed_lookback_16(hi16, 16, &mut mask);
    } else if start > 0 {
        for back in 1..=start {
            if let Some(&b) = code.get(start.saturating_sub(back))
                && (0x60..=0x7F).contains(&b)
            {
                let step = usize::from(b.wrapping_sub(0x60)).saturating_add(2);
                if step > back
                    && let Ok(shift) = u32::try_from(step.saturating_sub(back))
                {
                    mask |= 1u64.wrapping_shl(shift);
                }
            }
        }
    }

    let mut base = start;
    loop {
        let tz_u32 = mask.trailing_zeros();
        let Ok(tz) = usize::try_from(tz_u32) else {
            return ConvergeOutcome::Ambiguous;
        };
        base = base.saturating_add(tz);
        mask = mask.wrapping_shr(tz_u32);

        if base > target {
            return if mask == 1 {
                ConvergeOutcome::SkippedSingleton(base)
            } else {
                ConvergeOutcome::Skipped(base)
            };
        }
        if base == target {
            return if mask == 1 {
                ConvergeOutcome::Hit
            } else {
                ConvergeOutcome::Ambiguous
            };
        }
        if mask == 1 {
            let mut pc = base;
            while pc < target {
                let Some(&op) = code.get(pc) else {
                    return ConvergeOutcome::Ambiguous;
                };
                pc = pc.saturating_add(opcode_step(op));
            }
            return if pc == target {
                ConvergeOutcome::Hit
            } else {
                ConvergeOutcome::SkippedSingleton(pc)
            };
        }
        if *steps_used >= step_budget {
            return ConvergeOutcome::Ambiguous;
        }
        *steps_used = steps_used.saturating_add(1);
        let Some(&op) = code.get(base) else {
            return ConvergeOutcome::Ambiguous;
        };
        let step = opcode_step_u32(op);
        mask = (mask ^ 1) | 1u64.wrapping_shl(step);
    }
}

/// Scans `slice` starting at `pc` using 1-cycle arithmetic PUSH decoding (avoids L1 LUT load
/// latency on the serial `pc` dependency chain).
/// Returns `None` immediately upon encountering executable `0xFF`, or `Some((next_pc, prev_pc))`
/// when `pc` advances past `slice.len()`.
#[inline]
fn scan_opcode_slice(slice: &[u8], mut pc: usize) -> Option<(usize, usize)> {
    let mut prev_pc = 0usize;
    while let Some(&opcode) = slice.get(pc) {
        if opcode == 0xFF {
            return None;
        }
        prev_pc = pc;
        pc = pc.saturating_add(opcode_step(opcode));
    }
    Some((pc, prev_pc))
}

/// Bounded linear fallback for `scan_slice_for_ff` starting at a proven opcode boundary
/// `start_pc <= target`.
#[inline]
fn fallback_linear_scan_from(slice: &[u8], target: usize, start_pc: usize) -> bool {
    let Some(last_ff_rel) = slice.get(target..).and_then(find_last_ff) else {
        return false;
    };
    let last_ff = target.saturating_add(last_ff_rel);
    let Some(scan_end) = last_ff.checked_add(1) else {
        return true;
    };
    let Some(bounded) = slice.get(..scan_end) else {
        return false;
    };
    scan_opcode_slice(bounded, start_pc).is_none()
}

/// Scans `slice` for executable `SELFDESTRUCT` (`0xFF`) by combining 64-byte forward SWAR search
/// with `u64`-bitmask local synchronization convergence, falling back to a bounded linear walk on
/// pathological non-converging or `0xFF`-dense inputs.
fn scan_slice_for_ff(slice: &[u8]) -> bool {
    const TINY_SLICE_LINEAR_LIMIT: usize = 128;
    const KNOWN_PC_WALK_LIMIT: usize = 64;
    const SMALL_WINDOW: usize = 40;
    const LARGE_WINDOW: usize = 192;

    let Some(first_ff) = find_first_ff(slice) else {
        return false;
    };
    if slice.len() <= TINY_SLICE_LINEAR_LIMIT {
        return fallback_linear_scan_from(slice, first_ff, 0);
    }

    let step_budget = (slice.len() >> 2).max(256);
    let probe_budget = (slice.len() >> 6).max(64);
    let mut steps_used = 0usize;
    let mut probes_used = 0usize;
    let mut cursor = first_ff;
    let mut known_pc: Option<usize> = Some(0);

    loop {
        let target = cursor;
        if probes_used >= probe_budget {
            let start_pc = known_pc.filter(|&kpc| kpc <= target).unwrap_or(0);
            return fallback_linear_scan_from(slice, target, start_pc);
        }
        probes_used = probes_used.saturating_add(1);

        if let Some(kpc) = known_pc
            && kpc <= target
            && target.saturating_sub(kpc) <= KNOWN_PC_WALK_LIMIT
        {
            let mut pc = kpc;
            while pc < target {
                let Some(&op) = slice.get(pc) else {
                    return false;
                };
                pc = pc.saturating_add(opcode_step(op));
            }
            if pc == target {
                return true;
            }
            known_pc = Some(pc);
            cursor = pc;
        } else {
            let outcome =
                match converge_target(slice, target, SMALL_WINDOW, &mut steps_used, step_budget) {
                    ConvergeOutcome::Ambiguous => {
                        converge_target(slice, target, LARGE_WINDOW, &mut steps_used, step_budget)
                    }
                    resolved => resolved,
                };
            match outcome {
                ConvergeOutcome::Hit => return true,
                ConvergeOutcome::SkippedSingleton(next_pc) => {
                    known_pc = Some(next_pc);
                    cursor = next_pc;
                }
                ConvergeOutcome::Skipped(next_min) => {
                    known_pc = None;
                    cursor = next_min;
                }
                ConvergeOutcome::Ambiguous => {
                    let start_pc = known_pc.filter(|&kpc| kpc <= target).unwrap_or(0);
                    return fallback_linear_scan_from(slice, target, start_pc);
                }
            }
        }

        let Some(tail) = slice.get(cursor..) else {
            return false;
        };
        let Some(rel) = find_first_ff(tail) else {
            return false;
        };
        cursor = cursor.saturating_add(rel);
    }
}

/// Advances `pc` across `slice` known to contain zero executable `0xFF` bytes.
#[inline]
fn advance_opcode_slice_no_ff(slice: &[u8], mut pc: usize) -> (usize, usize) {
    let mut prev_pc = 0usize;
    while let Some(&opcode) = slice.get(pc) {
        prev_pc = pc;
        pc = pc.saturating_add(opcode_step(opcode));
    }
    (pc, prev_pc)
}

/// Scans EVM runtime bytecode for executable `SELFDESTRUCT` (`0xFF`) opcodes in a single linear
/// disassembly pass.
///
/// Skips `PUSH1`..`PUSH32` (`0x60..=0x7f`) immediate bytes and validated trailing Solidity CBOR
/// metadata (when aligned at a halting/jumping terminator `STOP`/`JUMP`/`RETURN`/`REVERT`/`INVALID`)
/// to avoid false positives on constants or metadata hashes while catching real metamorphic
/// `SELFDESTRUCT` traps (`E3033`).
#[must_use]
pub fn scan_evm_bytecode_for_selfdestruct(runtime_bytecode: &[u8]) -> bool {
    if let Some(meta_start) = candidate_solidity_cbor_metadata_start(runtime_bytecode)
        && let Some(before_meta) = runtime_bytecode.get(..meta_start)
    {
        if scan_slice_for_ff(before_meta) {
            return true;
        }
        let Some(last_ff_rel) = runtime_bytecode.get(meta_start..).and_then(find_last_ff) else {
            return false;
        };
        let last_ff = meta_start.saturating_add(last_ff_rel);
        let Some(scan_end) = last_ff.checked_add(1) else {
            return true;
        };
        let Some(bounded) = runtime_bytecode.get(..scan_end) else {
            return false;
        };

        // O(1) fast-path when `before_meta` ends on a halting/jumping terminator with no PUSH
        // opcode in the preceding 33 bytes (max PUSH32 step is 33).
        let prev_idx = meta_start.saturating_sub(1);
        let last_byte = before_meta.last().copied();
        let term_ok = last_byte.is_some_and(is_cbor_terminator);
        let tail_start = meta_start.saturating_sub(33);
        if term_ok
            && let Some(tail) = before_meta.get(tail_start..)
            && !tail.iter().any(|&b| (0x60..=0x7F).contains(&b))
        {
            return false;
        }

        // Prove boundary alignment at `meta_start - 1` locally via u64-bitmask convergence.
        let mut steps_used = 0usize;
        let outcome = match converge_target(before_meta, prev_idx, 48, &mut steps_used, 512) {
            ConvergeOutcome::Ambiguous => {
                converge_target(before_meta, prev_idx, 192, &mut steps_used, 512)
            }
            resolved => resolved,
        };
        match outcome {
            ConvergeOutcome::Hit => {
                if term_ok {
                    return false;
                }
                let start_pc = prev_idx.saturating_add(last_byte.map_or(1, opcode_step));
                return scan_opcode_slice(bounded, start_pc).is_none();
            }
            ConvergeOutcome::SkippedSingleton(next_pc) => {
                return scan_opcode_slice(bounded, next_pc).is_none();
            }
            ConvergeOutcome::Skipped(_) | ConvergeOutcome::Ambiguous => {
                let (pc, prev_pc) = advance_opcode_slice_no_ff(before_meta, 0);
                if pc == meta_start
                    && runtime_bytecode
                        .get(prev_pc)
                        .copied()
                        .is_some_and(is_cbor_terminator)
                {
                    return false;
                }
                return scan_opcode_slice(bounded, pc).is_none();
            }
        }
    }

    scan_slice_for_ff(runtime_bytecode)
}

/// Scans EVM runtime bytecode for executable `SELFDESTRUCT` (`0xFF`) opcodes, memoizing results
/// by `code_hash` in a bounded thread-local 4-way set-associative cache.
///
/// The cache holds `4,096` entries (`1,024` sets × `4` ways) and is lazily allocated per active
/// thread. Callers that already hold `keccak256(runtime_bytecode)` (for example from a bytecode
/// cache or EVM account record) should prefer this function to avoid re-disassembling immutable
/// bytecode on repeat verifications. A zero `code_hash` bypasses the cache.
#[must_use]
pub fn scan_evm_bytecode_for_selfdestruct_with_hash(
    runtime_bytecode: &[u8],
    code_hash: B256,
) -> bool {
    if runtime_bytecode.is_empty() {
        return false;
    }
    if code_hash.is_zero() {
        return scan_evm_bytecode_for_selfdestruct(runtime_bytecode);
    }
    let set_idx = selfdestruct_cache_set_index(code_hash);
    if let Some(cached) = SELFDESTRUCT_CACHE.with(|cache| {
        let guard = cache.try_borrow().ok()?;
        let sets = guard.as_deref()?;
        sets.get(set_idx)?.lookup(code_hash)
    }) {
        return cached;
    }

    let found = scan_evm_bytecode_for_selfdestruct(runtime_bytecode);
    let state = if found {
        SelfDestructCacheState::HasSelfDestruct
    } else {
        SelfDestructCacheState::Clean
    };
    SELFDESTRUCT_CACHE.with(|cache| {
        if let Ok(mut guard) = cache.try_borrow_mut() {
            let sets = guard.get_or_insert_with(|| {
                vec![SelfDestructCacheSet::EMPTY; SELFDESTRUCT_CACHE_SETS].into_boxed_slice()
            });
            if let Some(set) = sets.get_mut(set_idx) {
                set.insert(code_hash, state);
            }
        }
    });
    found
}

fn candidate_solidity_cbor_metadata_start(runtime_bytecode: &[u8]) -> Option<usize> {
    let meta_end = runtime_bytecode.len().checked_sub(2)?;
    let [hi, lo] = runtime_bytecode.get(meta_end..)? else {
        return None;
    };
    let meta_len = usize::from(u16::from_be_bytes([*hi, *lo]));
    if meta_len < 4 {
        return None;
    }
    let meta_start = meta_end.checked_sub(meta_len)?;
    if meta_start == 0 {
        return None;
    }
    let meta = runtime_bytecode.get(meta_start..meta_end)?;
    if !is_valid_solidity_cbor_metadata(meta) {
        return None;
    }
    Some(meta_start)
}

fn read_cbor_head(bytes: &[u8], pos: &mut usize) -> Option<(u8, usize)> {
    let &first = bytes.get(*pos)?;
    *pos = pos.checked_add(1)?;
    let major = first >> 5;
    let info = first & 0x1f;
    let arg = match info {
        0..=23 => usize::from(info),
        24 => {
            let &b = bytes.get(*pos)?;
            *pos = pos.checked_add(1)?;
            usize::from(b)
        }
        25 => {
            let end = pos.checked_add(2)?;
            let [hi, lo] = bytes.get(*pos..end)? else {
                return None;
            };
            *pos = end;
            usize::from(u16::from_be_bytes([*hi, *lo]))
        }
        _ => return None,
    };
    Some((major, arg))
}

fn is_valid_solidity_cbor_metadata(meta: &[u8]) -> bool {
    let mut pos: usize = 0;
    let Some((major, map_len)) = read_cbor_head(meta, &mut pos) else {
        return false;
    };
    if major != 5 || map_len == 0 || map_len > 6 {
        return false;
    }
    for _ in 0..map_len {
        let Some((key_major, key_len)) = read_cbor_head(meta, &mut pos) else {
            return false;
        };
        if key_major != 3 {
            return false;
        }
        let Some(key_end) = pos.checked_add(key_len) else {
            return false;
        };
        let Some(key_bytes) = meta.get(pos..key_end) else {
            return false;
        };
        let Ok(key) = core::str::from_utf8(key_bytes) else {
            return false;
        };
        pos = key_end;

        let Some((val_major, val_arg)) = read_cbor_head(meta, &mut pos) else {
            return false;
        };
        match key {
            "ipfs" => {
                if val_major != 2 || val_arg != 34 {
                    return false;
                }
                let Some(val_end) = pos.checked_add(val_arg) else {
                    return false;
                };
                if meta.get(pos..val_end).is_none() {
                    return false;
                }
                pos = val_end;
            }
            "bzzr0" | "bzzr1" => {
                if val_major != 2 || val_arg != 32 {
                    return false;
                }
                let Some(val_end) = pos.checked_add(val_arg) else {
                    return false;
                };
                if meta.get(pos..val_end).is_none() {
                    return false;
                }
                pos = val_end;
            }
            "solc" => {
                let valid = (val_major == 2 && val_arg == 3)
                    || (val_major == 3 && (1..=32).contains(&val_arg));
                if !valid {
                    return false;
                }
                let Some(val_end) = pos.checked_add(val_arg) else {
                    return false;
                };
                let Some(val_bytes) = meta.get(pos..val_end) else {
                    return false;
                };
                if val_major == 3 && core::str::from_utf8(val_bytes).is_err() {
                    return false;
                }
                pos = val_end;
            }
            "experimental" => {
                if val_major != 7 || (val_arg != 20 && val_arg != 21) {
                    return false;
                }
            }
            _ => return false,
        }
    }
    pos == meta.len()
}

/// Verifies the live intermediate EIP-1967 Beacon contract's runtime bytecode against its pinned
/// `(expected_beacon_address, expected_beacon_codehash)` (`FC-02`).
///
/// Enforces non-zero beacon address, non-empty expected codehash, non-empty runtime bytecode,
/// non-EIP-7702 delegation, CREATE2 `SELFDESTRUCT` scan (`E3033`), and exact `keccak256` match
/// (`E3032`).
///
/// # Errors
///
/// Returns [`RegistryError::VerificationFailed`] (`E3032`, `E3033`, or `E3034`) on any mismatch.
pub fn verify_beacon_runtime_bytecode(
    proxy_address: Address,
    observed_beacon_address: Address,
    expected_beacon_address: Address,
    expected_beacon_codehash: B256,
    beacon_runtime_bytecode: &[u8],
    metamorphic_policy: MetamorphicPolicy,
) -> Result<B256, RegistryError> {
    if expected_beacon_address.is_zero() || observed_beacon_address.is_zero() {
        return Err(RegistryError::VerificationFailed {
            code: DiagCode::E3032,
            address: proxy_address,
            detail: "EIP-1967 Beacon address must be non-zero".to_owned(),
        });
    }
    if observed_beacon_address != expected_beacon_address {
        return Err(RegistryError::VerificationFailed {
            code: DiagCode::E3032,
            address: proxy_address,
            detail: format!(
                "EIP-1967 Beacon address mismatch: expected {expected_beacon_address}, observed {observed_beacon_address}"
            ),
        });
    }
    if is_empty_or_zero_codehash(expected_beacon_codehash) {
        return Err(RegistryError::VerificationFailed {
            code: DiagCode::E3032,
            address: proxy_address,
            detail: format!(
                "expected EIP-1967 Beacon codehash {expected_beacon_codehash} is zero or empty-bytecode hash"
            ),
        });
    }
    if beacon_runtime_bytecode.is_empty() {
        return Err(RegistryError::VerificationFailed {
            code: DiagCode::E3032,
            address: observed_beacon_address,
            detail: format!("EIP-1967 Beacon {observed_beacon_address} has empty runtime bytecode"),
        });
    }
    if let Some(delegate) = extract_eip7702_delegate(beacon_runtime_bytecode) {
        return Err(RegistryError::VerificationFailed {
            code: DiagCode::E3034,
            address: observed_beacon_address,
            detail: format!(
                "EIP-1967 Beacon {observed_beacon_address} has unexpected EIP-7702 delegation to {delegate}"
            ),
        });
    }
    let actual_hash = keccak256(beacon_runtime_bytecode);
    check_metamorphic_with_hash(
        observed_beacon_address,
        beacon_runtime_bytecode,
        actual_hash,
        metamorphic_policy,
    )?;
    if actual_hash != expected_beacon_codehash {
        return Err(RegistryError::VerificationFailed {
            code: DiagCode::E3032,
            address: proxy_address,
            detail: format!(
                "EIP-1967 Beacon {observed_beacon_address} codehash mismatch: expected {expected_beacon_codehash}, observed {actual_hash}"
            ),
        });
    }
    Ok(actual_hash)
}

/// Verifies live runtime bytecode, CREATE2 `SELFDESTRUCT` guard (`E3033`), unexpected EIP-7702
/// delegation guard (`E3034`), all 6 live proxy verification modes and the native-precompile mode
/// (`E3031`/`E3032`).
///
/// Computes `keccak256(obs.runtime_bytecode)` once and delegates to
/// [`verify_live_contract_with_hash`].
///
/// # Errors
///
/// Returns [`RegistryError::VerificationFailed`] with exact canonical [`DiagCode`] (`E3031`,
/// `E3032`, `E3033`, or `E3034`) on any fail-closed guard violation.
pub fn verify_live_contract(
    mode: &ProxyVerificationMode,
    obs: &LiveContractObservation<'_>,
    metamorphic_policy: MetamorphicPolicy,
    proxy_policy: MutableProxyPolicy,
) -> Result<LiveVerificationReceipt, RegistryError> {
    if obs.runtime_bytecode.is_empty() {
        return Err(RegistryError::VerificationFailed {
            code: DiagCode::E3031,
            address: obs.address,
            detail: "contract runtime bytecode is empty".to_owned(),
        });
    }
    let observed_codehash = keccak256(obs.runtime_bytecode);
    verify_live_contract_with_hash(
        mode,
        obs,
        observed_codehash,
        metamorphic_policy,
        proxy_policy,
    )
}

/// Verifies live runtime bytecode using a caller-supplied precomputed `observed_codehash`.
///
/// Avoids recomputing `keccak256(obs.runtime_bytecode)` and reuses the `code_hash`-keyed
/// `SELFDESTRUCT` scan cache. Callers MUST supply the true `keccak256` hash of
/// `obs.runtime_bytecode` (for example from a verified EVM bytecode record); callers without a
/// precomputed hash should call [`verify_live_contract`].
///
/// # Errors
///
/// Returns [`RegistryError::VerificationFailed`] with exact canonical [`DiagCode`] (`E3031`,
/// `E3032`, `E3033`, or `E3034`) on any fail-closed guard violation.
pub fn verify_live_contract_with_hash(
    mode: &ProxyVerificationMode,
    obs: &LiveContractObservation<'_>,
    observed_codehash: B256,
    metamorphic_policy: MetamorphicPolicy,
    proxy_policy: MutableProxyPolicy,
) -> Result<LiveVerificationReceipt, RegistryError> {
    if obs.runtime_bytecode.is_empty() {
        return Err(RegistryError::VerificationFailed {
            code: DiagCode::E3031,
            address: obs.address,
            detail: "contract runtime bytecode is empty".to_owned(),
        });
    }
    if is_empty_or_zero_codehash(obs.expected_codehash) {
        return Err(RegistryError::VerificationFailed {
            code: DiagCode::E3031,
            address: obs.address,
            detail: format!(
                "expected runtime codehash {} is zero or empty-bytecode hash",
                obs.expected_codehash
            ),
        });
    }

    // Guard 1 (E3034): Unexpected EIP-7702 delegated EOA detection.
    if let Some(delegate) = extract_eip7702_delegate(obs.runtime_bytecode) {
        return verify_eip7702(mode, obs, delegate, metamorphic_policy);
    }
    if matches!(mode, ProxyVerificationMode::Eip7702DelegatedEoa { .. }) {
        return Err(RegistryError::VerificationFailed {
            code: DiagCode::E3034,
            address: obs.address,
            detail: "expected EIP-7702 0xef0100 delegation bytecode".to_owned(),
        });
    }

    // Guard 2 (E3033): CREATE2 metamorphic SELFDESTRUCT check on proxy/contract bytecode.
    check_metamorphic_with_hash(
        obs.address,
        obs.runtime_bytecode,
        observed_codehash,
        metamorphic_policy,
    )?;

    // Guard 3 (E3031): Direct runtime bytecode hash pin check.
    let actual_codehash = observed_codehash;
    if actual_codehash != obs.expected_codehash {
        return Err(RegistryError::VerificationFailed {
            code: DiagCode::E3031,
            address: obs.address,
            detail: format!(
                "runtime codehash mismatch: expected {}, observed {actual_codehash}",
                obs.expected_codehash
            ),
        });
    }

    // Guard 4 (E3032): Mode-specific proxy/implementation/facet verification.
    verify_mode_dispatch(mode, obs, actual_codehash, metamorphic_policy, proxy_policy)
}

fn verify_mode_dispatch(
    mode: &ProxyVerificationMode,
    obs: &LiveContractObservation<'_>,
    actual_codehash: B256,
    metamorphic_policy: MetamorphicPolicy,
    proxy_policy: MutableProxyPolicy,
) -> Result<LiveVerificationReceipt, RegistryError> {
    match mode {
        ProxyVerificationMode::None => Ok(LiveVerificationReceipt {
            address: obs.address,
            verified_codehash: actual_codehash,
            verified_implementation: None,
            verified_impl_codehash: None,
            verified_facets: Vec::new(),
            requires_reapproval: false,
        }),
        ProxyVerificationMode::Eip1967 {
            expected_impl_codehash,
        }
        | ProxyVerificationMode::Eip1967Beacon {
            expected_impl_codehash,
        }
        | ProxyVerificationMode::CompoundMTokenDelegator {
            expected_impl_codehash,
        } => verify_single_impl(
            obs,
            *expected_impl_codehash,
            actual_codehash,
            metamorphic_policy,
            proxy_policy,
        ),
        ProxyVerificationMode::CompoundUnitroller {
            expected_impl_codehash,
        } => verify_compound_unitroller(
            obs,
            *expected_impl_codehash,
            actual_codehash,
            metamorphic_policy,
            proxy_policy,
        ),
        ProxyVerificationMode::Eip1167Clone {
            expected_impl_codehash,
        } => verify_eip1167_clone(
            obs,
            *expected_impl_codehash,
            actual_codehash,
            metamorphic_policy,
            proxy_policy,
        ),
        ProxyVerificationMode::Eip2535Diamond { selector_facets } => verify_diamond_facets(
            obs,
            selector_facets,
            actual_codehash,
            metamorphic_policy,
            proxy_policy,
        ),
        ProxyVerificationMode::Eip7702DelegatedEoa { .. } => {
            Err(RegistryError::VerificationFailed {
                code: DiagCode::E3034,
                address: obs.address,
                detail: "unexpected EIP-7702 fallthrough".to_owned(),
            })
        }
        ProxyVerificationMode::NativePrecompile { class } => {
            verify_native_precompile(obs, *class, actual_codehash)
        }
    }
}

/// A native precompile account holds exactly the marker code, sits at an address of its class,
/// and runs no implementation (`E3031` for other code, `E3032` for another address or an
/// implementation observation).
fn verify_native_precompile(
    obs: &LiveContractObservation<'_>,
    class: PrecompileClass,
    actual_codehash: B256,
) -> Result<LiveVerificationReceipt, RegistryError> {
    if obs.runtime_bytecode != NATIVE_PRECOMPILE_CODE {
        return Err(RegistryError::VerificationFailed {
            code: DiagCode::E3031,
            address: obs.address,
            detail: format!(
                "a native {class:?} precompile's code is exactly 0xef; observed {} bytes",
                obs.runtime_bytecode.len()
            ),
        });
    }
    if !class.contains(obs.address) {
        return Err(RegistryError::VerificationFailed {
            code: DiagCode::E3032,
            address: obs.address,
            detail: format!(
                "{} holds 0xef but the node runs no {class:?} precompile there",
                obs.address
            ),
        });
    }
    if obs.observed_implementation.is_some() || obs.implementation_runtime_bytecode.is_some() {
        return Err(RegistryError::VerificationFailed {
            code: DiagCode::E3032,
            address: obs.address,
            detail: format!(
                "a native {class:?} precompile runs no implementation, yet one was observed: {:?}",
                obs.observed_implementation
            ),
        });
    }
    Ok(LiveVerificationReceipt {
        address: obs.address,
        verified_codehash: actual_codehash,
        verified_implementation: None,
        verified_impl_codehash: None,
        verified_facets: Vec::new(),
        requires_reapproval: false,
    })
}

fn verify_compound_unitroller(
    obs: &LiveContractObservation<'_>,
    expected_impl_codehash: B256,
    actual_codehash: B256,
    metamorphic_policy: MetamorphicPolicy,
    proxy_policy: MutableProxyPolicy,
) -> Result<LiveVerificationReceipt, RegistryError> {
    let slot2_impl =
        obs.unitroller_slot2_address
            .ok_or_else(|| RegistryError::VerificationFailed {
                code: DiagCode::E3032,
                address: obs.address,
                detail: "missing Unitroller slot-2 implementation observation".to_owned(),
            })?;
    if slot2_impl.is_zero() {
        return Err(RegistryError::VerificationFailed {
            code: DiagCode::E3032,
            address: obs.address,
            detail: "Unitroller slot-2 implementation resolved to address(0)".to_owned(),
        });
    }
    if let Some(call_impl) = obs.observed_implementation
        && call_impl != slot2_impl
    {
        return Err(RegistryError::VerificationFailed {
            code: DiagCode::E3032,
            address: obs.address,
            detail: format!(
                "Unitroller comptrollerImplementation() {call_impl} != slot 2 {slot2_impl}"
            ),
        });
    }
    verify_single_impl(
        obs,
        expected_impl_codehash,
        actual_codehash,
        metamorphic_policy,
        proxy_policy,
    )
}

fn verify_eip7702(
    mode: &ProxyVerificationMode,
    obs: &LiveContractObservation<'_>,
    delegate: Address,
    metamorphic_policy: MetamorphicPolicy,
) -> Result<LiveVerificationReceipt, RegistryError> {
    let ProxyVerificationMode::Eip7702DelegatedEoa {
        expected_delegate_codehash,
    } = mode
    else {
        return Err(RegistryError::VerificationFailed {
            code: DiagCode::E3034,
            address: obs.address,
            detail: format!("unexpected EIP-7702 delegation to {delegate} on non-EIP7702 target"),
        });
    };

    // Enforce exact non-zero EIP-7702 designator bytes (`0xef0100 || delegate`) AND pin check!
    if delegate.is_zero() {
        return Err(RegistryError::VerificationFailed {
            code: DiagCode::E3034,
            address: obs.address,
            detail: "EIP-7702 designator delegates to address(0)".to_owned(),
        });
    }
    let designator_hash =
        verify_eip7702_designator_bytes(obs.address, obs.runtime_bytecode, delegate)?;
    if designator_hash != obs.expected_codehash {
        return Err(RegistryError::VerificationFailed {
            code: DiagCode::E3034,
            address: obs.address,
            detail: format!(
                "EIP-7702 designator codehash mismatch for delegate {delegate}: expected {}, observed {designator_hash}",
                obs.expected_codehash
            ),
        });
    }
    if let Some(obs_impl) = obs.observed_implementation
        && obs_impl != delegate
    {
        return Err(RegistryError::VerificationFailed {
            code: DiagCode::E3034,
            address: obs.address,
            detail: format!(
                "contradictory EIP-7702 delegate observation: designator={delegate}, observed={obs_impl}"
            ),
        });
    }

    let impl_bytes =
        obs.implementation_runtime_bytecode
            .ok_or_else(|| RegistryError::VerificationFailed {
                code: DiagCode::E3034,
                address: obs.address,
                detail: "missing delegate bytecode for declared EIP-7702 EOA".to_owned(),
            })?;
    if impl_bytes.is_empty() {
        return Err(RegistryError::VerificationFailed {
            code: DiagCode::E3031,
            address: delegate,
            detail: "EIP-7702 delegate has empty runtime bytecode".to_owned(),
        });
    }
    if is_empty_or_zero_codehash(*expected_delegate_codehash) {
        return Err(RegistryError::VerificationFailed {
            code: DiagCode::E3034,
            address: obs.address,
            detail: format!(
                "expected EIP-7702 delegate codehash {expected_delegate_codehash} is zero or empty-bytecode hash"
            ),
        });
    }
    if let Some(nested_delegate) = extract_eip7702_delegate(impl_bytes) {
        return Err(RegistryError::VerificationFailed {
            code: DiagCode::E3034,
            address: delegate,
            detail: format!(
                "EIP-7702 delegate {delegate} is itself an EIP-7702 designator pointing to {nested_delegate}"
            ),
        });
    }
    let actual_hash = keccak256(impl_bytes);
    check_metamorphic_with_hash(delegate, impl_bytes, actual_hash, metamorphic_policy)?;
    if actual_hash != *expected_delegate_codehash {
        return Err(RegistryError::VerificationFailed {
            code: DiagCode::E3034,
            address: obs.address,
            detail: format!(
                "EIP-7702 delegate {delegate} codehash mismatch: expected {expected_delegate_codehash}, observed {actual_hash}"
            ),
        });
    }
    Ok(LiveVerificationReceipt {
        address: obs.address,
        verified_codehash: designator_hash,
        verified_implementation: Some(delegate),
        verified_impl_codehash: Some(actual_hash),
        verified_facets: Vec::new(),
        requires_reapproval: false,
    })
}

fn verify_eip1167_clone(
    obs: &LiveContractObservation<'_>,
    expected_impl_codehash: B256,
    actual_codehash: B256,
    metamorphic_policy: MetamorphicPolicy,
    proxy_policy: MutableProxyPolicy,
) -> Result<LiveVerificationReceipt, RegistryError> {
    if is_empty_or_zero_codehash(expected_impl_codehash) {
        return Err(RegistryError::VerificationFailed {
            code: DiagCode::E3032,
            address: obs.address,
            detail: format!(
                "expected EIP-1167 implementation codehash {expected_impl_codehash} is zero or empty-bytecode hash"
            ),
        });
    }
    let parsed_target = extract_eip1167_clone_target(obs.runtime_bytecode).ok_or_else(|| {
        RegistryError::VerificationFailed {
            code: DiagCode::E3032,
            address: obs.address,
            detail: "bytecode is not a valid 45-byte EIP-1167 minimal clone".to_owned(),
        }
    })?;
    if parsed_target.is_zero() {
        return Err(RegistryError::VerificationFailed {
            code: DiagCode::E3032,
            address: obs.address,
            detail: "EIP-1167 clone target is address(0)".to_owned(),
        });
    }
    if let Some(obs_impl) = obs.observed_implementation
        && obs_impl != parsed_target
    {
        return Err(RegistryError::VerificationFailed {
            code: DiagCode::E3032,
            address: obs.address,
            detail: format!(
                "EIP-1167 clone target mismatch: bytecode={parsed_target}, observed={obs_impl}"
            ),
        });
    }
    let impl_bytes =
        obs.implementation_runtime_bytecode
            .ok_or_else(|| RegistryError::VerificationFailed {
                code: DiagCode::E3032,
                address: obs.address,
                detail: "missing EIP-1167 clone target runtime bytecode".to_owned(),
            })?;
    if impl_bytes.is_empty() {
        return Err(RegistryError::VerificationFailed {
            code: DiagCode::E3032,
            address: obs.address,
            detail: format!("EIP-1167 clone target {parsed_target} has empty runtime bytecode"),
        });
    }
    reject_eip7702_impl(parsed_target, impl_bytes, "EIP-1167 clone target")?;
    let impl_hash = keccak256(impl_bytes);
    check_metamorphic_with_hash(parsed_target, impl_bytes, impl_hash, metamorphic_policy)?;
    let drifted = impl_hash != expected_impl_codehash;
    if drifted && proxy_policy == MutableProxyPolicy::PinImplementationStrict {
        return Err(RegistryError::VerificationFailed {
            code: DiagCode::E3032,
            address: obs.address,
            detail: format!(
                "EIP-1167 target {parsed_target} codehash mismatch: expected {expected_impl_codehash}, observed {impl_hash}"
            ),
        });
    }
    Ok(LiveVerificationReceipt {
        address: obs.address,
        verified_codehash: actual_codehash,
        verified_implementation: Some(parsed_target),
        verified_impl_codehash: Some(impl_hash),
        verified_facets: Vec::new(),
        requires_reapproval: drifted,
    })
}

/// Inline stack-backed facet bytecode hash cache (`<= 8` unique facets incur zero heap
/// allocation, migrating lazily to a flat zero-SipHash open-addressed table for larger EIP-2535
/// Diamonds so large lookups never linearly scan inline slots first).
///
/// Reuses a cached `keccak256` digest strictly when both `facet_address` AND exact bytecode
/// slice equality (`prev_bytes == bytecode`) hold — contradictory observations at the same
/// address always compute a fresh hash.
struct DiamondFacetHashTable<'a> {
    slots: Vec<Option<(Address, &'a [u8], B256)>>,
    len: usize,
}

impl<'a> DiamondFacetHashTable<'a> {
    fn insert_slot(
        slots: &mut [Option<(Address, &'a [u8], B256)>],
        entry: (Address, &'a [u8], B256),
    ) {
        let cap = slots.len();
        if cap == 0 {
            return;
        }
        let mask = cap.saturating_sub(1);
        let mut idx = slot_from_hash(hash_address(entry.0), mask);
        for _ in 0..cap {
            if let Some(slot) = slots.get_mut(idx)
                && slot.is_none()
            {
                *slot = Some(entry);
                return;
            }
            idx = idx.wrapping_add(1) & mask;
        }
    }

    fn rehash(&mut self) {
        let new_cap = self.slots.len().saturating_mul(2).max(32);
        let mut next = vec![None; new_cap];
        for entry in self.slots.iter().flatten().copied() {
            Self::insert_slot(&mut next, entry);
        }
        self.slots = next;
    }

    fn hash_for(&mut self, addr: Address, bytecode: &'a [u8]) -> B256 {
        let cap = self.slots.len();
        let mask = cap.saturating_sub(1);
        let mut idx = slot_from_hash(hash_address(addr), mask);
        for _ in 0..cap {
            let Some(slot_ref) = self.slots.get(idx) else {
                break;
            };
            match *slot_ref {
                None => {
                    let hash = keccak256(bytecode);
                    let entry = (addr, bytecode, hash);
                    self.len = self.len.saturating_add(1);
                    if self.len.saturating_mul(2) >= self.slots.len() {
                        if let Some(slot) = self.slots.get_mut(idx) {
                            *slot = Some(entry);
                        }
                        self.rehash();
                    } else if let Some(slot) = self.slots.get_mut(idx) {
                        *slot = Some(entry);
                    }
                    return hash;
                }
                Some((prev_addr, prev_bytes, prev_hash)) if prev_addr == addr => {
                    return if same_bytecode(prev_bytes, bytecode) {
                        prev_hash
                    } else {
                        keccak256(bytecode)
                    };
                }
                Some(_) => {
                    idx = idx.wrapping_add(1) & mask;
                }
            }
        }
        keccak256(bytecode)
    }
}

struct DiamondFacetHashCache<'a> {
    inline: [Option<(Address, &'a [u8], B256)>; DIAMOND_INLINE_CAP],
    inline_len: usize,
    spill_cap_hint: usize,
    spill: Option<DiamondFacetHashTable<'a>>,
}

impl<'a> DiamondFacetHashCache<'a> {
    fn new(expected_selectors: usize) -> Self {
        let spill_cap_hint = expected_selectors
            .clamp(32, 256)
            .checked_next_power_of_two()
            .unwrap_or(64);
        Self {
            inline: [None; DIAMOND_INLINE_CAP],
            inline_len: 0,
            spill_cap_hint,
            spill: None,
        }
    }

    fn hash_for(&mut self, addr: Address, bytecode: &'a [u8]) -> B256 {
        if let Some(table) = self.spill.as_mut() {
            return table.hash_for(addr, bytecode);
        }
        for entry in self.inline.iter().take(self.inline_len) {
            if let Some((prev_addr, prev_bytes, prev_hash)) = *entry
                && prev_addr == addr
            {
                return if same_bytecode(prev_bytes, bytecode) {
                    prev_hash
                } else {
                    keccak256(bytecode)
                };
            }
        }
        let hash = keccak256(bytecode);
        if let Some(slot) = self.inline.get_mut(self.inline_len) {
            *slot = Some((addr, bytecode, hash));
            self.inline_len = self.inline_len.saturating_add(1);
            return hash;
        }
        let mut slots = vec![None; self.spill_cap_hint];
        let mut len = 0usize;
        for &item in self.inline.iter().flatten() {
            DiamondFacetHashTable::insert_slot(&mut slots, item);
            len = len.saturating_add(1);
        }
        DiamondFacetHashTable::insert_slot(&mut slots, (addr, bytecode, hash));
        len = len.saturating_add(1);
        self.inline_len = 0;
        self.spill = Some(DiamondFacetHashTable { slots, len });
        hash
    }
}

struct DiamondFacetSafetyTable {
    slots: Vec<Option<(Address, B256)>>,
    len: usize,
}

impl DiamondFacetSafetyTable {
    #[inline]
    const fn key_hash(address: Address, code_hash: B256) -> u64 {
        mix64(hash_address(address) ^ hash_b256(code_hash).rotate_left(19))
    }

    fn insert_slot(slots: &mut [Option<(Address, B256)>], key: (Address, B256)) {
        let cap = slots.len();
        if cap == 0 {
            return;
        }
        let mask = cap.saturating_sub(1);
        let mut idx = slot_from_hash(Self::key_hash(key.0, key.1), mask);
        for _ in 0..cap {
            if let Some(slot) = slots.get_mut(idx)
                && slot.is_none()
            {
                *slot = Some(key);
                return;
            }
            idx = idx.wrapping_add(1) & mask;
        }
    }

    fn rehash(&mut self) {
        let new_cap = self.slots.len().saturating_mul(2).max(32);
        let mut next = vec![None; new_cap];
        for key in self.slots.iter().flatten().copied() {
            Self::insert_slot(&mut next, key);
        }
        self.slots = next;
    }

    fn verify_once(
        &mut self,
        address: Address,
        bytecode: &[u8],
        code_hash: B256,
        metamorphic_policy: MetamorphicPolicy,
    ) -> Result<(), RegistryError> {
        let key = (address, code_hash);
        let cap = self.slots.len();
        let mask = cap.saturating_sub(1);
        let mut idx = slot_from_hash(Self::key_hash(address, code_hash), mask);
        for _ in 0..cap {
            let Some(slot_ref) = self.slots.get(idx) else {
                break;
            };
            match *slot_ref {
                None => {
                    reject_eip7702_impl(address, bytecode, "Diamond facet")?;
                    check_metamorphic_with_hash(address, bytecode, code_hash, metamorphic_policy)?;
                    self.len = self.len.saturating_add(1);
                    if let Some(slot) = self.slots.get_mut(idx) {
                        *slot = Some(key);
                    }
                    if self.len.saturating_mul(2) >= self.slots.len() {
                        self.rehash();
                    }
                    return Ok(());
                }
                Some(existing) if existing == key => {
                    return Ok(());
                }
                Some(_) => {
                    idx = idx.wrapping_add(1) & mask;
                }
            }
        }
        reject_eip7702_impl(address, bytecode, "Diamond facet")?;
        check_metamorphic_with_hash(address, bytecode, code_hash, metamorphic_policy)
    }
}

/// Inline stack-backed deduplication cache for per-facet EIP-7702 and metamorphic checks
/// (`<= 8` distinct `(facet_address, code_hash)` pairs incur zero heap allocation; larger
/// Diamonds migrate to a flat zero-SipHash open-addressed table).
struct DiamondFacetSafetyCache {
    inline: [Option<(Address, B256)>; DIAMOND_INLINE_CAP],
    inline_len: usize,
    spill_cap_hint: usize,
    spill: Option<DiamondFacetSafetyTable>,
}

impl DiamondFacetSafetyCache {
    fn new(expected_selectors: usize) -> Self {
        let spill_cap_hint = expected_selectors
            .clamp(32, 256)
            .checked_next_power_of_two()
            .unwrap_or(64);
        Self {
            inline: [None; DIAMOND_INLINE_CAP],
            inline_len: 0,
            spill_cap_hint,
            spill: None,
        }
    }

    fn verify_once(
        &mut self,
        address: Address,
        bytecode: &[u8],
        code_hash: B256,
        metamorphic_policy: MetamorphicPolicy,
    ) -> Result<(), RegistryError> {
        if let Some(table) = self.spill.as_mut() {
            return table.verify_once(address, bytecode, code_hash, metamorphic_policy);
        }
        let key = (address, code_hash);
        if self
            .inline
            .iter()
            .take(self.inline_len)
            .any(|entry| *entry == Some(key))
        {
            return Ok(());
        }
        reject_eip7702_impl(address, bytecode, "Diamond facet")?;
        check_metamorphic_with_hash(address, bytecode, code_hash, metamorphic_policy)?;
        if let Some(slot) = self.inline.get_mut(self.inline_len) {
            *slot = Some(key);
            self.inline_len = self.inline_len.saturating_add(1);
        } else {
            let mut slots = vec![None; self.spill_cap_hint];
            let mut len = 0usize;
            for &item in self.inline.iter().flatten() {
                DiamondFacetSafetyTable::insert_slot(&mut slots, item);
                len = len.saturating_add(1);
            }
            DiamondFacetSafetyTable::insert_slot(&mut slots, key);
            len = len.saturating_add(1);
            self.inline_len = 0;
            self.spill = Some(DiamondFacetSafetyTable { slots, len });
        }
        Ok(())
    }
}

type DiamondSelectorEntry<'a> = ([u8; 4], &'a ObservedDiamondFacet, B256);

/// Compact zero-SipHash selector index for EIP-2535 Diamond facets (`<= 8` selectors stay
/// strictly on stack; larger Diamonds use a single pre-sized flat open-addressed table).
struct DiamondSelectorIndex<'a> {
    inline: [Option<DiamondSelectorEntry<'a>>; DIAMOND_INLINE_CAP],
    inline_len: usize,
    table: Option<Vec<Option<DiamondSelectorEntry<'a>>>>,
}

impl<'a> DiamondSelectorIndex<'a> {
    fn with_expected_len(expected_len: usize) -> Self {
        if expected_len <= DIAMOND_INLINE_CAP {
            Self {
                inline: [None; DIAMOND_INLINE_CAP],
                inline_len: 0,
                table: None,
            }
        } else {
            let cap = expected_len
                .saturating_mul(2)
                .max(16)
                .checked_next_power_of_two()
                .unwrap_or(16);
            Self {
                inline: [None; DIAMOND_INLINE_CAP],
                inline_len: 0,
                table: Some(vec![None; cap]),
            }
        }
    }

    fn insert_or_check(
        &mut self,
        diamond_address: Address,
        facet: &'a ObservedDiamondFacet,
        code_hash: B256,
    ) -> Result<(), RegistryError> {
        if let Some(slots) = self.table.as_mut() {
            let cap = slots.len();
            let mask = cap.saturating_sub(1);
            let mut idx = slot_from_hash(hash_selector(facet.selector), mask);
            for _ in 0..cap {
                let Some(slot_ref) = slots.get(idx) else {
                    break;
                };
                match *slot_ref {
                    None => {
                        if let Some(slot) = slots.get_mut(idx) {
                            *slot = Some((facet.selector, facet, code_hash));
                        }
                        return Ok(());
                    }
                    Some((sel, first, first_hash)) if sel == facet.selector => {
                        if first.facet_address != facet.facet_address || first_hash != code_hash {
                            return Err(RegistryError::VerificationFailed {
                                code: DiagCode::E3032,
                                address: diamond_address,
                                detail: format!(
                                    "contradictory observed Diamond facets for selector 0x{}",
                                    hex::encode(facet.selector)
                                ),
                            });
                        }
                        return Ok(());
                    }
                    Some(_) => {
                        idx = idx.wrapping_add(1) & mask;
                    }
                }
            }
            return Ok(());
        }
        for entry in self.inline.iter().take(self.inline_len) {
            if let Some((sel, first, first_hash)) = *entry
                && sel == facet.selector
            {
                if first.facet_address != facet.facet_address || first_hash != code_hash {
                    return Err(RegistryError::VerificationFailed {
                        code: DiagCode::E3032,
                        address: diamond_address,
                        detail: format!(
                            "contradictory observed Diamond facets for selector 0x{}",
                            hex::encode(facet.selector)
                        ),
                    });
                }
                return Ok(());
            }
        }
        if let Some(slot) = self.inline.get_mut(self.inline_len) {
            *slot = Some((facet.selector, facet, code_hash));
            self.inline_len = self.inline_len.saturating_add(1);
        }
        Ok(())
    }

    #[inline]
    fn get(&self, selector: [u8; 4]) -> Option<(&'a ObservedDiamondFacet, B256)> {
        if let Some(slots) = self.table.as_ref() {
            let cap = slots.len();
            let mask = cap.saturating_sub(1);
            let mut idx = slot_from_hash(hash_selector(selector), mask);
            for _ in 0..cap {
                match *slots.get(idx)? {
                    None => return None,
                    Some((sel, facet, hash)) if sel == selector => return Some((facet, hash)),
                    Some(_) => idx = idx.wrapping_add(1) & mask,
                }
            }
            return None;
        }
        for entry in self.inline.iter().take(self.inline_len) {
            if let Some((sel, facet, hash)) = *entry
                && sel == selector
            {
                return Some((facet, hash));
            }
        }
        None
    }
}

fn index_diamond_facets<'a>(
    obs: &LiveContractObservation<'a>,
) -> Result<DiamondSelectorIndex<'a>, RegistryError> {
    let mut by_selector = DiamondSelectorIndex::with_expected_len(obs.diamond_facets.len());
    let mut hash_cache = DiamondFacetHashCache::new(obs.diamond_facets.len());
    for facet in obs.diamond_facets {
        let code_hash =
            hash_cache.hash_for(facet.facet_address, facet.facet_runtime_bytecode.as_slice());
        by_selector.insert_or_check(obs.address, facet, code_hash)?;
    }
    Ok(by_selector)
}

fn verify_diamond_facets(
    obs: &LiveContractObservation<'_>,
    selector_facets: &[DiamondFacetPin],
    actual_codehash: B256,
    metamorphic_policy: MetamorphicPolicy,
    proxy_policy: MutableProxyPolicy,
) -> Result<LiveVerificationReceipt, RegistryError> {
    if selector_facets.is_empty() {
        return Err(RegistryError::VerificationFailed {
            code: DiagCode::E3032,
            address: obs.address,
            detail: "EIP-2535 Diamond verification requires at least one pinned selector facet"
                .to_owned(),
        });
    }
    let facets_by_selector = index_diamond_facets(obs)?;
    let mut safety_cache = DiamondFacetSafetyCache::new(selector_facets.len());

    let mut any_drifted = false;
    let mut verified_facets = Vec::with_capacity(selector_facets.len());
    for pin in selector_facets {
        if pin.expected_facet_address.is_zero()
            || is_empty_or_zero_codehash(pin.expected_facet_codehash)
        {
            return Err(RegistryError::VerificationFailed {
                code: DiagCode::E3032,
                address: obs.address,
                detail: format!(
                    "invalid Diamond facet pin for selector 0x{}: zero address or empty/zero codehash",
                    hex::encode(pin.selector)
                ),
            });
        }
        let (observed, observed_hash) = facets_by_selector.get(pin.selector).ok_or_else(|| {
            RegistryError::VerificationFailed {
                code: DiagCode::E3032,
                address: obs.address,
                detail: format!(
                    "missing observed Diamond facet for selector 0x{}",
                    hex::encode(pin.selector)
                ),
            }
        })?;
        if observed.facet_address.is_zero() {
            return Err(RegistryError::VerificationFailed {
                code: DiagCode::E3032,
                address: obs.address,
                detail: format!(
                    "Diamond facet for selector 0x{} resolved to address(0)",
                    hex::encode(pin.selector)
                ),
            });
        }
        if observed.facet_runtime_bytecode.is_empty() {
            return Err(RegistryError::VerificationFailed {
                code: DiagCode::E3032,
                address: obs.address,
                detail: format!(
                    "Diamond facet {} for selector 0x{} has empty bytecode",
                    observed.facet_address,
                    hex::encode(pin.selector)
                ),
            });
        }
        safety_cache.verify_once(
            observed.facet_address,
            &observed.facet_runtime_bytecode,
            observed_hash,
            metamorphic_policy,
        )?;
        let facet_changed = observed.facet_address != pin.expected_facet_address
            || observed_hash != pin.expected_facet_codehash;
        if facet_changed {
            if proxy_policy == MutableProxyPolicy::PinImplementationStrict {
                return Err(RegistryError::VerificationFailed {
                    code: DiagCode::E3032,
                    address: obs.address,
                    detail: format!(
                        "Diamond facet drift on selector 0x{}: expected ({}, {}), observed ({}, {observed_hash})",
                        hex::encode(pin.selector),
                        pin.expected_facet_address,
                        pin.expected_facet_codehash,
                        observed.facet_address
                    ),
                });
            }
            any_drifted = true;
        }
        verified_facets.push(DiamondFacetPin {
            selector: pin.selector,
            expected_facet_address: observed.facet_address,
            expected_facet_codehash: observed_hash,
        });
    }
    Ok(LiveVerificationReceipt {
        address: obs.address,
        verified_codehash: actual_codehash,
        verified_implementation: None,
        verified_impl_codehash: None,
        verified_facets,
        requires_reapproval: any_drifted,
    })
}

fn reject_eip7702_impl(
    address: Address,
    bytecode: &[u8],
    role: &'static str,
) -> Result<(), RegistryError> {
    if let Some(delegate) = extract_eip7702_delegate(bytecode) {
        return Err(RegistryError::VerificationFailed {
            code: DiagCode::E3034,
            address,
            detail: format!("{role} {address} has unexpected EIP-7702 delegation to {delegate}"),
        });
    }
    Ok(())
}

fn check_metamorphic_with_hash(
    address: Address,
    bytecode: &[u8],
    code_hash: B256,
    policy: MetamorphicPolicy,
) -> Result<(), RegistryError> {
    if policy == MetamorphicPolicy::RejectSelfDestruct
        && scan_evm_bytecode_for_selfdestruct_with_hash(bytecode, code_hash)
    {
        return Err(RegistryError::VerificationFailed {
            code: DiagCode::E3033,
            address,
            detail: "contract runtime bytecode contains SELFDESTRUCT (0xFF) metamorphic risk"
                .to_owned(),
        });
    }
    Ok(())
}

fn verify_single_impl(
    obs: &LiveContractObservation<'_>,
    expected_impl_codehash: B256,
    actual_codehash: B256,
    metamorphic_policy: MetamorphicPolicy,
    proxy_policy: MutableProxyPolicy,
) -> Result<LiveVerificationReceipt, RegistryError> {
    if is_empty_or_zero_codehash(expected_impl_codehash) {
        return Err(RegistryError::VerificationFailed {
            code: DiagCode::E3032,
            address: obs.address,
            detail: format!(
                "expected proxy implementation codehash {expected_impl_codehash} is zero or empty-bytecode hash"
            ),
        });
    }
    let impl_addr =
        obs.observed_implementation
            .ok_or_else(|| RegistryError::VerificationFailed {
                code: DiagCode::E3032,
                address: obs.address,
                detail: "missing resolved proxy implementation address".to_owned(),
            })?;
    if impl_addr.is_zero() {
        return Err(RegistryError::VerificationFailed {
            code: DiagCode::E3032,
            address: obs.address,
            detail: "proxy implementation resolved to address(0)".to_owned(),
        });
    }
    let impl_bytes =
        obs.implementation_runtime_bytecode
            .ok_or_else(|| RegistryError::VerificationFailed {
                code: DiagCode::E3032,
                address: obs.address,
                detail: format!("missing runtime bytecode for proxy implementation {impl_addr}"),
            })?;
    if impl_bytes.is_empty() {
        return Err(RegistryError::VerificationFailed {
            code: DiagCode::E3032,
            address: obs.address,
            detail: format!("proxy implementation {impl_addr} has empty bytecode"),
        });
    }
    reject_eip7702_impl(impl_addr, impl_bytes, "proxy implementation")?;
    let actual_impl_hash = keccak256(impl_bytes);
    check_metamorphic_with_hash(impl_addr, impl_bytes, actual_impl_hash, metamorphic_policy)?;
    let drifted = actual_impl_hash != expected_impl_codehash;
    if drifted && proxy_policy == MutableProxyPolicy::PinImplementationStrict {
        return Err(RegistryError::VerificationFailed {
            code: DiagCode::E3032,
            address: obs.address,
            detail: format!(
                "proxy implementation {impl_addr} codehash mismatch: expected {expected_impl_codehash}, observed {actual_impl_hash}"
            ),
        });
    }
    Ok(LiveVerificationReceipt {
        address: obs.address,
        verified_codehash: actual_codehash,
        verified_implementation: Some(impl_addr),
        verified_impl_codehash: Some(actual_impl_hash),
        verified_facets: Vec::new(),
        requires_reapproval: drifted,
    })
}

#[cfg(test)]
mod tests {
    use alloy_primitives::address;

    use super::*;

    /// Seven B20 tokens live on Base at block 64,184,800 (design Appendix A.5): asset
    /// tokens, variant byte `0x00`.
    const B20_ASSET_TOKENS: [Address; 7] = [
        address!("0xb200000000000000000000C2e324d24d7eEcd1fb"),
        address!("0xb200000000000000000000d9192b6B456483C2E8"),
        address!("0xb2000000000000000000002D0BA3164cc74f58B7"),
        address!("0xb2000000000000000000008bC8786B856E61707C"),
        address!("0xB200000000000000000000Ab99cFa739E253872B"),
        address!("0xb20000000000000000000078ee7ce2fE4908108C"),
        address!("0xb2000000000000000000001e800a7f5189430cD0"),
    ];
    /// A stablecoin-variant B20 address (variant byte `0x01`).
    const B20_STABLECOIN: Address = address!("0xb200000000000000000001aaaaaaaaaaaaaaaaaa");
    /// The B20 factory: a precompile address, but not a token's.
    const B20_FACTORY: Address = address!("0xB20F000000000000000000000000000000000000");
    /// Base's activation registry: its code is `0xef` too, but it is no B20 token.
    const ACTIVATION_REGISTRY: Address = address!("0x8453000000000000000000000000000000000001");
    const B20: ProxyVerificationMode = ProxyVerificationMode::NativePrecompile {
        class: PrecompileClass::B20,
    };

    fn observation(address: Address, code: &[u8], expected: B256) -> LiveContractObservation<'_> {
        LiveContractObservation {
            address,
            expected_codehash: expected,
            runtime_bytecode: code,
            observed_implementation: None,
            implementation_runtime_bytecode: None,
            unitroller_slot2_address: None,
            diamond_facets: &[],
        }
    }

    fn verify(obs: &LiveContractObservation<'_>) -> Result<LiveVerificationReceipt, RegistryError> {
        verify_live_contract(
            &B20,
            obs,
            MetamorphicPolicy::RejectSelfDestruct,
            MutableProxyPolicy::PinImplementationStrict,
        )
    }

    /// Verifies `code` at `address` against the marker codehash.
    fn verify_marker_pin(
        address: Address,
        code: &[u8],
    ) -> Result<LiveVerificationReceipt, RegistryError> {
        verify(&observation(address, code, NATIVE_PRECOMPILE_CODEHASH))
    }

    fn refused_with(
        result: &Result<LiveVerificationReceipt, RegistryError>,
        code: DiagCode,
    ) -> bool {
        matches!(result, Err(RegistryError::VerificationFailed { code: c, .. }) if *c == code)
    }

    /// `base` with byte `index` replaced by `value`.
    fn with_byte(base: Address, index: usize, value: u8) -> Address {
        let mut bytes = base.into_array();
        if let Some(byte) = bytes.get_mut(index) {
            *byte = value;
        }
        Address::from(bytes)
    }

    #[test]
    fn native_precompile_codehash_is_the_hash_of_its_one_byte_code() {
        assert_eq!(
            keccak256(NATIVE_PRECOMPILE_CODE),
            NATIVE_PRECOMPILE_CODEHASH
        );
    }

    #[test]
    fn native_precompile_code_0xef_at_a_b20_address_passes() {
        for token in B20_ASSET_TOKENS.into_iter().chain([B20_STABLECOIN]) {
            let receipt = verify_marker_pin(token, &NATIVE_PRECOMPILE_CODE);
            assert_eq!(
                receipt.ok(),
                Some(LiveVerificationReceipt {
                    address: token,
                    verified_codehash: NATIVE_PRECOMPILE_CODEHASH,
                    verified_implementation: None,
                    verified_impl_codehash: None,
                    verified_facets: Vec::new(),
                    requires_reapproval: false,
                }),
                "{token} holds a B20 token"
            );
        }
    }

    /// Any code but the one byte `0xef` fails, whether the pin is the marker hash (the codehash
    /// check refuses it) or the hash of that code (the precompile check refuses it).
    #[test]
    fn native_precompile_any_other_code_fails() {
        let token = B20_ASSET_TOKENS[0];
        let clone = [
            [0x36, 0x3d, 0x3d, 0x37, 0x3d, 0x3d, 0x3d, 0x36, 0x3d, 0x73].as_slice(),
            token.as_slice(),
            [
                0x5a, 0xf4, 0x3d, 0x82, 0x80, 0x3e, 0x90, 0x3d, 0x91, 0x60, 0x2b, 0x57, 0xfd, 0x5b,
                0xf3,
            ]
            .as_slice(),
        ]
        .concat();
        let mut codes: Vec<Vec<u8>> = (0..=u8::MAX)
            .filter(|&byte| byte != 0xef)
            .map(|byte| vec![byte])
            .collect();
        codes.extend([
            vec![0xef, 0x00],
            vec![0x00, 0xef],
            vec![0xef, 0xef],
            vec![0x60, 0x00, 0x60, 0x00, 0xf3],
            clone,
        ]);
        for code in &codes {
            // A lone `SELFDESTRUCT` is refused by the metamorphic scan before any pin is read.
            let expected = if code.as_slice() == [0xff] {
                DiagCode::E3033
            } else {
                DiagCode::E3031
            };
            assert!(
                refused_with(&verify_marker_pin(token, code), expected),
                "code {} under the marker pin",
                hex::encode(code)
            );
            assert!(
                refused_with(
                    &verify(&observation(token, code, keccak256(code))),
                    expected
                ),
                "code {} pinned to its own hash",
                hex::encode(code)
            );
        }
        assert!(
            refused_with(&verify_marker_pin(token, &[]), DiagCode::E3031),
            "an empty account is no precompile"
        );
    }

    #[test]
    fn native_precompile_an_eip7702_designator_fails_as_delegation() {
        let token = B20_ASSET_TOKENS[0];
        let designator = eip7702_designator_bytes(B20_FACTORY);
        assert!(refused_with(
            &verify(&observation(token, &designator, keccak256(designator))),
            DiagCode::E3034
        ));
    }

    #[test]
    fn native_precompile_a_pin_other_than_the_marker_hash_fails() {
        let token = B20_ASSET_TOKENS[0];
        let other = keccak256([0xef, 0x00]);
        assert!(refused_with(
            &verify(&observation(token, &NATIVE_PRECOMPILE_CODE, other)),
            DiagCode::E3031
        ));
        assert!(refused_with(
            &verify(&observation(token, &NATIVE_PRECOMPILE_CODE, B256::ZERO)),
            DiagCode::E3031
        ));
    }

    /// `0xef` outside the B20 range fails: another first byte, a non-zero byte among the nine
    /// after it, a variant byte the node does not dispatch, the B20 factory and Base's
    /// activation registry.
    #[test]
    fn native_precompile_any_other_prefix_fails() {
        let token = B20_ASSET_TOKENS[0];
        let mut others: Vec<Address> = (0..=u8::MAX)
            .filter(|&byte| byte != 0xb2)
            .map(|byte| with_byte(token, 0, byte))
            .collect();
        for index in 1..=9 {
            others.extend((1..=u8::MAX).map(|byte| with_byte(token, index, byte)));
        }
        others.extend((0x02..=u8::MAX).map(|variant| with_byte(token, 10, variant)));
        others.extend([B20_FACTORY, ACTIVATION_REGISTRY, Address::ZERO]);
        assert_eq!(others.len(), 255 + 9 * 255 + 254 + 3);
        for address in others {
            assert_eq!(PrecompileClass::of_address(address), None, "{address}");
            assert!(!PrecompileClass::B20.contains(address), "{address}");
            assert_eq!(
                ProxyVerificationMode::native_precompile_at(address),
                None,
                "{address}"
            );
            assert!(
                refused_with(
                    &verify_marker_pin(address, &NATIVE_PRECOMPILE_CODE),
                    DiagCode::E3032
                ),
                "{address}"
            );
        }
    }

    /// Only the eleven address bytes the node dispatches on decide the class; the nine bytes of
    /// the token's hash tail do not.
    #[test]
    fn native_precompile_class_ignores_the_hash_tail() {
        let token = B20_ASSET_TOKENS[0];
        for index in 11..20 {
            for byte in [0x00, 0x5a, 0xff] {
                let address = with_byte(token, index, byte);
                assert_eq!(
                    PrecompileClass::of_address(address),
                    Some(PrecompileClass::B20),
                    "{address}"
                );
                assert_eq!(
                    ProxyVerificationMode::native_precompile_at(address),
                    Some(B20),
                    "{address}"
                );
            }
        }
    }

    #[test]
    fn native_precompile_runs_no_implementation() {
        let token = B20_ASSET_TOKENS[0];
        let mut with_address =
            observation(token, &NATIVE_PRECOMPILE_CODE, NATIVE_PRECOMPILE_CODEHASH);
        with_address.observed_implementation = Some(B20_FACTORY);
        assert!(refused_with(&verify(&with_address), DiagCode::E3032));
        let mut with_code = observation(token, &NATIVE_PRECOMPILE_CODE, NATIVE_PRECOMPILE_CODEHASH);
        with_code.implementation_runtime_bytecode = Some(&NATIVE_PRECOMPILE_CODE);
        assert!(refused_with(&verify(&with_code), DiagCode::E3032));
    }

    /// A manifest entry of kind `NativePrecompile`, as the registry would load it.
    fn native_precompile_entry(address: Address) -> crate::registry::VerifiedContract {
        crate::registry::VerifiedContract {
            id: hpm_domain::ContractId::new("b20_token_test").unwrap(),
            protocol: "base".to_owned(),
            version: "denim".to_owned(),
            tier: 1,
            archetype: hpm_domain::ProtocolArchetype::BasePredeploy,
            chain_id: hpm_domain::ChainId(8453),
            address,
            abi_path: String::new(),
            abi_sha256: B256::ZERO,
            codehash: NATIVE_PRECOMPILE_CODEHASH,
            proxy_kind: ProxyKind::NativePrecompile,
            implementation: None,
            implementation_codehash: None,
            beacon_address: None,
            beacon_codehash: None,
            verified_at_block: 64_184_800,
            status: crate::manifest::DeploymentStatus::Deployed,
            deployment: None,
            first_block: None,
            abi: crate::registry::empty_abi_handle_for_test(),
        }
    }

    /// A manifest entry of this kind verifies in the native-precompile mode of its address's
    /// class, and no other mode overrides it.
    #[test]
    fn native_precompile_manifest_kind_maps_to_its_mode() {
        let token = native_precompile_entry(B20_ASSET_TOKENS[0]);
        assert_eq!(
            token.default_proxy_verification_mode(Vec::new()).ok(),
            Some(B20)
        );
        assert!(token.validate_proxy_mode(&B20).is_ok());
        for other in [
            ProxyVerificationMode::None,
            ProxyVerificationMode::Eip1967 {
                expected_impl_codehash: NATIVE_PRECOMPILE_CODEHASH,
            },
        ] {
            assert!(
                matches!(
                    token.validate_proxy_mode(&other),
                    Err(RegistryError::VerificationFailed {
                        code: DiagCode::E3032,
                        ..
                    })
                ),
                "{other:?} does not override a native precompile pin"
            );
        }

        let registry = native_precompile_entry(ACTIVATION_REGISTRY);
        assert!(matches!(
            registry.default_proxy_verification_mode(Vec::new()),
            Err(RegistryError::VerificationFailed {
                code: DiagCode::E3032,
                ..
            })
        ));
        assert!(matches!(
            registry.validate_proxy_mode(&B20),
            Err(RegistryError::VerificationFailed {
                code: DiagCode::E3032,
                ..
            })
        ));
    }

    /// The manifest spells the kind `NativePrecompile`; a mode serialises with its class.
    #[test]
    fn native_precompile_serde_names() {
        assert_eq!(
            serde_json::to_string(&ProxyKind::NativePrecompile)
                .ok()
                .as_deref(),
            Some("\"NativePrecompile\"")
        );
        assert_eq!(
            serde_json::to_string(&B20).ok().as_deref(),
            Some(r#"{"proxy_kind":"native_precompile","class":"b20"}"#)
        );
        assert_eq!(
            serde_json::from_str::<ProxyVerificationMode>(
                r#"{"proxy_kind":"native_precompile","class":"b20"}"#
            )
            .ok(),
            Some(B20)
        );
    }

    fn sample_cbor_with_ff() -> Vec<u8> {
        let mut cbor = Vec::new();
        cbor.push(0xa2); // map(2)
        cbor.push(0x64); // tstr(4) "ipfs"
        cbor.extend_from_slice(b"ipfs");
        cbor.extend_from_slice(&[0x58, 0x22]); // bstr(34)
        cbor.extend_from_slice(&[0x12, 0x20]);
        cbor.extend_from_slice(&[0xab, 0xcd, 0xff, 0x11]);
        cbor.extend_from_slice(&[0x42; 28]);
        cbor.push(0x64); // tstr(4) "solc"
        cbor.extend_from_slice(b"solc");
        cbor.extend_from_slice(&[0x43, 0x00, 0x08, 0x1c]);
        let len = u16::try_from(cbor.len()).expect("cbor fits u16");
        cbor.extend_from_slice(&len.to_be_bytes());
        cbor
    }

    #[test]
    fn single_pass_selfdestruct_scanner_covers_all_terminators_and_push_crossings() {
        let cbor_suffix = sample_cbor_with_ff();

        // All 5 valid Solidity terminators before valid CBOR metadata suppress metadata 0xFF.
        for term in [0x00_u8, 0x56, 0xf3, 0xfd, 0xfe] {
            let mut code = vec![0x60, 0x80, 0x60, 0x40, 0x52, term];
            code.extend_from_slice(&cbor_suffix);
            assert!(
                !scan_evm_bytecode_for_selfdestruct(&code),
                "terminator 0x{term:02x} before CBOR metadata must strip metadata"
            );
        }

        // Non-terminator opcodes before CBOR metadata must NOT strip metadata.
        for non_term in [0x01_u8, 0x5b, 0x50] {
            let mut code = vec![0x60, 0x00, non_term];
            code.extend_from_slice(&cbor_suffix);
            assert!(
                scan_evm_bytecode_for_selfdestruct(&code),
                "non-terminator 0x{non_term:02x} before CBOR metadata must scan metadata"
            );
        }

        // PUSH2 crossing meta_start is unaligned -> must NOT strip metadata and must find 0xFF.
        let mut misaligned = vec![0x60, 0x00, 0x61, 0x00]; // PUSH2 consumes 1 byte of cbor_suffix
        misaligned.extend_from_slice(&cbor_suffix);
        assert!(
            scan_evm_bytecode_for_selfdestruct(&misaligned),
            "PUSH immediate crossing meta_start must remain unaligned"
        );

        // Executable 0xFF right before valid CBOR metadata is detected immediately.
        let mut ff_before_meta = vec![0x60, 0x00, 0xff];
        ff_before_meta.extend_from_slice(&cbor_suffix);
        assert!(
            scan_evm_bytecode_for_selfdestruct(&ff_before_meta),
            "0xFF immediately before CBOR metadata must be detected"
        );

        assert!(!scan_evm_bytecode_for_selfdestruct(&[]));
    }

    #[test]
    fn selfdestruct_hash_cache_hits_and_zero_hash_bypasses() {
        let clean = [0x60_u8, 0xff, 0x00];
        let bad = [0x60_u8, 0x00, 0xff];
        let clean_hash = keccak256(clean);
        let bad_hash = keccak256(bad);

        assert!(!scan_evm_bytecode_for_selfdestruct_with_hash(
            &clean, clean_hash
        ));
        assert!(!scan_evm_bytecode_for_selfdestruct_with_hash(
            &clean, clean_hash
        ));
        assert!(scan_evm_bytecode_for_selfdestruct_with_hash(&bad, bad_hash));
        assert!(scan_evm_bytecode_for_selfdestruct_with_hash(&bad, bad_hash));

        // Zero code_hash always bypasses cache and never poisons subsequent scans.
        assert!(!scan_evm_bytecode_for_selfdestruct_with_hash(
            &clean,
            B256::ZERO
        ));
        assert!(scan_evm_bytecode_for_selfdestruct_with_hash(
            &bad,
            B256::ZERO
        ));
        assert!(!scan_evm_bytecode_for_selfdestruct_with_hash(
            &[],
            clean_hash
        ));
    }

    #[test]
    fn verify_live_contract_with_hash_matches_verify_live_contract() {
        let target = address!("1000000000000000000000000000000000000001");
        let benign = [0x60_u8, 0x80, 0x60, 0x40, 0x52, 0x00];
        let benign_hash = keccak256(benign);
        let obs = observation(target, &benign, benign_hash);

        let r1 = verify_live_contract(
            &ProxyVerificationMode::None,
            &obs,
            MetamorphicPolicy::RejectSelfDestruct,
            MutableProxyPolicy::PinImplementationStrict,
        )
        .expect("verify_live_contract ok");
        let r2 = verify_live_contract_with_hash(
            &ProxyVerificationMode::None,
            &obs,
            benign_hash,
            MetamorphicPolicy::RejectSelfDestruct,
            MutableProxyPolicy::PinImplementationStrict,
        )
        .expect("verify_live_contract_with_hash ok");
        assert_eq!(r1, r2);

        // Wrong hash fails closed with E3031.
        let mismatch = verify_live_contract_with_hash(
            &ProxyVerificationMode::None,
            &obs,
            B256::repeat_byte(0x11),
            MetamorphicPolicy::RejectSelfDestruct,
            MutableProxyPolicy::PinImplementationStrict,
        );
        assert!(refused_with(&mismatch, DiagCode::E3031));

        // Metamorphic bytecode fails closed with E3033 before E3031.
        let bad = [0x60_u8, 0x00, 0xff];
        let bad_obs = observation(target, &bad, benign_hash);
        let meta_err = verify_live_contract_with_hash(
            &ProxyVerificationMode::None,
            &bad_obs,
            keccak256(bad),
            MetamorphicPolicy::RejectSelfDestruct,
            MutableProxyPolicy::PinImplementationStrict,
        );
        assert!(refused_with(&meta_err, DiagCode::E3033));
    }

    #[test]
    fn diamond_facet_verification_handles_multi_facet_duplicates_and_contradictions() {
        let target = address!("1000000000000000000000000000000000000001");
        let facet_a = address!("2000000000000000000000000000000000000002");
        let facet_b = address!("3000000000000000000000000000000000000003");
        let proxy_code = [0x60_u8, 0x80, 0x60, 0x40, 0x52, 0x00];
        let code_a = [0x60_u8, 0x01, 0x00];
        let code_b = [0x60_u8, 0x02, 0x00];
        let sel_a = [0x11, 0x22, 0x33, 0x44];
        let sel_b = [0x55, 0x66, 0x77, 0x88];
        let sel_unpinned = [0x99, 0xaa, 0xbb, 0xcc];

        let mode = ProxyVerificationMode::Eip2535Diamond {
            selector_facets: vec![
                DiamondFacetPin {
                    selector: sel_b,
                    expected_facet_address: facet_b,
                    expected_facet_codehash: keccak256(code_b),
                },
                DiamondFacetPin {
                    selector: sel_a,
                    expected_facet_address: facet_a,
                    expected_facet_codehash: keccak256(code_a),
                },
            ],
        };

        // Identical duplicate observation for sel_a is accepted; verified_facets preserves pin order.
        let facets_with_identical_dup = [
            ObservedDiamondFacet {
                selector: sel_a,
                facet_address: facet_a,
                facet_runtime_bytecode: code_a.to_vec(),
            },
            ObservedDiamondFacet {
                selector: sel_b,
                facet_address: facet_b,
                facet_runtime_bytecode: code_b.to_vec(),
            },
            ObservedDiamondFacet {
                selector: sel_a,
                facet_address: facet_a,
                facet_runtime_bytecode: code_a.to_vec(),
            },
        ];
        let mut obs = observation(target, &proxy_code, keccak256(proxy_code));
        obs.diamond_facets = &facets_with_identical_dup;
        let receipt = verify_live_contract(
            &mode,
            &obs,
            MetamorphicPolicy::RejectSelfDestruct,
            MutableProxyPolicy::PinImplementationStrict,
        )
        .expect("identical duplicate diamond facet should pass");
        assert_eq!(receipt.verified_facets.len(), 2);
        assert_eq!(
            receipt.verified_facets.first().map(|f| f.selector),
            Some(sel_b)
        );
        assert_eq!(
            receipt.verified_facets.get(1).map(|f| f.selector),
            Some(sel_a)
        );

        // Contradictory bytecode on an unpinned selector still fails closed with E3032.
        let contradictory_facets = [
            ObservedDiamondFacet {
                selector: sel_a,
                facet_address: facet_a,
                facet_runtime_bytecode: code_a.to_vec(),
            },
            ObservedDiamondFacet {
                selector: sel_b,
                facet_address: facet_b,
                facet_runtime_bytecode: code_b.to_vec(),
            },
            ObservedDiamondFacet {
                selector: sel_unpinned,
                facet_address: facet_a,
                facet_runtime_bytecode: code_a.to_vec(),
            },
            ObservedDiamondFacet {
                selector: sel_unpinned,
                facet_address: facet_a,
                facet_runtime_bytecode: code_b.to_vec(),
            },
        ];
        obs.diamond_facets = &contradictory_facets;
        let err = verify_live_contract(
            &mode,
            &obs,
            MetamorphicPolicy::RejectSelfDestruct,
            MutableProxyPolicy::PinImplementationStrict,
        );
        assert!(refused_with(&err, DiagCode::E3032));
    }

    #[test]
    fn diamond_facet_cache_dedups_inline_and_spillover_bit_exact() {
        let target = address!("1000000000000000000000000000000000000001");
        let proxy_code = [0x60_u8, 0x80, 0x60, 0x40, 0x52, 0x00];

        // Inline stack path (<= 8 unique facets: 4 facets across 32 selectors)
        // and spillover path (> 8 unique facets: 12 facets across 48 selectors).
        for (facet_count, selectors_per_facet) in [(4usize, 8usize), (12usize, 4usize)] {
            let mut pins = Vec::new();
            let mut observed = Vec::new();
            for f in 0..facet_count {
                let tag = u8::try_from(f + 1).expect("facet idx fits u8");
                let addr = Address::from([
                    0x40, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, tag,
                ]);
                let code = vec![0x60, tag, 0x60, 0x40, 0x52, 0x00];
                let codehash = keccak256(&code);
                for s in 0..selectors_per_facet {
                    let sel = [
                        0xbe,
                        0xef,
                        u8::try_from(f).expect("u8"),
                        u8::try_from(s).expect("u8"),
                    ];
                    pins.push(DiamondFacetPin {
                        selector: sel,
                        expected_facet_address: addr,
                        expected_facet_codehash: codehash,
                    });
                    observed.push(ObservedDiamondFacet {
                        selector: sel,
                        facet_address: addr,
                        facet_runtime_bytecode: code.clone(),
                    });
                }
            }
            let mode = ProxyVerificationMode::Eip2535Diamond {
                selector_facets: pins.clone(),
            };
            let mut obs = observation(target, &proxy_code, keccak256(proxy_code));
            obs.diamond_facets = &observed;
            let receipt = verify_live_contract(
                &mode,
                &obs,
                MetamorphicPolicy::RejectSelfDestruct,
                MutableProxyPolicy::PinImplementationStrict,
            )
            .expect("valid diamond with repeated facets must pass");
            assert_eq!(
                receipt.verified_facets, pins,
                "verified facets must match pins bit-for-bit for facet_count={facet_count}"
            );
            assert!(
                !receipt.requires_reapproval,
                "exact pin match must not require reapproval"
            );
        }
    }

    #[test]
    fn diamond_facet_cache_never_skips_contradictory_empty_metamorphic_or_eip7702_bytecode() {
        let target = address!("1000000000000000000000000000000000000001");
        let proxy_code = [0x60_u8, 0x80, 0x60, 0x40, 0x52, 0x00];
        let facet_a = address!("2000000000000000000000000000000000000002");
        let delegate = address!("9000000000000000000000000000000000000009");
        let benign = [0x60_u8, 0x01, 0x00];
        let selfdestruct_code = [0x60_u8, 0x00, 0xff];
        let eip7702_code = eip7702_designator_bytes(delegate);
        let sel_1 = [0x01, 0x02, 0x03, 0x04];
        let sel_2 = [0x05, 0x06, 0x07, 0x08];

        let run_pair = |second_code: &[u8], second_pin_code: &[u8]| {
            let mode = ProxyVerificationMode::Eip2535Diamond {
                selector_facets: vec![
                    DiamondFacetPin {
                        selector: sel_1,
                        expected_facet_address: facet_a,
                        expected_facet_codehash: keccak256(benign),
                    },
                    DiamondFacetPin {
                        selector: sel_2,
                        expected_facet_address: facet_a,
                        expected_facet_codehash: keccak256(second_pin_code),
                    },
                ],
            };
            let observed = [
                ObservedDiamondFacet {
                    selector: sel_1,
                    facet_address: facet_a,
                    facet_runtime_bytecode: benign.to_vec(),
                },
                ObservedDiamondFacet {
                    selector: sel_2,
                    facet_address: facet_a,
                    facet_runtime_bytecode: second_code.to_vec(),
                },
            ];
            let mut obs = observation(target, &proxy_code, keccak256(proxy_code));
            obs.diamond_facets = &observed;
            verify_live_contract(
                &mode,
                &obs,
                MetamorphicPolicy::RejectSelfDestruct,
                MutableProxyPolicy::PinImplementationStrict,
            )
        };

        assert!(
            refused_with(
                &run_pair(&selfdestruct_code, &selfdestruct_code),
                DiagCode::E3033
            ),
            "metamorphic bytecode at cached facet address must fail closed with E3033"
        );
        assert!(
            refused_with(&run_pair(&eip7702_code, &eip7702_code), DiagCode::E3034),
            "EIP-7702 bytecode at cached facet address must fail closed with E3034"
        );
        assert!(
            refused_with(&run_pair(&[], &selfdestruct_code), DiagCode::E3032),
            "empty bytecode at cached facet address must fail closed with E3032"
        );
        assert!(
            refused_with(&run_pair(&[0x60_u8, 0x02, 0x00], &benign), DiagCode::E3032),
            "drifted bytecode at cached facet address must fail closed with E3032"
        );
    }

    fn reference_linear_scan_selfdestruct(runtime_bytecode: &[u8]) -> bool {
        let meta_start = candidate_solidity_cbor_metadata_start(runtime_bytecode);
        let mut pc: usize = 0;
        let mut prev_pc: usize = 0;
        while let Some(&opcode) = runtime_bytecode.get(pc) {
            if meta_start == Some(pc)
                && runtime_bytecode
                    .get(prev_pc)
                    .copied()
                    .is_some_and(is_cbor_terminator)
            {
                return false;
            }
            if opcode == 0xFF {
                return true;
            }
            prev_pc = pc;
            pc = pc.saturating_add(opcode_step(opcode));
        }
        false
    }

    #[test]
    fn selfdestruct_local_sync_matches_linear_on_masks_cbor_tail_and_adversarial_push_runs() {
        // 1. Realistic 24 KiB Solidity-shaped bytecode with PUSH20/PUSH32 0xFF masks and PUSH1
        //    inside the 33-byte tail before valid Solidity CBOR metadata containing 0xFF.
        let mut code = Vec::with_capacity(24_640);
        for i in 0..700usize {
            if i % 40 == 5 {
                code.push(0x73); // PUSH20 mask
                code.extend_from_slice(&[0xFF; 20]);
            } else if i % 65 == 17 {
                code.push(0x7F); // PUSH32 type(uint256).max
                code.extend_from_slice(&[0xFF; 32]);
            } else {
                code.extend_from_slice(&[0x60, 0x80, 0x60, 0x40, 0x52, 0x36, 0x10, 0x5b, 0x01]);
            }
            if code.len() >= 24_500 {
                break;
            }
        }
        // Put PUSH1 inside the final 33 bytes before CBOR terminator so the no-PUSH tail shortcut
        // cannot fire and local convergence must resolve `meta_start - 1`.
        code.extend_from_slice(&[0x60, 0x00, 0x60, 0x00, 0xfd]);
        let mut cbor = vec![0xa2, 0x64, b'i', b'p', b'f', b's', 0x58, 0x22, 0x12, 0x20];
        cbor.extend_from_slice(&[0xFF; 32]);
        cbor.extend_from_slice(&[0x64, b's', b'o', b'l', b'c', 0x43, 0x00, 0x08, 0x1a]);
        let cbor_len = u16::try_from(cbor.len()).unwrap_or(0);
        code.extend_from_slice(&cbor);
        code.extend_from_slice(&cbor_len.to_be_bytes());
        assert!(!scan_evm_bytecode_for_selfdestruct(&code));
        assert_eq!(
            scan_evm_bytecode_for_selfdestruct(&code),
            reference_linear_scan_selfdestruct(&code)
        );

        // Executable 0xFF injected just before the PUSH1 tail must be caught.
        let mut with_exec = code.clone();
        let insert_at = with_exec.len().saturating_sub(cbor.len().saturating_add(7));
        with_exec.insert(insert_at, 0xFF);
        assert!(scan_evm_bytecode_for_selfdestruct(&with_exec));
        assert_eq!(
            scan_evm_bytecode_for_selfdestruct(&with_exec),
            reference_linear_scan_selfdestruct(&with_exec)
        );

        // Non-terminator opcode immediately before CBOR metadata (0x5b JUMPDEST) must NOT skip
        // CBOR 0xFF bytes.
        let mut bad_term = code.clone();
        let term_idx = bad_term.len().saturating_sub(cbor.len().saturating_add(3));
        if let Some(slot) = bad_term.get_mut(term_idx) {
            *slot = 0x5b;
        }
        assert_eq!(
            scan_evm_bytecode_for_selfdestruct(&bad_term),
            reference_linear_scan_selfdestruct(&bad_term)
        );

        // 2. Adversarial repeating-PUSH chains (0x60, 0x61, 0x7F) that resist convergence,
        //    both with even and odd lengths and trailing 0xFF.
        for push_op in [0x60_u8, 0x61, 0x7F] {
            for len in [512usize, 513, 4095, 4096] {
                let mut adv = vec![push_op; len];
                adv.push(0xFF);
                assert_eq!(
                    scan_evm_bytecode_for_selfdestruct(&adv),
                    reference_linear_scan_selfdestruct(&adv),
                    "parity mismatch on repeating push_op={push_op:#x} len={len}"
                );
            }
        }

        // 3. Dense alternating `PUSH1 0xFF` stream hitting probe budget fallback.
        let mut dense = Vec::with_capacity(4096);
        for _ in 0..2048 {
            dense.push(0x60);
            dense.push(0xFF);
        }
        assert!(!scan_evm_bytecode_for_selfdestruct(&dense));
        dense.push(0xFF);
        assert!(scan_evm_bytecode_for_selfdestruct(&dense));

        // 4. Truncated PUSH32 filled with 0xFF at EOF and CBOR spanned by PUSH2.
        let mut trunc = vec![0x5b_u8; 300];
        trunc.push(0x7F);
        trunc.extend_from_slice(&[0xFF; 12]);
        assert!(!scan_evm_bytecode_for_selfdestruct(&trunc));
        assert_eq!(
            scan_evm_bytecode_for_selfdestruct(&trunc),
            reference_linear_scan_selfdestruct(&trunc)
        );

        let mut push_spans_cbor = vec![0x5b_u8; 300];
        // PUSH2 at meta_start - 2 consumes the 0x00 at meta_start - 1 AND the first CBOR byte,
        // so the terminator at meta_start - 1 is NOT executable and CBOR must be scanned.
        push_spans_cbor.extend_from_slice(&[0x61, 0x00]);
        push_spans_cbor.extend_from_slice(&cbor);
        push_spans_cbor.extend_from_slice(&cbor_len.to_be_bytes());
        assert_eq!(
            scan_evm_bytecode_for_selfdestruct(&push_spans_cbor),
            reference_linear_scan_selfdestruct(&push_spans_cbor)
        );
    }

    #[test]
    fn selfdestruct_cache_retains_large_working_set_and_preserves_parity() {
        // 512 distinct contracts exceed the legacy 128-slot direct-mapped cache by 4x; verify
        // every clean and malicious contract returns bit-exact results across repeated sweeps.
        let mut contracts: Vec<(Vec<u8>, B256, bool)> = Vec::with_capacity(512);
        for i in 0u32..512 {
            let mut code = vec![0x60, 0x01, 0x60, 0x02, 0x01, 0x63];
            code.extend_from_slice(&i.to_be_bytes());
            let has_sd = i % 17 == 0;
            if has_sd {
                code.push(0xFF);
            } else {
                code.push(0x7F);
                code.extend_from_slice(&[0xFF; 32]);
                code.push(0x00);
            }
            let hash = keccak256(&code);
            contracts.push((code, hash, has_sd));
        }

        // First sweep populates the 4-way set-associative cache; second sweep hits cached entries.
        for _ in 0..2 {
            for (code, hash, expected) in &contracts {
                assert_eq!(
                    scan_evm_bytecode_for_selfdestruct_with_hash(code, *hash),
                    *expected,
                    "selfdestruct scan mismatch for hash {hash}"
                );
            }
        }

        // Also test same-set collision (6 distinct hashes mapped into identical set index) to
        // exercise round-robin eviction without corrupting results.
        let target_set = contracts
            .first()
            .map_or(0, |(_, hash, _)| selfdestruct_cache_set_index(*hash));
        let mut colliding: Vec<(Vec<u8>, B256, bool)> = Vec::new();
        for nonce in 0u32..200_000 {
            let mut code = vec![0x63];
            code.extend_from_slice(&nonce.to_be_bytes());
            let has_sd = colliding.len() % 2 == 1;
            code.push(if has_sd { 0xFF } else { 0x00 });
            let hash = keccak256(&code);
            if selfdestruct_cache_set_index(hash) == target_set {
                colliding.push((code, hash, has_sd));
                if colliding.len() == 6 {
                    break;
                }
            }
        }
        assert_eq!(
            colliding.len(),
            6,
            "expected 6 hashes in the same cache set"
        );
        for _ in 0..3 {
            for (code, hash, expected) in &colliding {
                assert_eq!(
                    scan_evm_bytecode_for_selfdestruct_with_hash(code, *hash),
                    *expected,
                    "collision eviction mismatch for hash {hash}"
                );
            }
        }
    }

    #[test]
    fn large_diamond_verification_handles_64_facets_and_contradictions() {
        let proxy_code = vec![0x60, 0x00, 0x35, 0x00];
        let proxy_hash = keccak256(&proxy_code);
        let mut observed = Vec::with_capacity(256);
        let mut pins = Vec::with_capacity(256);
        for s in 0u32..256 {
            let facet_idx = s % 64;
            let mut addr_bytes = [0u8; 20];
            if let Some(first) = addr_bytes.first_mut() {
                *first = 0xfa;
            }
            if let Some(tail) = addr_bytes.get_mut(16..20) {
                tail.copy_from_slice(&(facet_idx + 1).to_be_bytes());
            }
            let facet_addr = Address::from(addr_bytes);
            let mut code = vec![0x63];
            code.extend_from_slice(&facet_idx.to_be_bytes());
            code.push(0x00);
            let hash = keccak256(&code);
            let selector = (s + 0x0100_0001).to_be_bytes();
            observed.push(ObservedDiamondFacet {
                selector,
                facet_address: facet_addr,
                facet_runtime_bytecode: code,
            });
            pins.push(DiamondFacetPin {
                selector,
                expected_facet_address: facet_addr,
                expected_facet_codehash: hash,
            });
        }
        // Duplicate identical observation for selector 0 must succeed.
        if let Some(first_obs) = observed.first().cloned() {
            observed.push(first_obs);
        }

        let mode = ProxyVerificationMode::Eip2535Diamond {
            selector_facets: pins.clone(),
        };
        let obs = LiveContractObservation {
            address: Address::repeat_byte(0xdd),
            expected_codehash: proxy_hash,
            runtime_bytecode: &proxy_code,
            observed_implementation: None,
            implementation_runtime_bytecode: None,
            unitroller_slot2_address: None,
            diamond_facets: &observed,
        };
        let res = verify_live_contract_with_hash(
            &mode,
            &obs,
            proxy_hash,
            MetamorphicPolicy::RejectSelfDestruct,
            MutableProxyPolicy::PinImplementationStrict,
        );
        assert!(res.is_ok(), "large diamond verification must pass: {res:?}");
        if let Ok(receipt) = res {
            assert_eq!(receipt.verified_facets, pins);
            assert!(!receipt.requires_reapproval);
        }

        // Contradictory bytecode at the same selector must fail with E3032.
        let mut contradictory = observed;
        if let Some(pin32) = pins.get(32) {
            contradictory.push(ObservedDiamondFacet {
                selector: pin32.selector,
                facet_address: pin32.expected_facet_address,
                facet_runtime_bytecode: vec![0x60, 0x2a, 0x00],
            });
        }
        let bad_obs = LiveContractObservation {
            address: Address::repeat_byte(0xdd),
            expected_codehash: proxy_hash,
            runtime_bytecode: &proxy_code,
            observed_implementation: None,
            implementation_runtime_bytecode: None,
            unitroller_slot2_address: None,
            diamond_facets: &contradictory,
        };
        let bad_res = verify_live_contract_with_hash(
            &mode,
            &bad_obs,
            proxy_hash,
            MetamorphicPolicy::RejectSelfDestruct,
            MutableProxyPolicy::PinImplementationStrict,
        );
        assert!(
            matches!(
                bad_res,
                Err(RegistryError::VerificationFailed {
                    code: DiagCode::E3032,
                    ..
                })
            ),
            "expected E3032, got {bad_res:?}"
        );
    }
}
