//! Live bytecode verification, 6-kind proxy resolution, CREATE2 `SELFDESTRUCT` scanner (`E3033`),
//! and EIP-7702 delegated EOA detector (`E3034`).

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

/// Closed enum matching all proxy kinds present in `contracts/manifest.toml`.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed ontology covering all 6 live proxy architectures plus non-proxy"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ProxyKind {
    /// Direct non-proxy deployment (`80/118` in manifest).
    None,
    /// EIP-1967 transparent / UUPS proxy (`22/118`).
    Eip1967,
    /// EIP-1967 beacon proxy (`7/118`).
    Eip1967Beacon,
    /// EIP-1167 minimal clone proxy (`4/118`).
    Eip1167Clone,
    /// EIP-2535 Diamond proxy (`2/118`, e.g., Pendle Router v4).
    Eip2535Diamond,
    /// Compound/Moonwell `Unitroller` (`1/118`).
    CompoundUnitroller,
    /// Compound/Moonwell `MErc20Delegator` (`2/118`).
    CompoundMTokenDelegator,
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

/// Closed verification mode covering all 6 live proxy kinds, direct bytecode, and EIP-7702 EOAs.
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

/// Statically walks EVM runtime bytecode skipping `PUSH1`..`PUSH32` (`0x60..=0x7f`) immediate
/// data bytes and returns `true` iff an executable `SELFDESTRUCT` (`0xFF`) opcode is present.
///
/// Properly skipping push immediates avoids false positives when `0xFF` appears inside constants
/// (such as bitmasks or metadata), while catching real metamorphic `SELFDESTRUCT` traps (`E3033`).
#[must_use]
pub fn scan_evm_bytecode_for_selfdestruct(runtime_bytecode: &[u8]) -> bool {
    let mut pc: usize = 0;
    while let Some(&opcode) = runtime_bytecode.get(pc) {
        if opcode == 0xFF {
            return true;
        }
        let step: usize = if (0x60..=0x7F).contains(&opcode) {
            // PUSH1 (0x60) skips 1 byte -> advance by 1 + 1 = 2; PUSH32 (0x7f) advances by 33.
            usize::from(opcode.wrapping_sub(0x60)).saturating_add(2)
        } else {
            1
        };
        pc = pc.saturating_add(step);
    }
    false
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
    check_metamorphic(
        observed_beacon_address,
        beacon_runtime_bytecode,
        metamorphic_policy,
    )?;
    let actual_hash = keccak256(beacon_runtime_bytecode);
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
/// delegation guard (`E3034`), and all 6 live proxy verification modes (`E3031`/`E3032`).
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
    check_metamorphic(obs.address, obs.runtime_bytecode, metamorphic_policy)?;

    // Guard 3 (E3031): Direct runtime bytecode hash pin check.
    let actual_codehash = keccak256(obs.runtime_bytecode);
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
    }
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
    check_metamorphic(delegate, impl_bytes, metamorphic_policy)?;
    let actual_hash = keccak256(impl_bytes);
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
    check_metamorphic(parsed_target, impl_bytes, metamorphic_policy)?;
    let impl_hash = keccak256(impl_bytes);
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

fn reject_contradictory_diamond_facets(
    obs: &LiveContractObservation<'_>,
) -> Result<(), RegistryError> {
    for (idx, first) in obs.diamond_facets.iter().enumerate() {
        if let Some(rest) = obs.diamond_facets.get(idx.saturating_add(1)..) {
            for other in rest {
                if first.selector == other.selector
                    && (first.facet_address != other.facet_address
                        || first.facet_runtime_bytecode != other.facet_runtime_bytecode)
                {
                    return Err(RegistryError::VerificationFailed {
                        code: DiagCode::E3032,
                        address: obs.address,
                        detail: format!(
                            "contradictory observed Diamond facets for selector 0x{}",
                            hex::encode(first.selector)
                        ),
                    });
                }
            }
        }
    }
    Ok(())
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
    reject_contradictory_diamond_facets(obs)?;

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
        let observed = obs
            .diamond_facets
            .iter()
            .find(|f| f.selector == pin.selector)
            .ok_or_else(|| RegistryError::VerificationFailed {
                code: DiagCode::E3032,
                address: obs.address,
                detail: format!(
                    "missing observed Diamond facet for selector 0x{}",
                    hex::encode(pin.selector)
                ),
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
        check_metamorphic(
            observed.facet_address,
            &observed.facet_runtime_bytecode,
            metamorphic_policy,
        )?;
        let observed_hash = keccak256(&observed.facet_runtime_bytecode);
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

fn check_metamorphic(
    address: Address,
    bytecode: &[u8],
    policy: MetamorphicPolicy,
) -> Result<(), RegistryError> {
    if policy == MetamorphicPolicy::RejectSelfDestruct
        && scan_evm_bytecode_for_selfdestruct(bytecode)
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
    check_metamorphic(impl_addr, impl_bytes, metamorphic_policy)?;
    let actual_impl_hash = keccak256(impl_bytes);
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
