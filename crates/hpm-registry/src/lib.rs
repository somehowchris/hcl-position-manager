#![doc = include_str!("../README.md")]

//! Content-addressed contract registry (`contracts/manifest.toml`), SHA-256 ABI integrity
//! loader, and deterministic live bytecode + 6-kind proxy verification engine.
//!
//! Strictly separates four orthogonal identity commitments (zero conflation):
//! 1. `abi_sha256` (SHA-256 of canonical JSON ABI file)
//! 2. `codehash` (`keccak256` of runtime bytecode at `address`)
//! 3. `proxy_kind` & `implementation` (resolved proxy target across all 6 live proxy modes)
//! 4. `implementation_codehash` (or per-selector EIP-2535 Diamond facet codehashes)
//!
//! Includes static bytecode guards for CREATE2 metamorphic `SELFDESTRUCT` (`E3033`) and
//! unexpected EIP-7702 delegated EOAs (`E3034`).

pub mod manifest;
pub mod registry;
pub mod verify;

pub use manifest::{ContractEntry, ManifestFile, StandardEntry};
pub use registry::{
    AbiSelectorIndex, ContractRef, ContractRegistry, LazyAbiHandle, RegistryError, VerifiedContract,
};
pub use verify::{
    COMPOUND_UNITROLLER_IMPL_SLOT, COMPTROLLER_IMPL_SELECTOR, DiamondFacetPin, EIP1967_BEACON_SLOT,
    EIP1967_IMPLEMENTATION_SLOT, EIP7702_DESIGNATOR_PREFIX, FACET_ADDRESS_SELECTOR,
    IMPLEMENTATION_SELECTOR, LiveContractObservation, LiveVerificationReceipt, MutableProxyPolicy,
    ObservedDiamondFacet, ProxyKind, ProxyVerificationMode, eip7702_designator_bytes,
    eip7702_designator_codehash, extract_eip1167_clone_target, extract_eip7702_delegate,
    is_empty_or_zero_codehash, scan_evm_bytecode_for_selfdestruct,
    scan_evm_bytecode_for_selfdestruct_with_hash, verify_beacon_runtime_bytecode,
    verify_eip7702_designator_bytes, verify_live_contract, verify_live_contract_with_hash,
};
