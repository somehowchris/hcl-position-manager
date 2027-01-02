//! Step 1: context pinning (`FC-01`, `FC-08`) and pre-state contract and proxy verification
//! (`FC-02`).
#![deny(clippy::arithmetic_side_effects)]

use std::collections::btree_map::Entry as BTreeEntry;
use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{Address, B256, KECCAK256_EMPTY, U256, keccak256};
use hashbrown::{HashMap, HashSet};
use hpm_domain::{DiagCode, ExecutionId, MetamorphicPolicy};
use hpm_execution_ir::{IrError, LoweredBundle, SealedCodePin, SealedProxyExpectation};
use hpm_registry::{
    COMPOUND_UNITROLLER_IMPL_SLOT, DiamondFacetPin, EIP1967_BEACON_SLOT,
    EIP1967_IMPLEMENTATION_SLOT, FACET_ADDRESS_SELECTOR, IMPLEMENTATION_SELECTOR,
    LiveContractObservation, LiveVerificationReceipt, MutableProxyPolicy, ObservedDiamondFacet,
    ProxyVerificationMode, eip7702_designator_codehash, extract_eip1167_clone_target,
    extract_eip7702_delegate, is_empty_or_zero_codehash,
    scan_evm_bytecode_for_selfdestruct_with_hash, verify::PrecompileClass,
    verify_eip7702_designator_bytes, verify_live_contract_with_hash,
};
use hpm_rpc::SnapshotHeader;

use super::observe::static_view_address;
use super::request::{ContractVerificationSpec, RegistryEnforcement, SimulationRequest};
use crate::chain_rules::SimulationBlockMode;
use crate::db::{ShardedMap, SimAccountInfo, SimBackendDb, SimBytecode, SimStateRead};
use crate::error::SimError;
use crate::replay::Evm2ReplaySession;

struct CachedReceipt {
    address: Address,
    verified_codehash: B256,
    verified_implementation: Option<Address>,
    verified_impl_codehash: Option<B256>,
    verified_facets: Box<[DiamondFacetPin]>,
    requires_reapproval: bool,
}

impl CachedReceipt {
    fn from_receipt(receipt: &LiveVerificationReceipt) -> Self {
        Self {
            address: receipt.address,
            verified_codehash: receipt.verified_codehash,
            verified_implementation: receipt.verified_implementation,
            verified_impl_codehash: receipt.verified_impl_codehash,
            verified_facets: receipt.verified_facets.iter().copied().collect(),
            requires_reapproval: receipt.requires_reapproval,
        }
    }

    fn to_receipt(&self) -> LiveVerificationReceipt {
        LiveVerificationReceipt {
            address: self.address,
            verified_codehash: self.verified_codehash,
            verified_implementation: self.verified_implementation,
            verified_impl_codehash: self.verified_impl_codehash,
            verified_facets: self.verified_facets.to_vec(),
            requires_reapproval: self.requires_reapproval,
        }
    }
}

#[derive(Clone, Copy)]
enum CachedEip7702 {
    None,
    Delegated(Address),
}

impl CachedEip7702 {
    const fn from_option(delegate: Option<Address>) -> Self {
        match delegate {
            Some(addr) => Self::Delegated(addr),
            None => Self::None,
        }
    }

    const fn into_option(self) -> Option<Address> {
        match self {
            Self::Delegated(addr) => Some(addr),
            Self::None => None,
        }
    }
}

/// Full EVM block-environment key binding cached EIP-1967 Beacon `implementation()` static views
/// strictly to one immutable L0 block hash and every block-context opcode (`NUMBER`, `TIMESTAMP`,
/// `BASEFEE`, `CHAINID`, `COINBASE`, `PREVRANDAO`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct BeaconViewKey {
    block_hash: B256,
    block_number: u64,
    timestamp: u64,
    base_fee: u64,
    chain_id: u64,
    beneficiary: Address,
    prevrandao: B256,
    beacon_addr: Address,
}

impl BeaconViewKey {
    #[inline]
    const fn from_session(
        block_hash: B256,
        session: &Evm2ReplaySession<'_, SimBackendDb>,
        beacon_addr: Address,
    ) -> Self {
        let sim = session.chain_sim();
        Self {
            block_hash,
            block_number: sim.block_number(),
            timestamp: sim.timestamp(),
            base_fee: sim.base_fee(),
            chain_id: sim.chain().chain_id().0,
            beneficiary: sim.beneficiary(),
            prevrandao: sim.prevrandao(),
            beacon_addr,
        }
    }
}

#[derive(Clone, Copy)]
enum CachedCleanCode {
    Generic,
    Eip1167Clone(Address),
}

impl CachedCleanCode {
    const fn from_clone_target(target: Option<Address>) -> Self {
        match target {
            Some(addr) => Self::Eip1167Clone(addr),
            None => Self::Generic,
        }
    }

    const fn clone_target(self) -> Option<Address> {
        match self {
            Self::Eip1167Clone(addr) => Some(addr),
            Self::Generic => None,
        }
    }
}

#[derive(Default)]
struct LocalPrestateCache {
    receipts: HashMap<B256, CachedReceipt>,
    verified_beacon_codes: HashSet<(Address, B256)>,
    beacon_impls: HashMap<Address, Address>,
    verified_impl_codes: HashMap<Address, B256>,
    /// Verified non-empty, non-EIP-7702, metamorphic-clean runtime codehashes.
    verified_clean_codes: HashMap<B256, CachedCleanCode>,
    /// Single-entry MRU slot avoiding 32-byte `B256` hashing across homogeneous proxy/pool fleets.
    last_clean_code: Option<(B256, CachedCleanCode)>,
    duplicate_spec_addrs: HashSet<Address>,
}

/// Thread-safe batch-scoped cache of pre-state contract, beacon, and EIP-7702 verification
/// results on one immutable pinned `L0` block hash (`FC-02`, `FC-08`).
///
/// Strictly scoped to a single multi-candidate simulation batch; every key embeds the pinned
/// `block_hash` (and effective block number, timestamp, base fee, chain id, beneficiary, and
/// prevrandao for view-call proxy probes) so cached entries are 100% lossless and can never leak
/// across blocks or policies.
#[derive(Default)]
pub(super) struct PreStateVerificationCache {
    eip7702_delegates: ShardedMap<(B256, Address), CachedEip7702>,
    verified_beacons: ShardedMap<B256, (Address, B256)>,
    verified_beacon_codes: ShardedMap<(B256, Address, B256, u8), ()>,
    beacon_impls: ShardedMap<BeaconViewKey, Address>,
    verified_impl_codes: ShardedMap<(B256, Address, u8), B256>,
    verified_clean_codes: ShardedMap<(B256, B256, u8), CachedCleanCode>,
    verified_contracts: ShardedMap<B256, CachedReceipt>,
}

impl PreStateVerificationCache {
    #[must_use]
    pub(super) fn new() -> Self {
        Self::default()
    }

    fn get_eip7702_delegate(&self, block_hash: B256, address: Address) -> Option<CachedEip7702> {
        self.eip7702_delegates
            .get_with(&(block_hash, address), |v| *v)
    }

    fn insert_eip7702_delegate(
        &self,
        block_hash: B256,
        address: Address,
        delegate: Option<Address>,
    ) {
        self.eip7702_delegates
            .insert((block_hash, address), CachedEip7702::from_option(delegate));
    }
}

struct PrestateCaches<'a> {
    local: &'a mut LocalPrestateCache,
    batch: Option<&'a PreStateVerificationCache>,
}

impl PrestateCaches<'_> {
    fn get_clean_code(
        &mut self,
        block_hash: B256,
        codehash: B256,
        meta_tag: u8,
    ) -> Option<CachedCleanCode> {
        if let Some((last_hash, last_entry)) = self.local.last_clean_code
            && last_hash == codehash
        {
            return Some(last_entry);
        }
        if let Some(&entry) = self.local.verified_clean_codes.get(&codehash) {
            self.local.last_clean_code = Some((codehash, entry));
            return Some(entry);
        }
        if let Some(batch) = self.batch
            && let Some(entry) = batch
                .verified_clean_codes
                .get_with(&(block_hash, codehash, meta_tag), |v| *v)
        {
            self.local.verified_clean_codes.insert(codehash, entry);
            self.local.last_clean_code = Some((codehash, entry));
            return Some(entry);
        }
        None
    }

    fn insert_clean_code(
        &mut self,
        block_hash: B256,
        codehash: B256,
        meta_tag: u8,
        entry: CachedCleanCode,
    ) {
        self.local.verified_clean_codes.insert(codehash, entry);
        self.local.last_clean_code = Some((codehash, entry));
        if let Some(batch) = self.batch {
            batch
                .verified_clean_codes
                .insert((block_hash, codehash, meta_tag), entry);
        }
    }
}

pub(super) struct PreStateVerification {
    pub(super) bundle_pins: BTreeMap<Address, B256>,
    pub(super) receipts: Vec<LiveVerificationReceipt>,
    pub(super) verified_beacons: Vec<(Address, B256)>,
    pub(super) verified_eip7702_delegates: BTreeMap<Address, B256>,
}

pub(super) fn merge_verified_codehashes(
    mut verified: BTreeMap<Address, B256>,
    verification_receipts: &[LiveVerificationReceipt],
    verified_beacons: &[(Address, B256)],
) -> Result<BTreeMap<Address, B256>, SimError> {
    for &(beacon_addr, beacon_hash) in verified_beacons {
        match verified.entry(beacon_addr) {
            BTreeEntry::Occupied(entry) => {
                let pinned_beacon = *entry.get();
                if pinned_beacon != beacon_hash {
                    return Err(SimError::VerificationFailed {
                        code: DiagCode::E3032,
                        address: beacon_addr,
                        detail: format!(
                            "observed EIP-1967 Beacon codehash {beacon_hash} contradicts sealed pin {pinned_beacon}"
                        ),
                    });
                }
            }
            BTreeEntry::Vacant(slot) => {
                slot.insert(beacon_hash);
            }
        }
    }
    let mut seen_impls = [(Address::ZERO, B256::ZERO); 4];
    let mut seen_impl_len = 0usize;
    for receipt in verification_receipts {
        // FC-02: NEVER let a request-level receipt silently overwrite an already-sealed bundle pin!
        match verified.entry(receipt.address) {
            BTreeEntry::Occupied(entry) => {
                let pinned = *entry.get();
                if pinned != receipt.verified_codehash {
                    return Err(SimError::VerificationFailed {
                        code: DiagCode::E3032,
                        address: receipt.address,
                        detail: format!(
                            "observed runtime codehash {} contradicts sealed bundle pin {pinned}",
                            receipt.verified_codehash
                        ),
                    });
                }
            }
            BTreeEntry::Vacant(slot) => {
                slot.insert(receipt.verified_codehash);
            }
        }
        if let (Some(impl_addr), Some(impl_hash)) = (
            receipt.verified_implementation,
            receipt.verified_impl_codehash,
        ) {
            let already_seen = seen_impls
                .get(..seen_impl_len)
                .is_some_and(|s| s.contains(&(impl_addr, impl_hash)));
            if !already_seen {
                match verified.entry(impl_addr) {
                    BTreeEntry::Occupied(entry) => {
                        let pinned_impl = *entry.get();
                        if pinned_impl != impl_hash {
                            return Err(SimError::VerificationFailed {
                                code: DiagCode::E3032,
                                address: impl_addr,
                                detail: format!(
                                    "observed proxy implementation codehash {impl_hash} contradicts sealed pin {pinned_impl}"
                                ),
                            });
                        }
                    }
                    BTreeEntry::Vacant(slot) => {
                        slot.insert(impl_hash);
                    }
                }
                if let Some(dst) = seen_impls.get_mut(seen_impl_len) {
                    *dst = (impl_addr, impl_hash);
                    seen_impl_len = seen_impl_len.saturating_add(1);
                }
            }
        }
        for receipt_facet in &receipt.verified_facets {
            match verified.entry(receipt_facet.expected_facet_address) {
                BTreeEntry::Occupied(entry) => {
                    let pinned_facet = *entry.get();
                    if pinned_facet != receipt_facet.expected_facet_codehash {
                        return Err(SimError::VerificationFailed {
                            code: DiagCode::E3032,
                            address: receipt_facet.expected_facet_address,
                            detail: format!(
                                "observed Diamond facet codehash {} contradicts sealed pin {pinned_facet}",
                                receipt_facet.expected_facet_codehash
                            ),
                        });
                    }
                }
                BTreeEntry::Vacant(slot) => {
                    slot.insert(receipt_facet.expected_facet_codehash);
                }
            }
        }
    }
    Ok(verified)
}

fn validate_db_pinned_header(
    db_hdr: SnapshotHeader,
    req_hdr: SnapshotHeader,
) -> Result<(), SimError> {
    if db_hdr.chain != req_hdr.chain {
        return Err(SimError::ContextMismatch(format!(
            "state DB chain {} != request header chain {}",
            db_hdr.chain, req_hdr.chain
        )));
    }
    if db_hdr.block_hash != req_hdr.block_hash {
        return Err(SimError::ReorgDetected {
            expected: req_hdr.block_hash,
            observed: db_hdr.block_hash,
        });
    }
    if db_hdr.block_number != req_hdr.block_number
        || db_hdr.parent_hash != req_hdr.parent_hash
        || db_hdr.state_root != req_hdr.state_root
        || db_hdr.timestamp != req_hdr.timestamp
        || db_hdr.base_fee_per_gas != req_hdr.base_fee_per_gas
        || db_hdr.excess_blob_gas != req_hdr.excess_blob_gas
        || db_hdr.prevrandao != req_hdr.prevrandao
    {
        return Err(SimError::ContextMismatch(format!(
            "E5010-FC08-HEADER: state DB pinned header (block #{}, state_root {}, base_fee {}, excess_blob_gas {:?}, prevrandao {:?}) diverges from request header (block #{}, state_root {}, base_fee {}, excess_blob_gas {:?}, prevrandao {:?})",
            db_hdr.block_number,
            db_hdr.state_root,
            db_hdr.base_fee_per_gas,
            db_hdr.excess_blob_gas,
            db_hdr.prevrandao,
            req_hdr.block_number,
            req_hdr.state_root,
            req_hdr.base_fee_per_gas,
            req_hdr.excess_blob_gas,
            req_hdr.prevrandao
        )));
    }
    Ok(())
}

pub(super) fn validate_bundle_context(
    bundle: &LoweredBundle,
    req: &SimulationRequest<'_>,
    backend: &SimBackendDb,
) -> Result<ExecutionId, SimError> {
    // FC-01/FC-02/FC-07/FC-10: Validate all structural sealing invariants on the bundle FIRST!
    bundle.validate_sealed_invariants()?;

    if backend.has_nonce_overrides() {
        return Err(SimError::ContextMismatch(
            "FC-08: caller known_nonces override is forbidden on live ErpcForkDb; nonces must be fetched via EIP-1898 pinned eth_getTransactionCount".to_owned(),
        ));
    }
    if bundle.chain != req.header.chain {
        return Err(SimError::ContextMismatch(format!(
            "bundle chain {} != header chain {}",
            bundle.chain, req.header.chain
        )));
    }
    if bundle.block_ref.hash != req.header.block_hash {
        return Err(SimError::ReorgDetected {
            expected: bundle.block_ref.hash,
            observed: req.header.block_hash,
        });
    }
    let expected_block_ref = req.header.to_block_ref();
    if bundle.block_ref != expected_block_ref {
        return Err(SimError::ContextMismatch(format!(
            "bundle block_ref ({:?}) != request header block_ref ({expected_block_ref:?})",
            bundle.block_ref
        )));
    }
    // FC-08: Bind the simulation state backend's pinned header strictly to `req.header` so a DB
    // captured at block A can NEVER certify a bundle pinned to block B!
    if let Some(db_hdr) = backend.pinned_header() {
        validate_db_pinned_header(*db_hdr, req.header)?;
    }
    match req.block_mode {
        SimulationBlockMode::HistoricalReplay => {
            let Some(header_randao) = req.header.prevrandao else {
                return Err(SimError::ContextMismatch(
                    "FC-08: HistoricalReplay requires pinned SnapshotHeader.prevrandao (mix_hash)"
                        .to_owned(),
                ));
            };
            if req.prevrandao != header_randao {
                return Err(SimError::ContextMismatch(format!(
                    "FC-08: request prevrandao {} diverges from pinned SnapshotHeader.prevrandao {header_randao}",
                    req.prevrandao
                )));
            }
        }
        SimulationBlockMode::HypotheticalChildBlock {
            next_block_number,
            next_timestamp,
            ..
        } => {
            if next_block_number <= req.header.block_number || next_timestamp < req.header.timestamp
            {
                return Err(SimError::ContextMismatch(format!(
                    "HypotheticalChildBlock ({next_block_number} @ {next_timestamp}) must advance past pinned header ({} @ {})",
                    req.header.block_number, req.header.timestamp
                )));
            }
        }
    }
    let expected_mandate_hash = req.mandate.canonical_hash();
    if bundle.mandate_hash != expected_mandate_hash {
        return Err(SimError::ContextMismatch(format!(
            "bundle mandate_hash {} != request mandate hash {expected_mandate_hash}",
            bundle.mandate_hash
        )));
    }
    let execution_id = bundle.compute_execution_id();
    if let Some(expected_exec_id) = req.expected_execution_id
        && execution_id != expected_exec_id
    {
        return Err(IrError::ExecutionIdMismatch {
            approved: expected_exec_id,
            candidate: execution_id,
        }
        .into());
    }
    Ok(execution_id)
}

fn sealed_proxy_to_verification_mode<D: SimStateRead>(
    state: &D,
    pin: &SealedCodePin,
) -> Result<ProxyVerificationMode, SimError> {
    match &pin.proxy {
        SealedProxyExpectation::None => Ok(ProxyVerificationMode::None),
        SealedProxyExpectation::Eip1967 {
            expected_impl_codehash,
            ..
        } => Ok(ProxyVerificationMode::Eip1967 {
            expected_impl_codehash: *expected_impl_codehash,
        }),
        SealedProxyExpectation::Eip1967Beacon {
            expected_impl_codehash,
            ..
        } => Ok(ProxyVerificationMode::Eip1967Beacon {
            expected_impl_codehash: *expected_impl_codehash,
        }),
        SealedProxyExpectation::Eip1167Clone {
            expected_impl_codehash,
            ..
        } => Ok(ProxyVerificationMode::Eip1167Clone {
            expected_impl_codehash: *expected_impl_codehash,
        }),
        SealedProxyExpectation::Eip2535Diamond { selector_facets } => {
            let known: Option<HashSet<[u8; 4]>> = (pin.invoked_selectors.len() > 16
                && selector_facets.len() > 16)
                .then(|| selector_facets.iter().map(|f| f.selector).collect());
            for sel in &pin.invoked_selectors {
                let present = known.as_ref().map_or_else(
                    || selector_facets.iter().any(|f| f.selector == *sel),
                    |set| set.contains(sel),
                );
                if !present {
                    return Err(SimError::VerificationFailed {
                        code: DiagCode::E3032,
                        address: pin.address,
                        detail: format!(
                            "sealed Diamond pin missing facet expectation for invoked selector 0x{}",
                            hex::encode(sel)
                        ),
                    });
                }
            }
            Ok(ProxyVerificationMode::Eip2535Diamond {
                selector_facets: selector_facets
                    .iter()
                    .map(|f| DiamondFacetPin {
                        selector: f.selector,
                        expected_facet_address: f.expected_facet_address,
                        expected_facet_codehash: f.expected_facet_codehash,
                    })
                    .collect(),
            })
        }
        SealedProxyExpectation::CompoundMTokenDelegator {
            expected_impl_codehash,
            ..
        } => Ok(ProxyVerificationMode::CompoundMTokenDelegator {
            expected_impl_codehash: *expected_impl_codehash,
        }),
        SealedProxyExpectation::CompoundUnitroller {
            expected_impl_codehash,
            ..
        } => Ok(ProxyVerificationMode::CompoundUnitroller {
            expected_impl_codehash: *expected_impl_codehash,
        }),
        SealedProxyExpectation::Eip7702DelegatedEoa {
            expected_delegate_address,
            expected_delegate_codehash,
        } => {
            let expected_designator_hash = eip7702_designator_codehash(*expected_delegate_address);
            if pin.expected_runtime_codehash != expected_designator_hash {
                return Err(SimError::VerificationFailed {
                    code: DiagCode::E3034,
                    address: pin.address,
                    detail: format!(
                        "sealed EIP-7702 expected_runtime_codehash {} != designator hash {expected_designator_hash} for delegate {expected_delegate_address}",
                        pin.expected_runtime_codehash
                    ),
                });
            }
            let (code, _) = read_account_bytecode_and_hash(state, pin.address)?;
            let _ = verify_eip7702_designator_bytes(
                pin.address,
                code.original_byte_slice(),
                *expected_delegate_address,
            )
            .map_err(|e| SimError::VerificationFailed {
                code: DiagCode::E3034,
                address: pin.address,
                detail: e.to_string(),
            })?;
            Ok(ProxyVerificationMode::Eip7702DelegatedEoa {
                expected_delegate_codehash: *expected_delegate_codehash,
            })
        }
    }
}

pub(super) const fn expected_sealed_impl_address(
    proxy: &SealedProxyExpectation,
) -> Option<Address> {
    match proxy {
        SealedProxyExpectation::Eip1967 {
            expected_impl_address,
            ..
        }
        | SealedProxyExpectation::Eip1967Beacon {
            expected_impl_address,
            ..
        }
        | SealedProxyExpectation::Eip1167Clone {
            expected_impl_address,
            ..
        }
        | SealedProxyExpectation::CompoundMTokenDelegator {
            expected_impl_address,
            ..
        }
        | SealedProxyExpectation::CompoundUnitroller {
            expected_impl_address,
            ..
        } => *expected_impl_address,
        SealedProxyExpectation::Eip7702DelegatedEoa {
            expected_delegate_address,
            ..
        } => Some(*expected_delegate_address),
        SealedProxyExpectation::None | SealedProxyExpectation::Eip2535Diamond { .. } => None,
    }
}

fn beacon_cache_key(
    block_hash: B256,
    proxy_address: Address,
    exp_beacon: Address,
    exp_beacon_hash: B256,
    metamorphic: MetamorphicPolicy,
) -> B256 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"hpm.prestate.beacon.v1");
    hasher.update(block_hash.as_slice());
    hasher.update(proxy_address.as_slice());
    hasher.update(exp_beacon.as_slice());
    hasher.update(exp_beacon_hash.as_slice());
    hasher.update(&[metamorphic_tag(metamorphic)]);
    B256::from(*hasher.finalize().as_bytes())
}

fn has_cached_verified_beacon_code(
    block_hash: B256,
    actual_beacon: Address,
    exp_beacon: Address,
    exp_beacon_hash: B256,
    meta_tag: u8,
    local_cache: &mut Option<&mut LocalPrestateCache>,
    batch_cache: Option<&PreStateVerificationCache>,
) -> bool {
    if exp_beacon.is_zero()
        || actual_beacon != exp_beacon
        || is_empty_or_zero_codehash(exp_beacon_hash)
    {
        return false;
    }
    if local_cache.as_deref().is_some_and(|local| {
        local
            .verified_beacon_codes
            .contains(&(actual_beacon, exp_beacon_hash))
    }) {
        return true;
    }
    if batch_cache.is_some_and(|cache| {
        cache
            .verified_beacon_codes
            .get_with(
                &(block_hash, actual_beacon, exp_beacon_hash, meta_tag),
                |()| (),
            )
            .is_some()
    }) {
        if let Some(local) = local_cache.as_deref_mut() {
            local
                .verified_beacon_codes
                .insert((actual_beacon, exp_beacon_hash));
        }
        return true;
    }
    false
}

fn record_verified_beacon_code(
    block_hash: B256,
    actual_beacon: Address,
    verified_hash: B256,
    meta_tag: u8,
    local_cache: Option<&mut LocalPrestateCache>,
    batch_cache: Option<&PreStateVerificationCache>,
) {
    if let Some(local) = local_cache {
        local
            .verified_beacon_codes
            .insert((actual_beacon, verified_hash));
    }
    if let Some(cache) = batch_cache {
        cache
            .verified_beacon_codes
            .insert((block_hash, actual_beacon, verified_hash, meta_tag), ());
    }
}

/// Verifies intermediate EIP-1967 Beacon address and runtime bytecode for BOTH sealed pins and
/// request-level [`ContractVerificationSpec`] entries (`FC-02`).
#[expect(
    clippy::too_many_arguments,
    reason = "internal helper verifying one EIP-1967 Beacon contract with optional session/batch caches"
)]
fn verify_eip1967_beacon_contract<D: SimStateRead>(
    state: &D,
    chain_id: hpm_domain::ChainId,
    proxy_address: Address,
    expected_beacon_address: Option<Address>,
    expected_beacon_codehash: Option<B256>,
    req: &SimulationRequest<'_>,
    mut local_cache: Option<&mut LocalPrestateCache>,
    batch_cache: Option<&PreStateVerificationCache>,
) -> Result<(Address, B256), SimError> {
    let manifest_contract = req
        .registry
        .and_then(|r| r.get_by_address(chain_id, proxy_address))
        .filter(|c| c.proxy_kind == hpm_registry::ProxyKind::Eip1967Beacon);

    let resolved_beacon_addr =
        expected_beacon_address.or_else(|| manifest_contract.and_then(|c| c.beacon_address));
    let resolved_beacon_hash =
        expected_beacon_codehash.or_else(|| manifest_contract.and_then(|c| c.beacon_codehash));

    let (Some(exp_beacon), Some(exp_beacon_hash)) = (resolved_beacon_addr, resolved_beacon_hash)
    else {
        return Err(SimError::VerificationFailed {
            code: DiagCode::E3032,
            address: proxy_address,
            detail: "FC-02: Eip1967Beacon verification MUST specify both expected_beacon_address and expected_beacon_codehash".to_owned(),
        });
    };

    if let Some(mc) = manifest_contract {
        mc.validate_beacon_pin(Some(exp_beacon), Some(exp_beacon_hash))
            .map_err(|e| SimError::VerificationFailed {
                code: DiagCode::E3032,
                address: proxy_address,
                detail: e.to_string(),
            })?;
    }

    let cache_key = batch_cache.map(|_| {
        beacon_cache_key(
            req.header.block_hash,
            proxy_address,
            exp_beacon,
            exp_beacon_hash,
            req.mandate.metamorphic,
        )
    });
    if let (Some(cache), Some(key)) = (batch_cache, cache_key)
        && let Some(cached) = cache.verified_beacons.get_with(&key, |v| *v)
    {
        return Ok(cached);
    }

    let beacon_slot = U256::from_be_bytes(EIP1967_BEACON_SLOT.0);
    let beacon_val = state.storage_at(proxy_address, beacon_slot)?;
    let actual_beacon = Address::from_word(B256::from(beacon_val.to_be_bytes::<32>()));
    let meta_tag = metamorphic_tag(req.mandate.metamorphic);

    if has_cached_verified_beacon_code(
        req.header.block_hash,
        actual_beacon,
        exp_beacon,
        exp_beacon_hash,
        meta_tag,
        &mut local_cache,
        batch_cache,
    ) {
        let verified = (actual_beacon, exp_beacon_hash);
        if let (Some(cache), Some(key)) = (batch_cache, cache_key) {
            cache.verified_beacons.insert(key, verified);
        }
        return Ok(verified);
    }

    let (beacon_code, cached_beacon_hash) = read_account_bytecode_and_hash(state, actual_beacon)?;
    let beacon_bytes = beacon_code.original_byte_slice();
    let actual_beacon_hash = if let Some(verified_hash) = try_verify_beacon_with_cached_hash(
        actual_beacon,
        exp_beacon,
        exp_beacon_hash,
        beacon_bytes,
        cached_beacon_hash,
        req.mandate.metamorphic,
    ) {
        record_verified_beacon_code(
            req.header.block_hash,
            actual_beacon,
            verified_hash,
            meta_tag,
            local_cache,
            batch_cache,
        );
        verified_hash
    } else {
        hpm_registry::verify_beacon_runtime_bytecode(
            proxy_address,
            actual_beacon,
            exp_beacon,
            exp_beacon_hash,
            beacon_bytes,
            req.mandate.metamorphic,
        )
        .map_err(|e| SimError::VerificationFailed {
            code: DiagCode::E3032,
            address: proxy_address,
            detail: e.to_string(),
        })?
    };
    let verified = (actual_beacon, actual_beacon_hash);
    if let (Some(cache), Some(key)) = (batch_cache, cache_key) {
        cache.verified_beacons.insert(key, verified);
    }
    Ok(verified)
}

#[inline]
fn metamorphic_clean(bytes: &[u8], code_hash: B256, policy: MetamorphicPolicy) -> bool {
    policy != MetamorphicPolicy::RejectSelfDestruct
        || !scan_evm_bytecode_for_selfdestruct_with_hash(bytes, code_hash)
}

/// Happy-path verifier for an EIP-1967 Beacon contract reusing the `SimBytecode`-verified
/// `actual_beacon_hash` (avoids re-running `keccak256` on up to 24 KiB of beacon runtime code).
/// Returns `None` on any guard failure so the caller delegates to `verify_beacon_runtime_bytecode`
/// for exact canonical `DiagCode` and error messages.
#[inline]
fn try_verify_beacon_with_cached_hash(
    actual_beacon: Address,
    exp_beacon: Address,
    exp_beacon_hash: B256,
    beacon_bytes: &[u8],
    actual_beacon_hash: B256,
    metamorphic: MetamorphicPolicy,
) -> Option<B256> {
    if exp_beacon.is_zero()
        || actual_beacon.is_zero()
        || actual_beacon != exp_beacon
        || is_empty_or_zero_codehash(exp_beacon_hash)
        || beacon_bytes.is_empty()
        || extract_eip7702_delegate(beacon_bytes).is_some()
        || !metamorphic_clean(beacon_bytes, actual_beacon_hash, metamorphic)
        || actual_beacon_hash != exp_beacon_hash
    {
        return None;
    }
    Some(actual_beacon_hash)
}

fn verify_sealed_code_pin(
    session: &mut Evm2ReplaySession<'_, SimBackendDb>,
    chain_id: hpm_domain::ChainId,
    pin: &SealedCodePin,
    req: &SimulationRequest<'_>,
    caches: &mut PrestateCaches<'_>,
) -> Result<(LiveVerificationReceipt, Option<(Address, B256)>), SimError> {
    let mode = sealed_proxy_to_verification_mode(&session.state_view(), pin)?;
    if let Some(registry) = req.registry {
        registry
            .validate_proxy_mode_for_address(chain_id, pin.address, &mode)
            .map_err(|e| SimError::VerificationFailed {
                code: DiagCode::E3032,
                address: pin.address,
                detail: e.to_string(),
            })?;
    }

    let (expected_beacon_address, expected_beacon_codehash, verified_beacon) =
        if let SealedProxyExpectation::Eip1967Beacon {
            expected_beacon_address,
            expected_beacon_codehash,
            ..
        } = &pin.proxy
        {
            let beacon_pin = verify_eip1967_beacon_contract(
                &session.state_view(),
                chain_id,
                pin.address,
                *expected_beacon_address,
                *expected_beacon_codehash,
                req,
                Some(caches.local),
                caches.batch,
            )?;
            (
                *expected_beacon_address,
                *expected_beacon_codehash,
                Some(beacon_pin),
            )
        } else {
            (None, None, None)
        };

    let spec = ContractVerificationSpec {
        address: pin.address,
        expected_codehash: pin.expected_runtime_codehash,
        mode,
        proxy_policy: MutableProxyPolicy::PinImplementationStrict,
        expected_beacon_address,
        expected_beacon_codehash,
    };
    let resolved_beacon = verified_beacon.map(|(addr, _)| addr);
    let receipt = run_single_contract_verification(session, &spec, req, resolved_beacon, caches)?;

    if let Some(exp_addr) = expected_sealed_impl_address(&pin.proxy)
        && receipt.verified_implementation != Some(exp_addr)
    {
        return Err(SimError::VerificationFailed {
            code: DiagCode::E3032,
            address: pin.address,
            detail: format!(
                "sealed proxy implementation address mismatch: expected {exp_addr}, observed {:?}",
                receipt.verified_implementation
            ),
        });
    }

    Ok((receipt, verified_beacon))
}

fn lookup_eip7702_delegate<D: SimStateRead>(
    state: &D,
    block_hash: B256,
    address: Address,
    batch_cache: Option<&PreStateVerificationCache>,
) -> Result<Option<Address>, SimError> {
    if let Some(cache) = batch_cache
        && let Some(cached) = cache.get_eip7702_delegate(block_hash, address)
    {
        return Ok(cached.into_option());
    }
    let Some(info) = state.basic_account(address)? else {
        if let Some(cache) = batch_cache {
            cache.insert_eip7702_delegate(block_hash, address, None);
        }
        return Ok(None);
    };
    let delegate = if let Some(code) = info.code {
        code.eip7702_address().or_else(|| {
            (code.len() == 23)
                .then(|| extract_eip7702_delegate(code.original_byte_slice()))
                .flatten()
        })
    } else if info.is_empty_code_hash() {
        None
    } else {
        let code = state.code_by_hash(info.code_hash)?;
        code.eip7702_address().or_else(|| {
            (code.len() == 23)
                .then(|| extract_eip7702_delegate(code.original_byte_slice()))
                .flatten()
        })
    };
    if let Some(cache) = batch_cache {
        cache.insert_eip7702_delegate(block_hash, address, delegate);
    }
    Ok(delegate)
}

fn is_declared_eip7702_delegation(
    bundle: &LoweredBundle,
    req: &SimulationRequest<'_>,
    addr: Address,
) -> bool {
    bundle.sealed_code_pins.iter().any(|p| {
        p.address == addr && matches!(p.proxy, SealedProxyExpectation::Eip7702DelegatedEoa { .. })
    }) || req.contract_checks.iter().any(|c| {
        c.address == addr && matches!(c.mode, ProxyVerificationMode::Eip7702DelegatedEoa { .. })
    })
}

fn check_unexpected_eip7702_delegations<D: SimStateRead>(
    state: &D,
    bundle: &LoweredBundle,
    req: &SimulationRequest<'_>,
    managed_custody: &BTreeSet<Address>,
    batch_cache: Option<&PreStateVerificationCache>,
) -> Result<(), SimError> {
    let has_declared_7702 = bundle
        .sealed_code_pins
        .iter()
        .any(|p| matches!(p.proxy, SealedProxyExpectation::Eip7702DelegatedEoa { .. }))
        || req
            .contract_checks
            .iter()
            .any(|c| matches!(c.mode, ProxyVerificationMode::Eip7702DelegatedEoa { .. }));
    let mut watch_list = Vec::with_capacity(
        managed_custody
            .len()
            .saturating_add(req.allowed_recipients.len())
            .saturating_add(1),
    );
    watch_list.extend(managed_custody.iter().copied());
    watch_list.push(bundle.target_address);
    watch_list.extend(req.allowed_recipients.iter().copied());
    watch_list.sort_unstable();
    watch_list.dedup();
    let declared_7702: Option<HashSet<Address>> =
        (has_declared_7702 && watch_list.len() > 8).then(|| {
            let mut set = HashSet::new();
            for p in &bundle.sealed_code_pins {
                if matches!(p.proxy, SealedProxyExpectation::Eip7702DelegatedEoa { .. }) {
                    set.insert(p.address);
                }
            }
            for c in &req.contract_checks {
                if matches!(c.mode, ProxyVerificationMode::Eip7702DelegatedEoa { .. }) {
                    set.insert(c.address);
                }
            }
            set
        });
    let block_hash = req.header.block_hash;
    for addr in watch_list {
        let is_declared = declared_7702.as_ref().map_or_else(
            || has_declared_7702 && is_declared_eip7702_delegation(bundle, req, addr),
            |set| set.contains(&addr),
        );
        if is_declared {
            continue;
        }
        if let Some(delegate) = lookup_eip7702_delegate(state, block_hash, addr, batch_cache)? {
            return Err(SimError::VerificationFailed {
                code: DiagCode::E3034,
                address: addr,
                detail: format!("unexpected EIP-7702 delegation to {delegate} on account {addr}"),
            });
        }
    }
    Ok(())
}

fn collect_bundle_code_pins(bundle: &LoweredBundle) -> Result<BTreeMap<Address, B256>, SimError> {
    let mut bundle_pins: BTreeMap<Address, B256> = bundle
        .verified_codehashes
        .iter()
        .map(|(&addr, &hash)| (addr, hash))
        .collect();
    for (&addr, &hash) in &bundle.verified_impl_codehashes {
        if let Some(&prev) = bundle_pins.get(&addr)
            && prev != hash
        {
            return Err(SimError::VerificationFailed {
                code: DiagCode::E3031,
                address: addr,
                detail: format!("contradictory bundle codehash pins for {addr}: {prev} vs {hash}"),
            });
        }
        bundle_pins.insert(addr, hash);
    }
    for pin in &bundle.sealed_code_pins {
        if let Some(&prev) = bundle_pins.get(&pin.address)
            && prev != pin.expected_runtime_codehash
        {
            return Err(SimError::VerificationFailed {
                code: DiagCode::E3031,
                address: pin.address,
                detail: format!(
                    "sealed_code_pins runtime hash {} contradicts verified_codehashes pin {prev}",
                    pin.expected_runtime_codehash
                ),
            });
        }
        bundle_pins.insert(pin.address, pin.expected_runtime_codehash);
    }
    Ok(bundle_pins)
}

fn push_unique_verified_beacon(
    verified_beacons: &mut Vec<(Address, B256)>,
    beacon: (Address, B256),
) {
    if !verified_beacons.contains(&beacon) {
        verified_beacons.push(beacon);
    }
}

fn collect_duplicate_spec_addrs(
    bundle: &LoweredBundle,
    req: &SimulationRequest<'_>,
) -> HashSet<Address> {
    let total = bundle
        .sealed_code_pins
        .len()
        .saturating_add(req.contract_checks.len());
    if total <= 1 {
        return HashSet::new();
    }
    let mut seen = HashSet::with_capacity(total);
    let mut dups = HashSet::new();
    for pin in &bundle.sealed_code_pins {
        if !seen.insert(pin.address) {
            dups.insert(pin.address);
        }
    }
    for spec in &req.contract_checks {
        if !seen.insert(spec.address) {
            dups.insert(spec.address);
        }
    }
    dups
}

pub(super) fn verify_pre_state_contracts(
    session: &mut Evm2ReplaySession<'_, SimBackendDb>,
    bundle: &LoweredBundle,
    req: &SimulationRequest<'_>,
    managed_custody: &BTreeSet<Address>,
    batch_cache: Option<&PreStateVerificationCache>,
) -> Result<PreStateVerification, SimError> {
    if req.registry_enforcement == RegistryEnforcement::RequireManifestForCertification
        && req.registry.is_none()
    {
        return Err(SimError::VerificationFailed {
            code: DiagCode::E3032,
            address: bundle.target_address,
            detail: "FC-02: strict certification requires a loaded ContractRegistry (req.registry == None); set RegistryEnforcement::AllowUnregisteredDryRun for unregistered dry-runs".to_owned(),
        });
    }
    check_unexpected_eip7702_delegations(
        &session.state_view(),
        bundle,
        req,
        managed_custody,
        batch_cache,
    )?;
    let bundle_pins = collect_bundle_code_pins(bundle)?;

    let estimated_receipts = bundle
        .sealed_code_pins
        .len()
        .saturating_add(req.contract_checks.len())
        .max(bundle_pins.len());
    let mut receipts = Vec::with_capacity(estimated_receipts);
    let mut verified_beacons = Vec::new();
    let mut verified_eip7702_delegates = BTreeMap::new();
    let mut sealed_pin_addrs = HashSet::with_capacity(bundle.sealed_code_pins.len());
    let mut local_cache = LocalPrestateCache {
        duplicate_spec_addrs: if batch_cache.is_none() {
            collect_duplicate_spec_addrs(bundle, req)
        } else {
            HashSet::new()
        },
        ..LocalPrestateCache::default()
    };
    let mut caches = PrestateCaches {
        local: &mut local_cache,
        batch: batch_cache,
    };

    // 1. Verify EVERY sealed `SealedCodePin` first with strict policy (cannot be suppressed,
    //    and cannot downgrade manifest proxy constraints!).
    for pin in &bundle.sealed_code_pins {
        sealed_pin_addrs.insert(pin.address);
        let (receipt, beacon_pin) =
            verify_sealed_code_pin(session, bundle.chain.chain_id(), pin, req, &mut caches)?;
        if let Some(beacon) = beacon_pin {
            push_unique_verified_beacon(&mut verified_beacons, beacon);
        }
        if matches!(
            pin.proxy,
            SealedProxyExpectation::Eip7702DelegatedEoa { .. }
        ) && let Some(delegate_hash) = receipt.verified_impl_codehash
        {
            verified_eip7702_delegates.insert(receipt.address, delegate_hash);
        }
        receipts.push(receipt);
    }

    // 2. Run every request-level verification spec, rejecting ANY contradiction against sealed
    //    bundle pins or manifest proxy constraints (`FC-02`).
    for spec in &req.contract_checks {
        verify_request_contract_spec(
            session,
            bundle.chain.chain_id(),
            &bundle_pins,
            &sealed_pin_addrs,
            spec,
            req,
            &mut caches,
            &mut receipts,
            &mut verified_beacons,
            &mut verified_eip7702_delegates,
        )?;
    }

    // 3. INDEPENDENTLY verify remaining sealed bundle pins in `verified_codehashes` /
    //    `verified_impl_codehashes` directly against pre-state bytecode AND manifest proxy rules!
    verify_remaining_bundle_pins(
        session,
        bundle.chain.chain_id(),
        &bundle_pins,
        &sealed_pin_addrs,
        req,
        &mut caches,
        &mut receipts,
    )?;

    Ok(PreStateVerification {
        bundle_pins,
        receipts,
        verified_beacons,
        verified_eip7702_delegates,
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper verifying one request-level ContractVerificationSpec against bundle pins and manifest rules"
)]
fn verify_request_contract_spec(
    session: &mut Evm2ReplaySession<'_, SimBackendDb>,
    chain_id: hpm_domain::ChainId,
    bundle_pins: &BTreeMap<Address, B256>,
    sealed_pin_addrs: &HashSet<Address>,
    spec: &ContractVerificationSpec,
    req: &SimulationRequest<'_>,
    caches: &mut PrestateCaches<'_>,
    receipts: &mut Vec<LiveVerificationReceipt>,
    verified_beacons: &mut Vec<(Address, B256)>,
    verified_eip7702_delegates: &mut BTreeMap<Address, B256>,
) -> Result<(), SimError> {
    if let Some(&pinned_hash) = bundle_pins.get(&spec.address)
        && spec.expected_codehash != pinned_hash
    {
        return Err(SimError::VerificationFailed {
            code: DiagCode::E3031,
            address: spec.address,
            detail: format!(
                "request contract_check expected_codehash {} contradicts sealed bundle pin {pinned_hash}",
                spec.expected_codehash
            ),
        });
    }
    if sealed_pin_addrs.contains(&spec.address)
        && spec.proxy_policy != MutableProxyPolicy::PinImplementationStrict
    {
        return Err(SimError::VerificationFailed {
            code: DiagCode::E3032,
            address: spec.address,
            detail: "request contract_check cannot weaken MutableProxyPolicy on a sealed_code_pin"
                .to_owned(),
        });
    }
    if let Some(registry) = req.registry {
        registry
            .validate_proxy_mode_for_address(chain_id, spec.address, &spec.mode)
            .map_err(|e| SimError::VerificationFailed {
                code: DiagCode::E3032,
                address: spec.address,
                detail: e.to_string(),
            })?;
    }
    let resolved_beacon = if matches!(spec.mode, ProxyVerificationMode::Eip1967Beacon { .. }) {
        let beacon_pin = verify_eip1967_beacon_contract(
            &session.state_view(),
            chain_id,
            spec.address,
            spec.expected_beacon_address,
            spec.expected_beacon_codehash,
            req,
            Some(caches.local),
            caches.batch,
        )?;
        push_unique_verified_beacon(verified_beacons, beacon_pin);
        Some(beacon_pin.0)
    } else {
        None
    };
    let receipt = run_single_contract_verification(session, spec, req, resolved_beacon, caches)?;
    if let (Some(impl_addr), Some(impl_hash)) = (
        receipt.verified_implementation,
        receipt.verified_impl_codehash,
    ) && let Some(&pinned_impl) = bundle_pins.get(&impl_addr)
        && impl_hash != pinned_impl
    {
        return Err(SimError::VerificationFailed {
            code: DiagCode::E3032,
            address: impl_addr,
            detail: format!(
                "resolved proxy implementation {impl_addr} codehash {impl_hash} contradicts sealed bundle pin {pinned_impl}"
            ),
        });
    }
    if matches!(spec.mode, ProxyVerificationMode::Eip7702DelegatedEoa { .. })
        && let Some(delegate_hash) = receipt.verified_impl_codehash
    {
        verified_eip7702_delegates.insert(receipt.address, delegate_hash);
    }
    receipts.push(receipt);
    Ok(())
}

fn verify_remaining_bundle_pins(
    session: &mut Evm2ReplaySession<'_, SimBackendDb>,
    chain_id: hpm_domain::ChainId,
    bundle_pins: &BTreeMap<Address, B256>,
    sealed_pin_addrs: &HashSet<Address>,
    req: &SimulationRequest<'_>,
    caches: &mut PrestateCaches<'_>,
    receipts: &mut Vec<LiveVerificationReceipt>,
) -> Result<(), SimError> {
    let already_receipted: Option<HashSet<Address>> =
        (!req.contract_checks.is_empty()).then(|| {
            let mut set = HashSet::with_capacity(receipts.len());
            for r in receipts.iter() {
                set.insert(r.address);
            }
            set
        });
    for (&addr, &expected_hash) in bundle_pins {
        if sealed_pin_addrs.contains(&addr)
            || already_receipted
                .as_ref()
                .is_some_and(|set| set.contains(&addr))
        {
            continue;
        }
        if let Some(registry) = req.registry {
            registry
                .validate_proxy_mode_for_address(chain_id, addr, &ProxyVerificationMode::None)
                .map_err(|e| SimError::VerificationFailed {
                    code: DiagCode::E3032,
                    address: addr,
                    detail: e.to_string(),
                })?;
            if req.registry_enforcement == RegistryEnforcement::RequireManifestForCertification
                && let Some(entry) = registry.get_by_address(chain_id, addr)
                && entry.codehash != expected_hash
            {
                return Err(SimError::VerificationFailed {
                    code: DiagCode::E3031,
                    address: addr,
                    detail: format!(
                        "bundle codehash pin {expected_hash:#x} for manifest contract '{}' ({addr}) disagrees with manifest codehash {:#x}",
                        entry.id, entry.codehash
                    ),
                });
            }
        }
        let spec = ContractVerificationSpec {
            address: addr,
            expected_codehash: expected_hash,
            mode: ProxyVerificationMode::None,
            proxy_policy: MutableProxyPolicy::PinImplementationStrict,
            expected_beacon_address: None,
            expected_beacon_codehash: None,
        };
        let receipt = run_single_contract_verification(session, &spec, req, None, caches)?;
        receipts.push(receipt);
    }
    Ok(())
}

struct ProxyProbeResult {
    observed_impl: Option<Address>,
    impl_code: Option<(SimBytecode, B256)>,
    unitroller_slot2: Option<Address>,
    diamond_facets: Vec<ObservedDiamondFacet>,
}

pub(super) const fn encode_facet_address_calldata(selector: [u8; 4]) -> [u8; 36] {
    let [a0, a1, a2, a3] = FACET_ADDRESS_SELECTOR;
    let [s0, s1, s2, s3] = selector;
    [
        a0, a1, a2, a3, s0, s1, s2, s3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0,
    ]
}

fn probe_proxy_state(
    session: &mut Evm2ReplaySession<'_, SimBackendDb>,
    spec: &ContractVerificationSpec,
    runtime_bytes: &[u8],
    resolved_beacon: Option<Address>,
) -> Result<ProxyProbeResult, SimError> {
    let mut res = ProxyProbeResult {
        observed_impl: None,
        impl_code: None,
        unitroller_slot2: None,
        diamond_facets: Vec::new(),
    };
    match &spec.mode {
        // Plain code, and an account the node runs natively: the code and address are the
        // whole identity.
        ProxyVerificationMode::None | ProxyVerificationMode::NativePrecompile { .. } => {}
        ProxyVerificationMode::Eip1967 { .. } => {
            let slot_u256 = U256::from_be_bytes(EIP1967_IMPLEMENTATION_SLOT.0);
            let slot_val = session.state_view().storage_at(spec.address, slot_u256)?;
            let impl_addr = Address::from_word(B256::from(slot_val.to_be_bytes::<32>()));
            res.observed_impl = Some(impl_addr);
            if !impl_addr.is_zero() {
                let code_and_hash =
                    read_account_bytecode_and_hash(&session.state_view(), impl_addr)?;
                res.impl_code = Some(code_and_hash);
            }
        }
        ProxyVerificationMode::Eip1967Beacon { .. } => {
            let beacon_addr = if let Some(addr) = resolved_beacon {
                addr
            } else {
                let beacon_slot = U256::from_be_bytes(EIP1967_BEACON_SLOT.0);
                let beacon_val = session.state_view().storage_at(spec.address, beacon_slot)?;
                Address::from_word(B256::from(beacon_val.to_be_bytes::<32>()))
            };
            if !beacon_addr.is_zero() {
                let impl_addr =
                    static_view_address(session, beacon_addr, &IMPLEMENTATION_SELECTOR)?;
                res.observed_impl = Some(impl_addr);
                if !impl_addr.is_zero() {
                    let code_and_hash =
                        read_account_bytecode_and_hash(&session.state_view(), impl_addr)?;
                    res.impl_code = Some(code_and_hash);
                }
            }
        }
        ProxyVerificationMode::Eip1167Clone { .. } => {
            if let Some(target) = extract_eip1167_clone_target(runtime_bytes) {
                res.observed_impl = Some(target);
                let code_and_hash = read_account_bytecode_and_hash(&session.state_view(), target)?;
                res.impl_code = Some(code_and_hash);
            }
        }
        ProxyVerificationMode::CompoundMTokenDelegator { .. } => {
            let impl_addr = static_view_address(session, spec.address, &IMPLEMENTATION_SELECTOR)?;
            res.observed_impl = Some(impl_addr);
            if !impl_addr.is_zero() {
                let code_and_hash =
                    read_account_bytecode_and_hash(&session.state_view(), impl_addr)?;
                res.impl_code = Some(code_and_hash);
            }
        }
        ProxyVerificationMode::CompoundUnitroller { .. } => {
            let slot2 = U256::from_be_bytes(COMPOUND_UNITROLLER_IMPL_SLOT.0);
            let slot2_val = session.state_view().storage_at(spec.address, slot2)?;
            let slot2_addr = Address::from_word(B256::from(slot2_val.to_be_bytes::<32>()));
            res.unitroller_slot2 = Some(slot2_addr);
            let call_addr = static_view_address(
                session,
                spec.address,
                &hpm_registry::COMPTROLLER_IMPL_SELECTOR,
            )?;
            res.observed_impl = Some(call_addr);
            if !call_addr.is_zero() {
                let code_and_hash =
                    read_account_bytecode_and_hash(&session.state_view(), call_addr)?;
                res.impl_code = Some(code_and_hash);
            }
        }
        ProxyVerificationMode::Eip2535Diamond { selector_facets } => {
            for pin in selector_facets {
                let calldata = encode_facet_address_calldata(pin.selector);
                let facet_addr = static_view_address(session, spec.address, &calldata)?;
                let (facet_code, _) =
                    read_account_bytecode_and_hash(&session.state_view(), facet_addr)?;
                res.diamond_facets.push(ObservedDiamondFacet {
                    selector: pin.selector,
                    facet_address: facet_addr,
                    facet_runtime_bytecode: facet_code.original_byte_slice().to_vec(),
                });
            }
        }
        ProxyVerificationMode::Eip7702DelegatedEoa { .. } => {
            if let Some(delegate) = extract_eip7702_delegate(runtime_bytes) {
                res.observed_impl = Some(delegate);
                let code_and_hash =
                    read_account_bytecode_and_hash(&session.state_view(), delegate)?;
                res.impl_code = Some(code_and_hash);
            }
        }
    }
    Ok(res)
}

fn try_verify_single_impl_cached(
    spec: &ContractVerificationSpec,
    actual_codehash: B256,
    expected_impl_codehash: B256,
    probe: &ProxyProbeResult,
    metamorphic: MetamorphicPolicy,
) -> Option<LiveVerificationReceipt> {
    if is_empty_or_zero_codehash(expected_impl_codehash) {
        return None;
    }
    let impl_addr = probe.observed_impl?;
    if impl_addr.is_zero() {
        return None;
    }
    let (impl_code, actual_impl_hash) = probe.impl_code.as_ref()?;
    let impl_bytes = impl_code.original_byte_slice();
    if impl_bytes.is_empty()
        || extract_eip7702_delegate(impl_bytes).is_some()
        || !metamorphic_clean(impl_bytes, *actual_impl_hash, metamorphic)
    {
        return None;
    }
    let drifted = *actual_impl_hash != expected_impl_codehash;
    if drifted && spec.proxy_policy == MutableProxyPolicy::PinImplementationStrict {
        return None;
    }
    Some(LiveVerificationReceipt {
        address: spec.address,
        verified_codehash: actual_codehash,
        verified_implementation: Some(impl_addr),
        verified_impl_codehash: Some(*actual_impl_hash),
        verified_facets: Vec::new(),
        requires_reapproval: drifted,
    })
}

fn try_verify_eip7702_cached(
    spec: &ContractVerificationSpec,
    observed_codehash: B256,
    delegate: Address,
    probe: &ProxyProbeResult,
    metamorphic: MetamorphicPolicy,
) -> Option<LiveVerificationReceipt> {
    let ProxyVerificationMode::Eip7702DelegatedEoa {
        expected_delegate_codehash,
    } = &spec.mode
    else {
        return None;
    };
    if delegate.is_zero()
        || observed_codehash != spec.expected_codehash
        || probe
            .observed_impl
            .is_some_and(|obs_impl| obs_impl != delegate)
        || is_empty_or_zero_codehash(*expected_delegate_codehash)
    {
        return None;
    }
    let (impl_code, actual_impl_hash) = probe.impl_code.as_ref()?;
    let impl_bytes = impl_code.original_byte_slice();
    if impl_bytes.is_empty()
        || extract_eip7702_delegate(impl_bytes).is_some()
        || !metamorphic_clean(impl_bytes, *actual_impl_hash, metamorphic)
        || *actual_impl_hash != *expected_delegate_codehash
    {
        return None;
    }
    Some(LiveVerificationReceipt {
        address: spec.address,
        verified_codehash: observed_codehash,
        verified_implementation: Some(delegate),
        verified_impl_codehash: Some(*actual_impl_hash),
        verified_facets: Vec::new(),
        requires_reapproval: false,
    })
}

/// Happy-path verifier for all 6 single-implementation / EIP-7702 proxy modes reusing the
/// `SimBytecode`-verified `observed_codehash` and `probe.impl_code` hash (zero redundant
/// `keccak256` on up to 24 KiB implementation bytecodes). Returns `None` on any guard failure so
/// callers fall back to [`verify_live_contract_with_hash`] for exact canonical diagnostics.
fn try_verify_proxy_with_cached_hashes(
    spec: &ContractVerificationSpec,
    runtime_bytes: &[u8],
    observed_codehash: B256,
    probe: &ProxyProbeResult,
    metamorphic: MetamorphicPolicy,
) -> Option<LiveVerificationReceipt> {
    if runtime_bytes.is_empty() || is_empty_or_zero_codehash(spec.expected_codehash) {
        return None;
    }
    if let Some(delegate) = extract_eip7702_delegate(runtime_bytes) {
        return try_verify_eip7702_cached(spec, observed_codehash, delegate, probe, metamorphic);
    }
    if matches!(spec.mode, ProxyVerificationMode::Eip7702DelegatedEoa { .. })
        || !metamorphic_clean(runtime_bytes, observed_codehash, metamorphic)
        || observed_codehash != spec.expected_codehash
    {
        return None;
    }
    match &spec.mode {
        ProxyVerificationMode::Eip1967 {
            expected_impl_codehash,
        }
        | ProxyVerificationMode::Eip1967Beacon {
            expected_impl_codehash,
        }
        | ProxyVerificationMode::CompoundMTokenDelegator {
            expected_impl_codehash,
        } => try_verify_single_impl_cached(
            spec,
            observed_codehash,
            *expected_impl_codehash,
            probe,
            metamorphic,
        ),
        ProxyVerificationMode::CompoundUnitroller {
            expected_impl_codehash,
        } => {
            let slot2_impl = probe.unitroller_slot2?;
            if slot2_impl.is_zero()
                || probe
                    .observed_impl
                    .is_some_and(|call_impl| call_impl != slot2_impl)
            {
                return None;
            }
            try_verify_single_impl_cached(
                spec,
                observed_codehash,
                *expected_impl_codehash,
                probe,
                metamorphic,
            )
        }
        ProxyVerificationMode::Eip1167Clone {
            expected_impl_codehash,
        } => {
            let parsed_target = extract_eip1167_clone_target(runtime_bytes)?;
            if parsed_target.is_zero()
                || probe
                    .observed_impl
                    .is_some_and(|obs_impl| obs_impl != parsed_target)
            {
                return None;
            }
            try_verify_single_impl_cached(
                spec,
                observed_codehash,
                *expected_impl_codehash,
                probe,
                metamorphic,
            )
        }
        ProxyVerificationMode::None => Some(LiveVerificationReceipt {
            address: spec.address,
            verified_codehash: observed_codehash,
            verified_implementation: None,
            verified_impl_codehash: None,
            verified_facets: Vec::new(),
            requires_reapproval: false,
        }),
        ProxyVerificationMode::NativePrecompile { .. }
        | ProxyVerificationMode::Eip2535Diamond { .. }
        | ProxyVerificationMode::Eip7702DelegatedEoa { .. } => None,
    }
}

const fn metamorphic_tag(policy: MetamorphicPolicy) -> u8 {
    match policy {
        MetamorphicPolicy::RejectSelfDestruct => 0,
        MetamorphicPolicy::AllowExplicitlyWaived => 1,
    }
}

const fn mutable_proxy_tag(policy: MutableProxyPolicy) -> u8 {
    match policy {
        MutableProxyPolicy::PinImplementationStrict => 0,
        MutableProxyPolicy::AllowUpgradedWithReapproval => 1,
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal cache key helper binds every view-environment and verification-policy dimension"
)]
fn verification_cache_key(
    block_hash: B256,
    effective_block_number: u64,
    effective_timestamp: u64,
    chain_id: u64,
    beneficiary: Address,
    prevrandao: B256,
    spec: &ContractVerificationSpec,
    metamorphic: MetamorphicPolicy,
    resolved_beacon: Option<Address>,
) -> B256 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"hpm.prestate.contract.v2");
    hasher.update(block_hash.as_slice());
    hasher.update(&effective_block_number.to_be_bytes());
    hasher.update(&effective_timestamp.to_be_bytes());
    hasher.update(&chain_id.to_be_bytes());
    hasher.update(beneficiary.as_slice());
    hasher.update(prevrandao.as_slice());
    hasher.update(spec.address.as_slice());
    hasher.update(spec.expected_codehash.as_slice());
    hasher.update(&[
        metamorphic_tag(metamorphic),
        mutable_proxy_tag(spec.proxy_policy),
    ]);
    if let Some(beacon) = resolved_beacon {
        hasher.update(&[1]);
        hasher.update(beacon.as_slice());
    } else {
        hasher.update(&[0]);
    }
    match &spec.mode {
        ProxyVerificationMode::None => {
            hasher.update(&[0]);
        }
        ProxyVerificationMode::Eip1967 {
            expected_impl_codehash,
        } => {
            hasher.update(&[1]);
            hasher.update(expected_impl_codehash.as_slice());
        }
        ProxyVerificationMode::Eip1967Beacon {
            expected_impl_codehash,
        } => {
            hasher.update(&[2]);
            hasher.update(expected_impl_codehash.as_slice());
        }
        ProxyVerificationMode::Eip1167Clone {
            expected_impl_codehash,
        } => {
            hasher.update(&[3]);
            hasher.update(expected_impl_codehash.as_slice());
        }
        ProxyVerificationMode::Eip2535Diamond { selector_facets } => {
            hasher.update(&[4]);
            hasher.update(
                &u64::try_from(selector_facets.len())
                    .unwrap_or(u64::MAX)
                    .to_be_bytes(),
            );
            for facet in selector_facets {
                hasher.update(&facet.selector);
                hasher.update(facet.expected_facet_address.as_slice());
                hasher.update(facet.expected_facet_codehash.as_slice());
            }
        }
        ProxyVerificationMode::CompoundMTokenDelegator {
            expected_impl_codehash,
        } => {
            hasher.update(&[5]);
            hasher.update(expected_impl_codehash.as_slice());
        }
        ProxyVerificationMode::CompoundUnitroller {
            expected_impl_codehash,
        } => {
            hasher.update(&[6]);
            hasher.update(expected_impl_codehash.as_slice());
        }
        ProxyVerificationMode::Eip7702DelegatedEoa {
            expected_delegate_codehash,
        } => {
            hasher.update(&[7]);
            hasher.update(expected_delegate_codehash.as_slice());
        }
        ProxyVerificationMode::NativePrecompile { class } => {
            hasher.update(&[8]);
            let class_tag: u8 = match class {
                PrecompileClass::B20 => 1,
            };
            hasher.update(&[class_tag]);
        }
    }
    B256::from(*hasher.finalize().as_bytes())
}

const fn expected_single_impl_hash(mode: &ProxyVerificationMode) -> Option<B256> {
    match mode {
        ProxyVerificationMode::Eip1967 {
            expected_impl_codehash,
        }
        | ProxyVerificationMode::Eip1967Beacon {
            expected_impl_codehash,
        }
        | ProxyVerificationMode::Eip1167Clone {
            expected_impl_codehash,
        }
        | ProxyVerificationMode::CompoundMTokenDelegator {
            expected_impl_codehash,
        }
        | ProxyVerificationMode::CompoundUnitroller {
            expected_impl_codehash,
        } => Some(*expected_impl_codehash),
        ProxyVerificationMode::None
        | ProxyVerificationMode::NativePrecompile { .. }
        | ProxyVerificationMode::Eip2535Diamond { .. }
        | ProxyVerificationMode::Eip7702DelegatedEoa { .. } => None,
    }
}

fn resolve_beacon_impl_cached(
    session: &mut Evm2ReplaySession<'_, SimBackendDb>,
    block_hash: B256,
    beacon_addr: Address,
    caches: &mut PrestateCaches<'_>,
) -> Result<Address, SimError> {
    if let Some(&cached) = caches.local.beacon_impls.get(&beacon_addr) {
        return Ok(cached);
    }
    let view_key = BeaconViewKey::from_session(block_hash, session, beacon_addr);
    if let Some(batch) = caches.batch
        && let Some(cached) = batch.beacon_impls.get_with(&view_key, |v| *v)
    {
        caches.local.beacon_impls.insert(beacon_addr, cached);
        return Ok(cached);
    }
    let impl_addr = static_view_address(session, beacon_addr, &IMPLEMENTATION_SELECTOR)?;
    if !impl_addr.is_zero() {
        caches.local.beacon_impls.insert(beacon_addr, impl_addr);
        if let Some(batch) = caches.batch {
            batch.beacon_impls.insert(view_key, impl_addr);
        }
    }
    Ok(impl_addr)
}

fn resolve_verified_impl_codehash(
    session: &Evm2ReplaySession<'_, SimBackendDb>,
    block_hash: B256,
    impl_addr: Address,
    metamorphic: MetamorphicPolicy,
    caches: &mut PrestateCaches<'_>,
) -> Result<Option<B256>, SimError> {
    if impl_addr.is_zero() {
        return Ok(None);
    }
    if let Some(&cached_hash) = caches.local.verified_impl_codes.get(&impl_addr) {
        return Ok(Some(cached_hash));
    }
    let meta_tag = metamorphic_tag(metamorphic);
    if let Some(batch) = caches.batch
        && let Some(cached_hash) = batch
            .verified_impl_codes
            .get_with(&(block_hash, impl_addr, meta_tag), |v| *v)
    {
        caches
            .local
            .verified_impl_codes
            .insert(impl_addr, cached_hash);
        return Ok(Some(cached_hash));
    }
    let (impl_code, actual_impl_hash) =
        read_account_bytecode_and_hash(&session.state_view(), impl_addr)?;
    let impl_bytes = impl_code.original_byte_slice();
    if impl_bytes.is_empty()
        || extract_eip7702_delegate(impl_bytes).is_some()
        || !metamorphic_clean(impl_bytes, actual_impl_hash, metamorphic)
    {
        return Ok(None);
    }
    caches
        .local
        .verified_impl_codes
        .insert(impl_addr, actual_impl_hash);
    if let Some(batch) = caches.batch {
        batch
            .verified_impl_codes
            .insert((block_hash, impl_addr, meta_tag), actual_impl_hash);
    }
    Ok(Some(actual_impl_hash))
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal fast-path helper resolving and verifying shared proxy implementations"
)]
fn try_verify_proxy_impl_fast(
    session: &mut Evm2ReplaySession<'_, SimBackendDb>,
    spec: &ContractVerificationSpec,
    observed_codehash: B256,
    expected_impl_codehash: B256,
    resolved_beacon: Option<Address>,
    clone_target: Option<Address>,
    req: &SimulationRequest<'_>,
    caches: &mut PrestateCaches<'_>,
) -> Result<Option<LiveVerificationReceipt>, SimError> {
    if is_empty_or_zero_codehash(expected_impl_codehash) {
        return Ok(None);
    }
    let block_hash = req.header.block_hash;
    let impl_addr = match &spec.mode {
        ProxyVerificationMode::Eip1967 { .. } => {
            let slot_val = session.state_view().storage_at(
                spec.address,
                U256::from_be_bytes(EIP1967_IMPLEMENTATION_SLOT.0),
            )?;
            Address::from_word(B256::from(slot_val.to_be_bytes::<32>()))
        }
        ProxyVerificationMode::Eip1967Beacon { .. } => {
            let beacon_addr = if let Some(addr) = resolved_beacon {
                addr
            } else {
                let val = session
                    .state_view()
                    .storage_at(spec.address, U256::from_be_bytes(EIP1967_BEACON_SLOT.0))?;
                Address::from_word(B256::from(val.to_be_bytes::<32>()))
            };
            if beacon_addr.is_zero() {
                return Ok(None);
            }
            resolve_beacon_impl_cached(session, block_hash, beacon_addr, caches)?
        }
        ProxyVerificationMode::Eip1167Clone { .. } => match clone_target {
            Some(target) => target,
            None => return Ok(None),
        },
        ProxyVerificationMode::CompoundMTokenDelegator { .. } => {
            static_view_address(session, spec.address, &IMPLEMENTATION_SELECTOR)?
        }
        ProxyVerificationMode::CompoundUnitroller { .. } => {
            let slot2_val = session.state_view().storage_at(
                spec.address,
                U256::from_be_bytes(COMPOUND_UNITROLLER_IMPL_SLOT.0),
            )?;
            let slot2_addr = Address::from_word(B256::from(slot2_val.to_be_bytes::<32>()));
            if slot2_addr.is_zero() {
                return Ok(None);
            }
            let call_addr = static_view_address(
                session,
                spec.address,
                &hpm_registry::COMPTROLLER_IMPL_SELECTOR,
            )?;
            if call_addr != slot2_addr {
                return Ok(None);
            }
            call_addr
        }
        ProxyVerificationMode::None
        | ProxyVerificationMode::NativePrecompile { .. }
        | ProxyVerificationMode::Eip2535Diamond { .. }
        | ProxyVerificationMode::Eip7702DelegatedEoa { .. } => return Ok(None),
    };

    let Some(actual_impl_hash) = resolve_verified_impl_codehash(
        session,
        block_hash,
        impl_addr,
        req.mandate.metamorphic,
        caches,
    )?
    else {
        return Ok(None);
    };
    let drifted = actual_impl_hash != expected_impl_codehash;
    if drifted && spec.proxy_policy == MutableProxyPolicy::PinImplementationStrict {
        return Ok(None);
    }
    Ok(Some(LiveVerificationReceipt {
        address: spec.address,
        verified_codehash: observed_codehash,
        verified_implementation: Some(impl_addr),
        verified_impl_codehash: Some(actual_impl_hash),
        verified_facets: Vec::new(),
        requires_reapproval: drifted,
    }))
}

/// Happy-path verifier leveraging session- and batch-scoped caches of clean proxy/contract
/// codehashes, shared EIP-1967 Beacon `implementation()` views, and verified implementation
/// codehashes. Returns `Ok(None)` on any guard failure so callers fall back to the full canonical
/// verifier for exact `DiagCode` and error strings.
fn try_verify_contract_fast(
    session: &mut Evm2ReplaySession<'_, SimBackendDb>,
    spec: &ContractVerificationSpec,
    req: &SimulationRequest<'_>,
    resolved_beacon: Option<Address>,
    caches: &mut PrestateCaches<'_>,
) -> Result<Option<LiveVerificationReceipt>, SimError> {
    let is_plain = matches!(spec.mode, ProxyVerificationMode::None);
    let single_impl_hash = expected_single_impl_hash(&spec.mode);
    if is_empty_or_zero_codehash(spec.expected_codehash)
        || (!is_plain && single_impl_hash.is_none())
    {
        return Ok(None);
    }
    let Some(info) = session.state_view().basic_account(spec.address)? else {
        return Ok(None);
    };
    let block_hash = req.header.block_hash;
    let metamorphic = req.mandate.metamorphic;
    let meta_tag = metamorphic_tag(metamorphic);
    let has_inline_code = info.code.is_some();
    let acct_hash = info.normalized_code_hash();
    let is_clone = matches!(spec.mode, ProxyVerificationMode::Eip1167Clone { .. });

    let (observed_codehash, clone_target) = if !has_inline_code
        && acct_hash == spec.expected_codehash
        && let Some(cached_entry) = caches.get_clean_code(block_hash, acct_hash, meta_tag)
        && (!is_clone || cached_entry.clone_target().is_some())
    {
        (acct_hash, cached_entry.clone_target())
    } else {
        let (runtime_code, observed_hash) =
            read_bytecode_from_account_info(&session.state_view(), spec.address, Some(info))?;
        let runtime_bytes = runtime_code.original_byte_slice();
        if runtime_bytes.is_empty()
            || extract_eip7702_delegate(runtime_bytes).is_some()
            || !metamorphic_clean(runtime_bytes, observed_hash, metamorphic)
            || observed_hash != spec.expected_codehash
        {
            return Ok(None);
        }
        let target = if is_clone {
            let Some(t) = extract_eip1167_clone_target(runtime_bytes) else {
                return Ok(None);
            };
            if t.is_zero() {
                return Ok(None);
            }
            Some(t)
        } else {
            None
        };
        if !has_inline_code {
            caches.insert_clean_code(
                block_hash,
                observed_hash,
                meta_tag,
                CachedCleanCode::from_clone_target(target),
            );
        }
        (observed_hash, target)
    };

    single_impl_hash.map_or_else(
        || {
            Ok(Some(LiveVerificationReceipt {
                address: spec.address,
                verified_codehash: observed_codehash,
                verified_implementation: None,
                verified_impl_codehash: None,
                verified_facets: Vec::new(),
                requires_reapproval: false,
            }))
        },
        |expected_impl_hash| {
            try_verify_proxy_impl_fast(
                session,
                spec,
                observed_codehash,
                expected_impl_hash,
                resolved_beacon,
                clone_target,
                req,
                caches,
            )
        },
    )
}

fn run_single_contract_verification(
    session: &mut Evm2ReplaySession<'_, SimBackendDb>,
    spec: &ContractVerificationSpec,
    req: &SimulationRequest<'_>,
    resolved_beacon: Option<Address>,
    caches: &mut PrestateCaches<'_>,
) -> Result<LiveVerificationReceipt, SimError> {
    let use_receipt_cache =
        caches.batch.is_some() || caches.local.duplicate_spec_addrs.contains(&spec.address);
    let cache_key = use_receipt_cache.then(|| {
        verification_cache_key(
            req.header.block_hash,
            session.chain_sim().block_number(),
            session.chain_sim().timestamp(),
            session.chain_sim().chain().chain_id().0,
            session.chain_sim().beneficiary(),
            session.chain_sim().prevrandao(),
            spec,
            req.mandate.metamorphic,
            resolved_beacon,
        )
    });
    if let Some(key) = cache_key {
        if let Some(cached) = caches.local.receipts.get(&key) {
            return Ok(cached.to_receipt());
        }
        if let Some(cache) = caches.batch
            && let Some(receipt) = cache
                .verified_contracts
                .get_with(&key, CachedReceipt::to_receipt)
        {
            caches
                .local
                .receipts
                .insert(key, CachedReceipt::from_receipt(&receipt));
            return Ok(receipt);
        }
    }

    let receipt = if let Some(fast_receipt) =
        try_verify_contract_fast(session, spec, req, resolved_beacon, caches)?
    {
        fast_receipt
    } else {
        let (runtime_code, observed_codehash) =
            read_account_bytecode_and_hash(&session.state_view(), spec.address)?;
        let runtime_bytes = runtime_code.original_byte_slice();
        if let ProxyVerificationMode::Eip2535Diamond { selector_facets } = &spec.mode
            && !selector_facets.is_empty()
        {
            verify_diamond_contract_deduped(
                session,
                spec,
                selector_facets,
                runtime_bytes,
                observed_codehash,
                req.mandate.metamorphic,
            )?
        } else {
            let probe = probe_proxy_state(session, spec, runtime_bytes, resolved_beacon)?;
            if let Some(fast_receipt) = try_verify_proxy_with_cached_hashes(
                spec,
                runtime_bytes,
                observed_codehash,
                &probe,
                req.mandate.metamorphic,
            ) {
                fast_receipt
            } else {
                let obs = LiveContractObservation {
                    address: spec.address,
                    expected_codehash: spec.expected_codehash,
                    runtime_bytecode: runtime_bytes,
                    observed_implementation: probe.observed_impl,
                    implementation_runtime_bytecode: probe
                        .impl_code
                        .as_ref()
                        .map(|(code, _)| code.original_byte_slice()),
                    unitroller_slot2_address: probe.unitroller_slot2,
                    diamond_facets: &probe.diamond_facets,
                };
                verify_live_contract_with_hash(
                    &spec.mode,
                    &obs,
                    observed_codehash,
                    req.mandate.metamorphic,
                    spec.proxy_policy,
                )
                .map_err(|err| map_registry_verify_err(spec.address, err))?
            }
        }
    };
    if let Some(key) = cache_key {
        caches
            .local
            .receipts
            .insert(key, CachedReceipt::from_receipt(&receipt));
        if let Some(cache) = caches.batch {
            cache
                .verified_contracts
                .insert(key, CachedReceipt::from_receipt(&receipt));
        }
    }
    Ok(receipt)
}

fn map_registry_verify_err(address: Address, err: hpm_registry::RegistryError) -> SimError {
    match err {
        hpm_registry::RegistryError::VerificationFailed {
            code,
            address,
            detail,
        } => SimError::VerificationFailed {
            code,
            address,
            detail,
        },
        other => SimError::VerificationFailed {
            code: DiagCode::E3031,
            address,
            detail: other.to_string(),
        },
    }
}

/// Verifies an EIP-2535 Diamond proxy while caching `(facet_addr -> (SimBytecode, codehash))`
/// once per unique facet contract instead of re-reading, re-hashing (`keccak256`), and cloning
/// up to 24 KiB of facet bytecode on every pinned selector.
///
/// # Cache Scope Invariant
/// `facet_cache` is strictly stack-local to a single invocation of this function, bound to one
/// pinned `session` (`chain_id`, `block_hash`, `block_number`, `timestamp`, `beneficiary`,
/// `prevrandao`) and one `spec.address` diamond proxy, and is dropped before returning. Facet
/// observations can never cross-contaminate across blocks, chains, reorgs, or separate proxy
/// verifications; outer receipt caching remains keyed by `verification_cache_key`.
fn verify_diamond_contract_deduped(
    session: &mut Evm2ReplaySession<'_, SimBackendDb>,
    spec: &ContractVerificationSpec,
    selector_facets: &[DiamondFacetPin],
    runtime_bytes: &[u8],
    observed_codehash: B256,
    metamorphic: MetamorphicPolicy,
) -> Result<LiveVerificationReceipt, SimError> {
    let mut facet_cache: HashMap<Address, (SimBytecode, B256)> = HashMap::new();
    let mut resolved: Vec<(DiamondFacetPin, Address, B256)> =
        Vec::with_capacity(selector_facets.len());
    let mut seen_selectors: HashMap<[u8; 4], (Address, B256, bool)> =
        HashMap::with_capacity(selector_facets.len());
    let mut needs_full_fallback = false;
    let mut any_drifted = false;

    for pin in selector_facets {
        let (facet_addr, observed_hash, code_is_empty) =
            if let Some(&(prev_addr, prev_hash, prev_empty)) = seen_selectors.get(&pin.selector) {
                (prev_addr, prev_hash, prev_empty)
            } else {
                let calldata = encode_facet_address_calldata(pin.selector);
                let facet_addr = static_view_address(session, spec.address, &calldata)?;
                let (code_is_empty, observed_hash) =
                    if let Some((cached_code, cached_hash)) = facet_cache.get(&facet_addr) {
                        (cached_code.original_byte_slice().is_empty(), *cached_hash)
                    } else {
                        let (facet_code, facet_hash) =
                            read_account_bytecode_and_hash(&session.state_view(), facet_addr)?;
                        let is_empty = facet_code.original_byte_slice().is_empty();
                        facet_cache.insert(facet_addr, (facet_code, facet_hash));
                        (is_empty, facet_hash)
                    };
                seen_selectors.insert(pin.selector, (facet_addr, observed_hash, code_is_empty));
                (facet_addr, observed_hash, code_is_empty)
            };

        if pin.expected_facet_address.is_zero()
            || is_empty_or_zero_codehash(pin.expected_facet_codehash)
            || facet_addr.is_zero()
            || code_is_empty
        {
            needs_full_fallback = true;
        } else if facet_addr != pin.expected_facet_address
            || observed_hash != pin.expected_facet_codehash
        {
            if spec.proxy_policy == MutableProxyPolicy::PinImplementationStrict {
                needs_full_fallback = true;
            } else {
                any_drifted = true;
            }
        }
        resolved.push((*pin, facet_addr, observed_hash));
    }

    if !needs_full_fallback
        && let Some(mut receipt) = try_finish_diamond_with_cached_hashes(
            spec,
            runtime_bytes,
            observed_codehash,
            metamorphic,
            &facet_cache,
            &resolved,
        )
    {
        receipt.requires_reapproval |= any_drifted;
        return Ok(receipt);
    }

    // Error / anomaly fallback: reuse cached facet bytecodes and delegate to `hpm-registry`
    // for exact error codes and diagnostic messages.
    let mut diamond_facets = Vec::with_capacity(resolved.len());
    for (pin, facet_addr, _) in resolved {
        let bytes = facet_cache
            .get(&facet_addr)
            .map_or_else(Vec::new, |(code, _)| code.original_byte_slice().to_vec());
        diamond_facets.push(ObservedDiamondFacet {
            selector: pin.selector,
            facet_address: facet_addr,
            facet_runtime_bytecode: bytes,
        });
    }
    let obs = LiveContractObservation {
        address: spec.address,
        expected_codehash: spec.expected_codehash,
        runtime_bytecode: runtime_bytes,
        observed_implementation: None,
        implementation_runtime_bytecode: None,
        unitroller_slot2_address: None,
        diamond_facets: &diamond_facets,
    };
    verify_live_contract_with_hash(
        &spec.mode,
        &obs,
        observed_codehash,
        metamorphic,
        spec.proxy_policy,
    )
    .map_err(|err| map_registry_verify_err(spec.address, err))
}

/// Zero-copy, zero-rehash EIP-2535 Diamond verifier validating proxy shell + every unique facet
/// directly from `facet_cache` `(SimBytecode, B256)` entries. Returns `None` on any guard failure
/// so [`verify_diamond_contract_deduped`] delegates to [`verify_live_contract_with_hash`] for
/// exact canonical diagnostics.
fn try_finish_diamond_with_cached_hashes(
    spec: &ContractVerificationSpec,
    runtime_bytes: &[u8],
    observed_codehash: B256,
    metamorphic: MetamorphicPolicy,
    facet_cache: &HashMap<Address, (SimBytecode, B256)>,
    resolved: &[(DiamondFacetPin, Address, B256)],
) -> Option<LiveVerificationReceipt> {
    if runtime_bytes.is_empty()
        || is_empty_or_zero_codehash(spec.expected_codehash)
        || extract_eip7702_delegate(runtime_bytes).is_some()
        || !metamorphic_clean(runtime_bytes, observed_codehash, metamorphic)
        || observed_codehash != spec.expected_codehash
    {
        return None;
    }
    for (&facet_addr, (facet_code, facet_hash)) in facet_cache {
        let facet_bytes = facet_code.original_byte_slice();
        if facet_addr.is_zero()
            || facet_bytes.is_empty()
            || extract_eip7702_delegate(facet_bytes).is_some()
            || !metamorphic_clean(facet_bytes, *facet_hash, metamorphic)
        {
            return None;
        }
    }
    let verified_facets = resolved
        .iter()
        .map(|&(pin, facet_addr, observed_hash)| DiamondFacetPin {
            selector: pin.selector,
            expected_facet_address: facet_addr,
            expected_facet_codehash: observed_hash,
        })
        .collect();
    Some(LiveVerificationReceipt {
        address: spec.address,
        verified_codehash: observed_codehash,
        verified_implementation: None,
        verified_impl_codehash: None,
        verified_facets,
        requires_reapproval: false,
    })
}

fn read_bytecode_from_account_info<D: SimStateRead>(
    state: &D,
    address: Address,
    info: Option<SimAccountInfo>,
) -> Result<(SimBytecode, B256), SimError> {
    let Some(info) = info else {
        return Ok((SimBytecode::empty(), KECCAK256_EMPTY));
    };
    let expected_hash = info.normalized_code_hash();
    if let Some(code) = info.code {
        let hash = code.code_hash();
        if hash != expected_hash {
            return Err(SimError::VerificationFailed {
                code: DiagCode::E3031,
                address,
                detail: format!(
                    "account code_hash {expected_hash:#x} disagrees with runtime bytecode keccak256 {hash:#x}"
                ),
            });
        }
        return Ok((code, hash));
    }
    if info.is_empty_code_hash() {
        return Ok((SimBytecode::empty(), KECCAK256_EMPTY));
    }
    let code = state.code_by_hash(info.code_hash)?;
    let hash = code.code_hash();
    if hash != expected_hash {
        return Err(SimError::VerificationFailed {
            code: DiagCode::E3031,
            address,
            detail: format!(
                "account code_hash {expected_hash:#x} disagrees with runtime bytecode keccak256 {hash:#x}"
            ),
        });
    }
    Ok((code, hash))
}

fn read_account_bytecode_and_hash<D: SimStateRead>(
    state: &D,
    address: Address,
) -> Result<(SimBytecode, B256), SimError> {
    let info = state.basic_account(address)?;
    read_bytecode_from_account_info(state, address, info)
}

/// Computes `keccak256` over runtime bytecode (convenience helper for test fixtures & verification).
#[must_use]
pub fn runtime_codehash(bytecode: &[u8]) -> B256 {
    keccak256(bytecode)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain_rules::{BaseL1FeeConfig, ChainSimulator, MAINNET_BPO2_TIMESTAMP};
    use crate::db::{OfflineWitnessDb, OfflineWitnessSnapshot, WitnessMissPolicy};
    use crate::pipeline::request::{PostConditionEnforcement, SimulationRequest};
    use alloy_primitives::{address, b256};
    use hpm_domain::{
        AssetId, BorrowAuthority, Bps, Chain, HealthBand, MandateMode, PlanId, ProtocolId,
        RawCalldataPolicy, RiskMandate,
    };

    fn test_header() -> SnapshotHeader {
        SnapshotHeader {
            chain: Chain::EthereumMainnet,
            block_number: 24_000_000,
            block_hash: b256!("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            parent_hash: b256!(
                "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            ),
            state_root: b256!("0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"),
            timestamp: MAINNET_BPO2_TIMESTAMP + 60,
            base_fee_per_gas: 10,
            excess_blob_gas: Some(0),
            prevrandao: Some(b256!(
                "0x1111111111111111111111111111111111111111111111111111111111111111"
            )),
        }
    }

    fn test_request(
        hdr: SnapshotHeader,
        beneficiary: Address,
        prevrandao: B256,
    ) -> SimulationRequest<'static> {
        SimulationRequest {
            plan_id: PlanId(B256::repeat_byte(0x01)),
            header: hdr,
            block_mode: SimulationBlockMode::HistoricalReplay,
            beneficiary,
            prevrandao,
            base_l1_fee_config: BaseL1FeeConfig::LoadFromPredeploy,
            mandate: RiskMandate {
                name: "prestate-cache-test".to_owned(),
                chains: BTreeSet::from([Chain::EthereumMainnet]),
                protocols: BTreeSet::from([ProtocolId::Weth]),
                max_slippage_bps: Bps::new(100).expect("slippage"),
                max_drain_bps: Bps::new(1_000).expect("drain"),
                health: HealthBand::new(15_000, 500, 12_000, BorrowAuthority::Forbidden)
                    .expect("health"),
                mode: MandateMode::Passive,
                raw_calldata: RawCalldataPolicy::Allowed,
                metamorphic: MetamorphicPolicy::RejectSelfDestruct,
            },
            base_currency: AssetId::native(Chain::EthereumMainnet),
            expected_execution_id: None,
            postcondition_enforcement: PostConditionEnforcement::AllowUnguardedDryRun,
            registry_enforcement: RegistryEnforcement::AllowUnregisteredDryRun,
            registry: None,
            contract_checks: Vec::new(),
            tracked_balances: Vec::new(),
            tracked_allowances: Vec::new(),
            allowed_spenders: BTreeSet::new(),
            allowed_recipients: BTreeSet::new(),
            managed_accounts: BTreeSet::new(),
            void_return_erc20_allowlist: BTreeSet::new(),
            expected_safe_module: None,
            asset_prices: BTreeMap::new(),
            realizable_unwind_override_base: None,
            health_readings: Vec::new(),
            health_probes: Vec::new(),
            expected_outputs: Vec::new(),
            max_call_frames: 128,
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "regression test verifies both beneficiary and prevrandao proxy receipt cache isolation"
    )]
    fn cached_proxy_verification_binds_beneficiary_and_prevrandao() {
        let hdr = test_header();
        let proxy_coinbase = address!("0x1000000000000000000000000000000000000001");
        let proxy_randao = address!("0x1000000000000000000000000000000000000002");
        let impl_a = address!("0x200000000000000000000000000000000000000a");
        let impl_b = address!("0x200000000000000000000000000000000000000b");
        let randao_a = B256::left_padding_from(impl_a.as_slice());
        let randao_b = B256::left_padding_from(impl_b.as_slice());

        // CompoundMTokenDelegator-like contract returning COINBASE (0x41) or PREVRANDAO (0x44)
        // on implementation().
        let code_return_coinbase = [0x41u8, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3];
        let code_return_randao = [0x44u8, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3];
        let first_impl_code = [0x60u8, 0x01, 0x00];
        let second_impl_code = [0x60u8, 0x02, 0x00];

        let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
        let proxy_cb_hash =
            snap.insert_contract(proxy_coinbase, &code_return_coinbase, U256::ZERO, 1);
        let proxy_rd_hash = snap.insert_contract(proxy_randao, &code_return_randao, U256::ZERO, 1);
        let impl_a_hash = snap.insert_contract(impl_a, &first_impl_code, U256::ZERO, 1);
        let _impl_b_hash = snap.insert_contract(impl_b, &second_impl_code, U256::ZERO, 1);

        let backend = SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
            snap,
            WitnessMissPolicy::AllowEmptyAccountLookup,
        ));
        let shared_cache = PreStateVerificationCache::new();

        // 1. Different beneficiary (`COINBASE`) must not reuse cached receipt.
        let spec_cb = ContractVerificationSpec {
            address: proxy_coinbase,
            expected_codehash: proxy_cb_hash,
            mode: ProxyVerificationMode::CompoundMTokenDelegator {
                expected_impl_codehash: impl_a_hash,
            },
            proxy_policy: MutableProxyPolicy::PinImplementationStrict,
            expected_beacon_address: None,
            expected_beacon_codehash: None,
        };
        let sim_cb_a = ChainSimulator::for_header(
            hdr,
            SimulationBlockMode::HistoricalReplay,
            impl_a,
            BaseL1FeeConfig::LoadFromPredeploy,
        )
        .expect("sim_cb_a")
        .with_prevrandao(randao_a);
        let req_cb_a = test_request(hdr, impl_a, randao_a);
        let mut session_a = Evm2ReplaySession::new(sim_cb_a, &backend);
        let mut local_a = LocalPrestateCache::default();
        let mut caches_a = PrestateCaches {
            local: &mut local_a,
            batch: Some(&shared_cache),
        };
        let receipt_a = run_single_contract_verification(
            &mut session_a,
            &spec_cb,
            &req_cb_a,
            None,
            &mut caches_a,
        )
        .expect("beneficiary impl_a matches expected_impl_codehash");
        assert_eq!(receipt_a.verified_implementation, Some(impl_a));

        let sim_cb_b = ChainSimulator::for_header(
            hdr,
            SimulationBlockMode::HistoricalReplay,
            impl_b,
            BaseL1FeeConfig::LoadFromPredeploy,
        )
        .expect("sim_cb_b")
        .with_prevrandao(randao_a);
        let req_cb_b = test_request(hdr, impl_b, randao_a);
        let mut session_b = Evm2ReplaySession::new(sim_cb_b, &backend);
        let mut local_b = LocalPrestateCache::default();
        let mut caches_b = PrestateCaches {
            local: &mut local_b,
            batch: Some(&shared_cache),
        };
        let err_cb_b = run_single_contract_verification(
            &mut session_b,
            &spec_cb,
            &req_cb_b,
            None,
            &mut caches_b,
        )
        .expect_err("different beneficiary must not reuse impl_a cached receipt");
        assert!(matches!(err_cb_b, SimError::VerificationFailed { .. }));

        // 2. Different PREVRANDAO must not reuse cached receipt.
        let spec_rd = ContractVerificationSpec {
            address: proxy_randao,
            expected_codehash: proxy_rd_hash,
            mode: ProxyVerificationMode::CompoundMTokenDelegator {
                expected_impl_codehash: impl_a_hash,
            },
            proxy_policy: MutableProxyPolicy::PinImplementationStrict,
            expected_beacon_address: None,
            expected_beacon_codehash: None,
        };
        let sim_rd_a = ChainSimulator::for_header(
            hdr,
            SimulationBlockMode::HistoricalReplay,
            impl_a,
            BaseL1FeeConfig::LoadFromPredeploy,
        )
        .expect("sim_rd_a")
        .with_prevrandao(randao_a);
        let req_rd_a = test_request(hdr, impl_a, randao_a);
        let mut session_rd_a = Evm2ReplaySession::new(sim_rd_a, &backend);
        let mut local_rd_a = LocalPrestateCache::default();
        let mut caches_rd_a = PrestateCaches {
            local: &mut local_rd_a,
            batch: Some(&shared_cache),
        };
        let receipt_rd_a = run_single_contract_verification(
            &mut session_rd_a,
            &spec_rd,
            &req_rd_a,
            None,
            &mut caches_rd_a,
        )
        .expect("prevrandao impl_a matches expected_impl_codehash");
        assert_eq!(receipt_rd_a.verified_implementation, Some(impl_a));

        let sim_rd_b = ChainSimulator::for_header(
            hdr,
            SimulationBlockMode::HistoricalReplay,
            impl_a,
            BaseL1FeeConfig::LoadFromPredeploy,
        )
        .expect("sim_rd_b")
        .with_prevrandao(randao_b);
        let req_rd_b = test_request(hdr, impl_a, randao_b);
        let mut session_rd_b = Evm2ReplaySession::new(sim_rd_b, &backend);
        let mut local_rd_b = LocalPrestateCache::default();
        let mut caches_rd_b = PrestateCaches {
            local: &mut local_rd_b,
            batch: Some(&shared_cache),
        };
        let err_rd_b = run_single_contract_verification(
            &mut session_rd_b,
            &spec_rd,
            &req_rd_b,
            None,
            &mut caches_rd_b,
        )
        .expect_err("different prevrandao must not reuse impl_a cached receipt");
        assert!(matches!(err_rd_b, SimError::VerificationFailed { .. }));
    }

    // Minimal EIP-2535 diamond mock: `facetAddress(bytes4 sel)` returns `sload(calldataload(4))`.
    const DIAMOND_MOCK_RUNTIME: [u8; 12] = [
        0x60, 0x04, 0x35, 0x54, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
    ];

    fn diamond_selector_slot(selector: [u8; 4]) -> U256 {
        let mut word = [0u8; 32];
        if let Some(prefix) = word.get_mut(..4) {
            prefix.copy_from_slice(&selector);
        }
        U256::from_be_bytes(word)
    }

    fn address_to_u256(addr: Address) -> U256 {
        U256::from_be_bytes(B256::left_padding_from(addr.as_slice()).0)
    }

    fn verify_diamond_reference(
        session: &mut Evm2ReplaySession<'_, SimBackendDb>,
        spec: &ContractVerificationSpec,
        metamorphic: MetamorphicPolicy,
    ) -> Result<LiveVerificationReceipt, SimError> {
        let (runtime_code, observed_codehash) =
            read_account_bytecode_and_hash(&session.state_view(), spec.address)?;
        let runtime_bytes = runtime_code.original_byte_slice();
        let probe = probe_proxy_state(session, spec, runtime_bytes, None)?;
        let obs = LiveContractObservation {
            address: spec.address,
            expected_codehash: spec.expected_codehash,
            runtime_bytecode: runtime_bytes,
            observed_implementation: probe.observed_impl,
            implementation_runtime_bytecode: probe
                .impl_code
                .as_ref()
                .map(|(code, _)| code.original_byte_slice()),
            unitroller_slot2_address: probe.unitroller_slot2,
            diamond_facets: &probe.diamond_facets,
        };
        verify_live_contract_with_hash(
            &spec.mode,
            &obs,
            observed_codehash,
            metamorphic,
            spec.proxy_policy,
        )
        .map_err(|err| map_registry_verify_err(spec.address, err))
    }

    fn build_session(
        hdr: SnapshotHeader,
        beneficiary: Address,
        prevrandao: B256,
        backend: &SimBackendDb,
    ) -> Evm2ReplaySession<'_, SimBackendDb> {
        let sim = ChainSimulator::for_header(
            hdr,
            SimulationBlockMode::HistoricalReplay,
            beneficiary,
            BaseL1FeeConfig::LoadFromPredeploy,
        )
        .expect("sim")
        .with_prevrandao(prevrandao);
        Evm2ReplaySession::new(sim, backend)
    }

    #[test]
    fn diamond_dedup_matches_reference_shared_and_distinct_facets() {
        let hdr = test_header();
        let diamond = address!("0x3000000000000000000000000000000000000001");
        let facet_a = address!("0x30000000000000000000000000000000000000a1");
        let facet_b = address!("0x30000000000000000000000000000000000000b2");
        let facet_c = address!("0x30000000000000000000000000000000000000c3");
        let facet_d = address!("0x30000000000000000000000000000000000000d4");

        // Safe STOP-terminated bytecode payloads (distinct per facet).
        let mut code_a = vec![0x5bu8; 1024];
        code_a.push(0x00);
        let mut code_b = vec![0x60u8; 1024];
        code_b.push(0x00);
        let code_c = [0x60u8, 0x03, 0x00];
        let code_d = [0x60u8, 0x04, 0x00];

        let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
        let diamond_hash = snap.insert_contract(diamond, &DIAMOND_MOCK_RUNTIME, U256::ZERO, 1);
        let hash_a = snap.insert_contract(facet_a, &code_a, U256::ZERO, 1);
        let hash_b = snap.insert_contract(facet_b, &code_b, U256::ZERO, 1);
        let hash_c = snap.insert_contract(facet_c, &code_c, U256::ZERO, 1);
        let hash_d = snap.insert_contract(facet_d, &code_d, U256::ZERO, 1);

        // 16 selectors sharing facet_a and facet_b, plus 2 distinct facets (c, d).
        let mut pins = Vec::new();
        for i in 0u8..16u8 {
            let sel = [0xaa, 0x00, 0x00, i];
            let (f_addr, f_hash) = if i % 2 == 0 {
                (facet_a, hash_a)
            } else {
                (facet_b, hash_b)
            };
            snap.insert_storage(diamond, diamond_selector_slot(sel), address_to_u256(f_addr));
            pins.push(DiamondFacetPin {
                selector: sel,
                expected_facet_address: f_addr,
                expected_facet_codehash: f_hash,
            });
        }
        for (sel, f_addr, f_hash) in [
            ([0xbb, 0x00, 0x00, 0x01], facet_c, hash_c),
            ([0xbb, 0x00, 0x00, 0x02], facet_d, hash_d),
        ] {
            snap.insert_storage(diamond, diamond_selector_slot(sel), address_to_u256(f_addr));
            pins.push(DiamondFacetPin {
                selector: sel,
                expected_facet_address: f_addr,
                expected_facet_codehash: f_hash,
            });
        }

        let backend = SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
            snap,
            WitnessMissPolicy::AllowEmptyAccountLookup,
        ));
        let beneficiary = address!("0x9999000000000000000000000000000000000001");
        let prevrandao = B256::repeat_byte(0x22);
        let req = test_request(hdr, beneficiary, prevrandao);
        let spec = ContractVerificationSpec {
            address: diamond,
            expected_codehash: diamond_hash,
            mode: ProxyVerificationMode::Eip2535Diamond {
                selector_facets: pins,
            },
            proxy_policy: MutableProxyPolicy::PinImplementationStrict,
            expected_beacon_address: None,
            expected_beacon_codehash: None,
        };

        let mut fast_session = build_session(hdr, beneficiary, prevrandao, &backend);
        let mut local = LocalPrestateCache::default();
        let mut caches = PrestateCaches {
            local: &mut local,
            batch: None,
        };
        let fast_receipt =
            run_single_contract_verification(&mut fast_session, &spec, &req, None, &mut caches)
                .expect("deduped diamond verification must succeed");

        let mut ref_session = build_session(hdr, beneficiary, prevrandao, &backend);
        let ref_receipt =
            verify_diamond_reference(&mut ref_session, &spec, req.mandate.metamorphic)
                .expect("reference diamond verification must succeed");

        assert_eq!(fast_receipt, ref_receipt);
        assert_eq!(fast_receipt.verified_facets.len(), 18);
        assert!(!fast_receipt.requires_reapproval);
    }

    #[test]
    fn diamond_dedup_rejects_empty_eoa_and_zero_facets_with_exact_error_parity() {
        let hdr = test_header();
        let diamond = address!("0x3100000000000000000000000000000000000001");
        let facet_valid = address!("0x31000000000000000000000000000000000000a1");
        let facet_eoa = address!("0x31000000000000000000000000000000000000e0");
        let valid_code = [0x60u8, 0x01, 0x00];

        let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
        let diamond_hash = snap.insert_contract(diamond, &DIAMOND_MOCK_RUNTIME, U256::ZERO, 1);
        let valid_hash = snap.insert_contract(facet_valid, &valid_code, U256::ZERO, 1);
        snap.insert_eoa(facet_eoa, U256::from(1_000u64), 1);

        let sel_ok = [0x11, 0x00, 0x00, 0x01];
        let sel_eoa = [0x11, 0x00, 0x00, 0x02];
        let sel_zero = [0x11, 0x00, 0x00, 0x03];
        snap.insert_storage(
            diamond,
            diamond_selector_slot(sel_ok),
            address_to_u256(facet_valid),
        );
        snap.insert_storage(
            diamond,
            diamond_selector_slot(sel_eoa),
            address_to_u256(facet_eoa),
        );
        // sel_zero left unset -> SLOAD returns address(0).

        let backend = SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
            snap,
            WitnessMissPolicy::AllowEmptyAccountLookup,
        ));
        let beneficiary = address!("0x9999000000000000000000000000000000000002");
        let prevrandao = B256::repeat_byte(0x33);
        let req = test_request(hdr, beneficiary, prevrandao);

        for bad_sel in [sel_eoa, sel_zero] {
            let spec = ContractVerificationSpec {
                address: diamond,
                expected_codehash: diamond_hash,
                mode: ProxyVerificationMode::Eip2535Diamond {
                    selector_facets: vec![
                        DiamondFacetPin {
                            selector: sel_ok,
                            expected_facet_address: facet_valid,
                            expected_facet_codehash: valid_hash,
                        },
                        DiamondFacetPin {
                            selector: bad_sel,
                            expected_facet_address: facet_valid,
                            expected_facet_codehash: valid_hash,
                        },
                    ],
                },
                proxy_policy: MutableProxyPolicy::AllowUpgradedWithReapproval,
                expected_beacon_address: None,
                expected_beacon_codehash: None,
            };

            let mut fast_session = build_session(hdr, beneficiary, prevrandao, &backend);
            let mut local = LocalPrestateCache::default();
            let mut caches = PrestateCaches {
                local: &mut local,
                batch: None,
            };
            let fast_err =
                run_single_contract_verification(&mut fast_session, &spec, &req, None, &mut caches)
                    .expect_err("empty/EOA or zero facet must fail closed");

            let mut ref_session = build_session(hdr, beneficiary, prevrandao, &backend);
            let ref_err =
                verify_diamond_reference(&mut ref_session, &spec, req.mandate.metamorphic)
                    .expect_err("reference must also fail closed");

            assert_eq!(fast_err.to_string(), ref_err.to_string());
            assert!(matches!(
                fast_err,
                SimError::VerificationFailed {
                    code: DiagCode::E3032,
                    ..
                }
            ));
        }
    }

    #[test]
    fn diamond_dedup_allow_upgraded_shared_facet_drift() {
        let hdr = test_header();
        let diamond = address!("0x3200000000000000000000000000000000000001");
        let facet_a = address!("0x32000000000000000000000000000000000000a1");
        let facet_b = address!("0x32000000000000000000000000000000000000b2");
        let sel_1 = [0xcc, 0x00, 0x00, 0x01];
        let sel_2 = [0xcc, 0x00, 0x00, 0x02];

        let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
        let diamond_hash = snap.insert_contract(diamond, &DIAMOND_MOCK_RUNTIME, U256::ZERO, 1);
        let hash_a = snap.insert_contract(facet_a, &[0x60u8, 0x0a, 0x00], U256::ZERO, 1);
        let hash_b = snap.insert_contract(facet_b, &[0x60u8, 0x0b, 0x00], U256::ZERO, 1);
        snap.insert_storage(
            diamond,
            diamond_selector_slot(sel_1),
            address_to_u256(facet_a),
        );
        snap.insert_storage(
            diamond,
            diamond_selector_slot(sel_2),
            address_to_u256(facet_a),
        );

        let backend = SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
            snap,
            WitnessMissPolicy::AllowEmptyAccountLookup,
        ));
        let beneficiary = address!("0x9999000000000000000000000000000000000003");
        let prevrandao = B256::repeat_byte(0x44);
        let req = test_request(hdr, beneficiary, prevrandao);

        // sel_1 expects facet_a (matches) and sel_2 expects facet_b (drifted onto shared facet_a).
        let spec_shared_drift = ContractVerificationSpec {
            address: diamond,
            expected_codehash: diamond_hash,
            mode: ProxyVerificationMode::Eip2535Diamond {
                selector_facets: vec![
                    DiamondFacetPin {
                        selector: sel_1,
                        expected_facet_address: facet_a,
                        expected_facet_codehash: hash_a,
                    },
                    DiamondFacetPin {
                        selector: sel_2,
                        expected_facet_address: facet_b,
                        expected_facet_codehash: hash_b,
                    },
                ],
            },
            proxy_policy: MutableProxyPolicy::AllowUpgradedWithReapproval,
            expected_beacon_address: None,
            expected_beacon_codehash: None,
        };
        let mut s_fast = build_session(hdr, beneficiary, prevrandao, &backend);
        let mut local = LocalPrestateCache::default();
        let mut caches = PrestateCaches {
            local: &mut local,
            batch: None,
        };
        let receipt_drift = run_single_contract_verification(
            &mut s_fast,
            &spec_shared_drift,
            &req,
            None,
            &mut caches,
        )
        .expect("AllowUpgradedWithReapproval must succeed with reapproval flag");
        let mut s_ref = build_session(hdr, beneficiary, prevrandao, &backend);
        let ref_drift =
            verify_diamond_reference(&mut s_ref, &spec_shared_drift, req.mandate.metamorphic)
                .expect("reference AllowUpgradedWithReapproval must succeed");
        assert_eq!(receipt_drift, ref_drift);
        assert!(receipt_drift.requires_reapproval);
    }

    fn build_two_selector_diamond_backend(
        hdr: SnapshotHeader,
        diamond: Address,
        facet_a: Address,
        facet_b: Address,
        sel_1: [u8; 4],
        sel_2: [u8; 4],
        sel_2_facet: Address,
    ) -> (SimBackendDb, B256, B256) {
        let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
        let diamond_hash = snap.insert_contract(diamond, &DIAMOND_MOCK_RUNTIME, U256::ZERO, 1);
        let hash_a = snap.insert_contract(facet_a, &[0x60u8, 0x0a, 0x00], U256::ZERO, 1);
        snap.insert_contract(facet_b, &[0x60u8, 0x0b, 0x00], U256::ZERO, 1);
        snap.insert_storage(
            diamond,
            diamond_selector_slot(sel_1),
            address_to_u256(facet_a),
        );
        snap.insert_storage(
            diamond,
            diamond_selector_slot(sel_2),
            address_to_u256(sel_2_facet),
        );
        let backend = SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
            snap,
            WitnessMissPolicy::AllowEmptyAccountLookup,
        ));
        (backend, diamond_hash, hash_a)
    }

    #[test]
    fn diamond_dedup_cross_block_reorg_isolation() {
        let hdr_block_a = test_header();
        let mut hdr_block_b = hdr_block_a;
        hdr_block_b.block_number = hdr_block_a.block_number.saturating_add(1);
        hdr_block_b.block_hash =
            b256!("0xdddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd");

        let diamond = address!("0x3200000000000000000000000000000000000002");
        let facet_a = address!("0x32000000000000000000000000000000000000a1");
        let facet_b = address!("0x32000000000000000000000000000000000000b2");
        let sel_1 = [0xcc, 0x00, 0x00, 0x01];
        let sel_2 = [0xcc, 0x00, 0x00, 0x02];

        let (backend_a, diamond_hash, hash_a) = build_two_selector_diamond_backend(
            hdr_block_a,
            diamond,
            facet_a,
            facet_b,
            sel_1,
            sel_2,
            facet_a,
        );
        let (backend_b, _, _) = build_two_selector_diamond_backend(
            hdr_block_b,
            diamond,
            facet_a,
            facet_b,
            sel_1,
            sel_2,
            facet_b,
        );
        let beneficiary = address!("0x9999000000000000000000000000000000000004");
        let prevrandao = B256::repeat_byte(0x55);
        let shared_cache = PreStateVerificationCache::new();
        let spec_strict = ContractVerificationSpec {
            address: diamond,
            expected_codehash: diamond_hash,
            mode: ProxyVerificationMode::Eip2535Diamond {
                selector_facets: vec![
                    DiamondFacetPin {
                        selector: sel_1,
                        expected_facet_address: facet_a,
                        expected_facet_codehash: hash_a,
                    },
                    DiamondFacetPin {
                        selector: sel_2,
                        expected_facet_address: facet_a,
                        expected_facet_codehash: hash_a,
                    },
                ],
            },
            proxy_policy: MutableProxyPolicy::PinImplementationStrict,
            expected_beacon_address: None,
            expected_beacon_codehash: None,
        };

        let req_a = test_request(hdr_block_a, beneficiary, prevrandao);
        let mut s_a = build_session(hdr_block_a, beneficiary, prevrandao, &backend_a);
        let mut local_a = LocalPrestateCache::default();
        let mut caches_a = PrestateCaches {
            local: &mut local_a,
            batch: Some(&shared_cache),
        };
        let receipt_a =
            run_single_contract_verification(&mut s_a, &spec_strict, &req_a, None, &mut caches_a)
                .expect("Block A strict diamond pin must pass");
        assert!(!receipt_a.requires_reapproval);

        let req_b = test_request(hdr_block_b, beneficiary, prevrandao);
        let mut s_b = build_session(hdr_block_b, beneficiary, prevrandao, &backend_b);
        let mut local_b = LocalPrestateCache::default();
        let mut caches_b = PrestateCaches {
            local: &mut local_b,
            batch: Some(&shared_cache),
        };
        let err_b =
            run_single_contract_verification(&mut s_b, &spec_strict, &req_b, None, &mut caches_b)
                .expect_err(
                    "Block B upgraded facet must fail closed and never reuse Block A cache",
                );
        let mut s_b_ref = build_session(hdr_block_b, beneficiary, prevrandao, &backend_b);
        let ref_err_b =
            verify_diamond_reference(&mut s_b_ref, &spec_strict, req_b.mandate.metamorphic)
                .expect_err("reference Block B strict check must fail closed");
        assert_eq!(err_b.to_string(), ref_err_b.to_string());
        assert!(matches!(
            err_b,
            SimError::VerificationFailed {
                code: DiagCode::E3032,
                ..
            }
        ));
    }

    fn make_eip1167_runtime(target: Address) -> Vec<u8> {
        let mut out = Vec::with_capacity(45);
        out.extend_from_slice(&[0x36, 0x3d, 0x3d, 0x37, 0x3d, 0x3d, 0x3d, 0x36, 0x3d, 0x73]);
        out.extend_from_slice(target.as_slice());
        out.extend_from_slice(&[
            0x5a, 0xf4, 0x3d, 0x82, 0x80, 0x3e, 0x90, 0x3d, 0x91, 0x60, 0x2b, 0x57, 0xfd, 0x5b,
            0xf3,
        ]);
        out
    }

    fn make_return_address_runtime(addr: Address) -> Vec<u8> {
        let mut code = Vec::with_capacity(32);
        code.push(0x73); // PUSH20
        code.extend_from_slice(addr.as_slice());
        code.extend_from_slice(&[0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3]);
        code
    }

    fn verify_proxy_reference(
        session: &mut Evm2ReplaySession<'_, SimBackendDb>,
        spec: &ContractVerificationSpec,
        metamorphic: MetamorphicPolicy,
        resolved_beacon: Option<Address>,
    ) -> Result<LiveVerificationReceipt, SimError> {
        let (runtime_code, observed_codehash) =
            read_account_bytecode_and_hash(&session.state_view(), spec.address)?;
        let runtime_bytes = runtime_code.original_byte_slice();
        let probe = probe_proxy_state(session, spec, runtime_bytes, resolved_beacon)?;
        let obs = LiveContractObservation {
            address: spec.address,
            expected_codehash: spec.expected_codehash,
            runtime_bytecode: runtime_bytes,
            observed_implementation: probe.observed_impl,
            implementation_runtime_bytecode: probe
                .impl_code
                .as_ref()
                .map(|(code, _)| code.original_byte_slice()),
            unitroller_slot2_address: probe.unitroller_slot2,
            diamond_facets: &probe.diamond_facets,
        };
        verify_live_contract_with_hash(
            &spec.mode,
            &obs,
            observed_codehash,
            metamorphic,
            spec.proxy_policy,
        )
        .map_err(|err| map_registry_verify_err(spec.address, err))
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "parity test covers all 6 proxy modes, beacon verification, and 1-selector diamond"
    )]
    fn cached_hash_proxy_beacon_and_single_selector_diamond_match_reference() {
        let hdr = test_header();
        let beneficiary = address!("0x9999000000000000000000000000000000000010");
        let prevrandao = B256::repeat_byte(0x77);
        let impl_ok = address!("0x4000000000000000000000000000000000000001");
        let impl_alt = address!("0x4000000000000000000000000000000000000002");
        let beacon_addr = address!("0x4000000000000000000000000000000000000003");
        let p_1967 = address!("0x4000000000000000000000000000000000000011");
        let p_beacon = address!("0x4000000000000000000000000000000000000012");
        let p_1167 = address!("0x4000000000000000000000000000000000000013");
        let p_mtoken = address!("0x4000000000000000000000000000000000000014");
        let p_unitroller = address!("0x4000000000000000000000000000000000000015");
        let p_7702 = address!("0x4000000000000000000000000000000000000016");
        let p_diamond1 = address!("0x4000000000000000000000000000000000000017");

        let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
        let h_impl = snap.insert_contract(impl_ok, &[0x60u8, 0x01, 0x00], U256::ZERO, 1);
        let h_alt = snap.insert_contract(impl_alt, &[0x60u8, 0x02, 0x00], U256::ZERO, 1);
        let beacon_code = make_return_address_runtime(impl_ok);
        let h_beacon = snap.insert_contract(beacon_addr, &beacon_code, U256::ZERO, 1);
        let h_1967 = snap.insert_contract(p_1967, &[0x60u8, 0x10, 0x00], U256::ZERO, 1);
        snap.insert_storage(
            p_1967,
            U256::from_be_bytes(EIP1967_IMPLEMENTATION_SLOT.0),
            U256::from_be_bytes(B256::left_padding_from(impl_ok.as_slice()).0),
        );
        let h_proxy_beacon = snap.insert_contract(p_beacon, &[0x60u8, 0x11, 0x00], U256::ZERO, 1);
        snap.insert_storage(
            p_beacon,
            U256::from_be_bytes(EIP1967_BEACON_SLOT.0),
            U256::from_be_bytes(B256::left_padding_from(beacon_addr.as_slice()).0),
        );
        let c_1167 = make_eip1167_runtime(impl_ok);
        let h_1167 = snap.insert_contract(p_1167, &c_1167, U256::ZERO, 1);
        let c_ret_impl = make_return_address_runtime(impl_ok);
        let h_mtoken = snap.insert_contract(p_mtoken, &c_ret_impl, U256::ZERO, 1);
        let h_unitroller = snap.insert_contract(p_unitroller, &c_ret_impl, U256::ZERO, 1);
        snap.insert_storage(
            p_unitroller,
            U256::from_be_bytes(COMPOUND_UNITROLLER_IMPL_SLOT.0),
            U256::from_be_bytes(B256::left_padding_from(impl_ok.as_slice()).0),
        );
        let c_7702 = hpm_registry::eip7702_designator_bytes(impl_ok);
        let h_7702 = snap.insert_contract(p_7702, &c_7702, U256::ZERO, 1);
        let sel1 = [0x11, 0x22, 0x33, 0x44];
        let h_diamond1 = snap.insert_contract(p_diamond1, &DIAMOND_MOCK_RUNTIME, U256::ZERO, 1);
        snap.insert_storage(
            p_diamond1,
            diamond_selector_slot(sel1),
            U256::from_be_bytes(B256::left_padding_from(impl_ok.as_slice()).0),
        );

        let backend = SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
            snap,
            WitnessMissPolicy::AllowEmptyAccountLookup,
        ));
        let req = test_request(hdr, beneficiary, prevrandao);

        // Verify beacon cached-hash fast path matches reference.
        let s_beacon = build_session(hdr, beneficiary, prevrandao, &backend);
        let (obs_b_addr, obs_b_hash) = verify_eip1967_beacon_contract(
            &s_beacon.state_view(),
            hdr.chain.chain_id(),
            p_beacon,
            Some(beacon_addr),
            Some(h_beacon),
            &req,
            None,
            None,
        )
        .expect("beacon must pass");
        assert_eq!((obs_b_addr, obs_b_hash), (beacon_addr, h_beacon));

        let specs = [
            ContractVerificationSpec {
                address: p_1967,
                expected_codehash: h_1967,
                mode: ProxyVerificationMode::Eip1967 {
                    expected_impl_codehash: h_impl,
                },
                proxy_policy: MutableProxyPolicy::PinImplementationStrict,
                expected_beacon_address: None,
                expected_beacon_codehash: None,
            },
            ContractVerificationSpec {
                address: p_1967,
                expected_codehash: h_1967,
                mode: ProxyVerificationMode::Eip1967 {
                    expected_impl_codehash: h_alt,
                },
                proxy_policy: MutableProxyPolicy::AllowUpgradedWithReapproval,
                expected_beacon_address: None,
                expected_beacon_codehash: None,
            },
            ContractVerificationSpec {
                address: p_beacon,
                expected_codehash: h_proxy_beacon,
                mode: ProxyVerificationMode::Eip1967Beacon {
                    expected_impl_codehash: h_impl,
                },
                proxy_policy: MutableProxyPolicy::PinImplementationStrict,
                expected_beacon_address: Some(beacon_addr),
                expected_beacon_codehash: Some(h_beacon),
            },
            ContractVerificationSpec {
                address: p_1167,
                expected_codehash: h_1167,
                mode: ProxyVerificationMode::Eip1167Clone {
                    expected_impl_codehash: h_impl,
                },
                proxy_policy: MutableProxyPolicy::PinImplementationStrict,
                expected_beacon_address: None,
                expected_beacon_codehash: None,
            },
            ContractVerificationSpec {
                address: p_mtoken,
                expected_codehash: h_mtoken,
                mode: ProxyVerificationMode::CompoundMTokenDelegator {
                    expected_impl_codehash: h_impl,
                },
                proxy_policy: MutableProxyPolicy::PinImplementationStrict,
                expected_beacon_address: None,
                expected_beacon_codehash: None,
            },
            ContractVerificationSpec {
                address: p_unitroller,
                expected_codehash: h_unitroller,
                mode: ProxyVerificationMode::CompoundUnitroller {
                    expected_impl_codehash: h_impl,
                },
                proxy_policy: MutableProxyPolicy::PinImplementationStrict,
                expected_beacon_address: None,
                expected_beacon_codehash: None,
            },
            ContractVerificationSpec {
                address: p_7702,
                expected_codehash: h_7702,
                mode: ProxyVerificationMode::Eip7702DelegatedEoa {
                    expected_delegate_codehash: h_impl,
                },
                proxy_policy: MutableProxyPolicy::PinImplementationStrict,
                expected_beacon_address: None,
                expected_beacon_codehash: None,
            },
            ContractVerificationSpec {
                address: p_diamond1,
                expected_codehash: h_diamond1,
                mode: ProxyVerificationMode::Eip2535Diamond {
                    selector_facets: vec![DiamondFacetPin {
                        selector: sel1,
                        expected_facet_address: impl_ok,
                        expected_facet_codehash: h_impl,
                    }],
                },
                proxy_policy: MutableProxyPolicy::PinImplementationStrict,
                expected_beacon_address: None,
                expected_beacon_codehash: None,
            },
        ];

        for spec in &specs {
            let mut s_fast = build_session(hdr, beneficiary, prevrandao, &backend);
            let mut local = LocalPrestateCache::default();
            let mut caches = PrestateCaches {
                local: &mut local,
                batch: None,
            };
            let fast = run_single_contract_verification(
                &mut s_fast,
                spec,
                &req,
                spec.expected_beacon_address,
                &mut caches,
            )
            .expect("cached-hash fast path must pass");

            let mut s_ref = build_session(hdr, beneficiary, prevrandao, &backend);
            let reference = if matches!(spec.mode, ProxyVerificationMode::Eip2535Diamond { .. }) {
                verify_diamond_reference(&mut s_ref, spec, req.mandate.metamorphic)
                    .expect("diamond reference must pass")
            } else {
                verify_proxy_reference(
                    &mut s_ref,
                    spec,
                    req.mandate.metamorphic,
                    spec.expected_beacon_address,
                )
                .expect("proxy reference must pass")
            };
            assert_eq!(fast, reference, "receipt mismatch on {:?}", spec.mode);
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "negative parity test covers E3032, E3033, and E3034 across proxies and beacons"
    )]
    fn cached_hash_proxy_and_beacon_negative_guards_fail_closed_with_exact_errors() {
        let hdr = test_header();
        let beneficiary = address!("0x9999000000000000000000000000000000000011");
        let prevrandao = B256::repeat_byte(0x88);
        let impl_sd = address!("0x5000000000000000000000000000000000000001");
        let impl_7702 = address!("0x5000000000000000000000000000000000000002");
        let impl_ok = address!("0x5000000000000000000000000000000000000003");
        let p_sd = address!("0x5000000000000000000000000000000000000011");
        let p_7702_impl = address!("0x5000000000000000000000000000000000000012");
        let p_unitroller_bad = address!("0x5000000000000000000000000000000000000013");
        let p_7702_drift = address!("0x5000000000000000000000000000000000000014");

        let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
        let h_sd = snap.insert_contract(impl_sd, &[0x60u8, 0x00, 0xff], U256::ZERO, 1);
        let nested_7702 = hpm_registry::eip7702_designator_bytes(impl_ok);
        let h_nested_7702 = snap.insert_contract(impl_7702, &nested_7702, U256::ZERO, 1);
        let h_ok = snap.insert_contract(impl_ok, &[0x60u8, 0x05, 0x00], U256::ZERO, 1);

        let h_p_sd = snap.insert_contract(p_sd, &[0x60u8, 0x20, 0x00], U256::ZERO, 1);
        snap.insert_storage(
            p_sd,
            U256::from_be_bytes(EIP1967_IMPLEMENTATION_SLOT.0),
            U256::from_be_bytes(B256::left_padding_from(impl_sd.as_slice()).0),
        );
        snap.insert_storage(
            p_sd,
            U256::from_be_bytes(EIP1967_BEACON_SLOT.0),
            U256::from_be_bytes(B256::left_padding_from(impl_sd.as_slice()).0),
        );
        let h_p_7702_impl = snap.insert_contract(p_7702_impl, &[0x60u8, 0x21, 0x00], U256::ZERO, 1);
        snap.insert_storage(
            p_7702_impl,
            U256::from_be_bytes(EIP1967_IMPLEMENTATION_SLOT.0),
            U256::from_be_bytes(B256::left_padding_from(impl_7702.as_slice()).0),
        );
        let c_ret_ok = make_return_address_runtime(impl_ok);
        let h_unitroller = snap.insert_contract(p_unitroller_bad, &c_ret_ok, U256::ZERO, 1);
        snap.insert_storage(
            p_unitroller_bad,
            U256::from_be_bytes(COMPOUND_UNITROLLER_IMPL_SLOT.0),
            U256::from_be_bytes(B256::left_padding_from(impl_sd.as_slice()).0),
        );
        let c_7702 = hpm_registry::eip7702_designator_bytes(impl_ok);
        let h_p_7702 = snap.insert_contract(p_7702_drift, &c_7702, U256::ZERO, 1);

        let backend = SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
            snap,
            WitnessMissPolicy::AllowEmptyAccountLookup,
        ));
        let req = test_request(hdr, beneficiary, prevrandao);

        let bad_cases = [
            // E3033: SELFDESTRUCT in EIP-1967 impl even under AllowUpgradedWithReapproval.
            (
                ContractVerificationSpec {
                    address: p_sd,
                    expected_codehash: h_p_sd,
                    mode: ProxyVerificationMode::Eip1967 {
                        expected_impl_codehash: h_sd,
                    },
                    proxy_policy: MutableProxyPolicy::AllowUpgradedWithReapproval,
                    expected_beacon_address: None,
                    expected_beacon_codehash: None,
                },
                DiagCode::E3033,
            ),
            // E3034: EIP-7702 designator as EIP-1967 impl.
            (
                ContractVerificationSpec {
                    address: p_7702_impl,
                    expected_codehash: h_p_7702_impl,
                    mode: ProxyVerificationMode::Eip1967 {
                        expected_impl_codehash: h_nested_7702,
                    },
                    proxy_policy: MutableProxyPolicy::AllowUpgradedWithReapproval,
                    expected_beacon_address: None,
                    expected_beacon_codehash: None,
                },
                DiagCode::E3034,
            ),
            // E3032: Unitroller slot-2 disagrees with comptrollerImplementation().
            (
                ContractVerificationSpec {
                    address: p_unitroller_bad,
                    expected_codehash: h_unitroller,
                    mode: ProxyVerificationMode::CompoundUnitroller {
                        expected_impl_codehash: h_ok,
                    },
                    proxy_policy: MutableProxyPolicy::PinImplementationStrict,
                    expected_beacon_address: None,
                    expected_beacon_codehash: None,
                },
                DiagCode::E3032,
            ),
            // E3034: EIP-7702 delegate drift must fail closed even under AllowUpgradedWithReapproval.
            (
                ContractVerificationSpec {
                    address: p_7702_drift,
                    expected_codehash: h_p_7702,
                    mode: ProxyVerificationMode::Eip7702DelegatedEoa {
                        expected_delegate_codehash: h_sd,
                    },
                    proxy_policy: MutableProxyPolicy::AllowUpgradedWithReapproval,
                    expected_beacon_address: None,
                    expected_beacon_codehash: None,
                },
                DiagCode::E3034,
            ),
        ];

        for (spec, expected_code) in &bad_cases {
            let mut s_fast = build_session(hdr, beneficiary, prevrandao, &backend);
            let mut local = LocalPrestateCache::default();
            let mut caches = PrestateCaches {
                local: &mut local,
                batch: None,
            };
            let fast_err =
                run_single_contract_verification(&mut s_fast, spec, &req, None, &mut caches)
                    .expect_err("negative case must fail closed");
            let mut s_ref = build_session(hdr, beneficiary, prevrandao, &backend);
            let ref_err = verify_proxy_reference(&mut s_ref, spec, req.mandate.metamorphic, None)
                .expect_err("reference must also fail closed");
            assert_eq!(fast_err.to_string(), ref_err.to_string());
            assert!(
                matches!(fast_err, SimError::VerificationFailed { code, .. } if code == *expected_code),
                "expected {expected_code:?}, got {fast_err:?}"
            );
        }

        // Beacon SELFDESTRUCT must also fall through and fail closed.
        let s_b = build_session(hdr, beneficiary, prevrandao, &backend);
        assert!(
            verify_eip1967_beacon_contract(
                &s_b.state_view(),
                hdr.chain.chain_id(),
                p_sd,
                Some(impl_sd),
                Some(h_sd),
                &req,
                None,
                None,
            )
            .is_err()
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies shared beacon/impl/codehash cache parity and strict env/block isolation"
    )]
    fn shared_beacon_and_impl_caches_match_reference_and_bind_view_env() {
        let hdr = test_header();
        let beneficiary_a = address!("0x9999000000000000000000000000000000000001");
        let beneficiary_b = address!("0x9999000000000000000000000000000000000002");
        let impl_a = address!("0x500000000000000000000000000000000000000a");
        let impl_b = address!("0x500000000000000000000000000000000000000b");
        let randao_a = B256::left_padding_from(impl_a.as_slice());
        let randao_b = B256::left_padding_from(impl_b.as_slice());

        // Beacon returning COINBASE (0x41) or PREVRANDAO (0x44) or fixed impl_a.
        let beacon_cb = address!("0x5100000000000000000000000000000000000001");
        let beacon_rd = address!("0x5100000000000000000000000000000000000002");
        let beacon_fixed = address!("0x5100000000000000000000000000000000000003");
        let proxy_1 = address!("0x5200000000000000000000000000000000000001");
        let proxy_2 = address!("0x5200000000000000000000000000000000000002");
        let proxy_cb_1 = address!("0x5200000000000000000000000000000000000003");
        let proxy_cb_2 = address!("0x5200000000000000000000000000000000000004");
        let proxy_rd_1 = address!("0x5200000000000000000000000000000000000005");
        let proxy_rd_2 = address!("0x5200000000000000000000000000000000000006");
        let plain_1 = address!("0x5300000000000000000000000000000000000001");
        let plain_2 = address!("0x5300000000000000000000000000000000000002");

        let code_cb = [0x41u8, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3];
        let code_rd = [0x44u8, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3];
        let code_fixed = make_return_address_runtime(impl_a);
        let code_proxy = [0x60u8, 0x10, 0x00];
        let code_impl_a = [0x60u8, 0x21, 0x00];
        let code_impl_b = [0x60u8, 0x22, 0x00];
        let beacon_slot = U256::from_be_bytes(EIP1967_BEACON_SLOT.0);

        let mut snap = OfflineWitnessSnapshot::pinned_to(hdr);
        let h_impl_a = snap.insert_contract(impl_a, &code_impl_a, U256::ZERO, 1);
        let h_impl_b = snap.insert_contract(impl_b, &code_impl_b, U256::ZERO, 1);
        let h_beacon_cb = snap.insert_contract(beacon_cb, &code_cb, U256::ZERO, 1);
        let h_beacon_rd = snap.insert_contract(beacon_rd, &code_rd, U256::ZERO, 1);
        let h_beacon_fixed = snap.insert_contract(beacon_fixed, &code_fixed, U256::ZERO, 1);
        let h_proxy = snap.insert_contract(proxy_1, &code_proxy, U256::ZERO, 1);
        snap.insert_contract(proxy_2, &code_proxy, U256::ZERO, 1);
        snap.insert_contract(proxy_cb_1, &code_proxy, U256::ZERO, 1);
        snap.insert_contract(proxy_cb_2, &code_proxy, U256::ZERO, 1);
        snap.insert_contract(proxy_rd_1, &code_proxy, U256::ZERO, 1);
        snap.insert_contract(proxy_rd_2, &code_proxy, U256::ZERO, 1);
        let h_plain = snap.insert_contract(plain_1, &code_proxy, U256::ZERO, 1);
        snap.insert_contract(plain_2, &code_proxy, U256::ZERO, 1);

        snap.insert_storage(proxy_1, beacon_slot, address_to_u256(beacon_fixed));
        snap.insert_storage(proxy_2, beacon_slot, address_to_u256(beacon_fixed));
        snap.insert_storage(proxy_cb_1, beacon_slot, address_to_u256(beacon_cb));
        snap.insert_storage(proxy_cb_2, beacon_slot, address_to_u256(beacon_cb));
        snap.insert_storage(proxy_rd_1, beacon_slot, address_to_u256(beacon_rd));
        snap.insert_storage(proxy_rd_2, beacon_slot, address_to_u256(beacon_rd));

        let backend = SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
            snap,
            WitnessMissPolicy::AllowEmptyAccountLookup,
        ));
        let shared = PreStateVerificationCache::new();

        // 1. Multiple proxies sharing one beacon + shared clean codehash (strict, drift, plain).
        let req = test_request(hdr, beneficiary_a, randao_a);
        let mut session = build_session(hdr, beneficiary_a, randao_a, &backend);
        let mut local = LocalPrestateCache::default();
        for p in [proxy_1, proxy_2] {
            let b = verify_eip1967_beacon_contract(
                &session.state_view(),
                hdr.chain.chain_id(),
                p,
                Some(beacon_fixed),
                Some(h_beacon_fixed),
                &req,
                Some(&mut local),
                Some(&shared),
            )
            .expect("shared beacon must pass");
            assert_eq!(b, (beacon_fixed, h_beacon_fixed));
        }
        let mut caches = PrestateCaches {
            local: &mut local,
            batch: Some(&shared),
        };
        let spec_p1 = ContractVerificationSpec {
            address: proxy_1,
            expected_codehash: h_proxy,
            mode: ProxyVerificationMode::Eip1967Beacon {
                expected_impl_codehash: h_impl_a,
            },
            proxy_policy: MutableProxyPolicy::PinImplementationStrict,
            expected_beacon_address: Some(beacon_fixed),
            expected_beacon_codehash: Some(h_beacon_fixed),
        };
        let spec_p2_drift = ContractVerificationSpec {
            address: proxy_2,
            expected_codehash: h_proxy,
            mode: ProxyVerificationMode::Eip1967Beacon {
                expected_impl_codehash: h_impl_b,
            },
            proxy_policy: MutableProxyPolicy::AllowUpgradedWithReapproval,
            expected_beacon_address: Some(beacon_fixed),
            expected_beacon_codehash: Some(h_beacon_fixed),
        };
        let spec_p2_strict_fail = ContractVerificationSpec {
            address: proxy_2,
            expected_codehash: h_proxy,
            mode: ProxyVerificationMode::Eip1967Beacon {
                expected_impl_codehash: h_impl_b,
            },
            proxy_policy: MutableProxyPolicy::PinImplementationStrict,
            expected_beacon_address: Some(beacon_fixed),
            expected_beacon_codehash: Some(h_beacon_fixed),
        };
        let r1 = run_single_contract_verification(
            &mut session,
            &spec_p1,
            &req,
            Some(beacon_fixed),
            &mut caches,
        )
        .expect("proxy_1 passes");
        assert!(!r1.requires_reapproval);
        assert_eq!(r1.verified_implementation, Some(impl_a));
        let r2 = run_single_contract_verification(
            &mut session,
            &spec_p2_drift,
            &req,
            Some(beacon_fixed),
            &mut caches,
        )
        .expect("proxy_2 drift with reapproval passes");
        assert!(r2.requires_reapproval);
        assert_eq!(r2.verified_implementation, Some(impl_a));
        assert_eq!(r2.verified_impl_codehash, Some(h_impl_a));
        let err_strict = run_single_contract_verification(
            &mut session,
            &spec_p2_strict_fail,
            &req,
            Some(beacon_fixed),
            &mut caches,
        )
        .expect_err("strict drift must still fail closed even on cached beacon/impl");
        let mut ref_session = build_session(hdr, beneficiary_a, randao_a, &backend);
        let ref_err = verify_proxy_reference(
            &mut ref_session,
            &spec_p2_strict_fail,
            req.mandate.metamorphic,
            Some(beacon_fixed),
        )
        .expect_err("reference strict drift fails");
        assert_eq!(err_strict.to_string(), ref_err.to_string());

        // Plain ProxyVerificationMode::None shared codehash fast path.
        for p in [plain_1, plain_2] {
            let spec_plain = ContractVerificationSpec {
                address: p,
                expected_codehash: h_plain,
                mode: ProxyVerificationMode::None,
                proxy_policy: MutableProxyPolicy::PinImplementationStrict,
                expected_beacon_address: None,
                expected_beacon_codehash: None,
            };
            let fast = run_single_contract_verification(
                &mut session,
                &spec_plain,
                &req,
                None,
                &mut caches,
            )
            .expect("plain contract passes");
            let mut s_ref = build_session(hdr, beneficiary_a, randao_a, &backend);
            let reference =
                verify_proxy_reference(&mut s_ref, &spec_plain, req.mandate.metamorphic, None)
                    .expect("reference plain passes");
            assert_eq!(fast, reference);
        }

        // 2. BeaconViewKey must isolate COINBASE (beneficiary) across distinct proxies sharing beacon_cb.
        let spec_cb_1 = ContractVerificationSpec {
            address: proxy_cb_1,
            expected_codehash: h_proxy,
            mode: ProxyVerificationMode::Eip1967Beacon {
                expected_impl_codehash: h_impl_a,
            },
            proxy_policy: MutableProxyPolicy::PinImplementationStrict,
            expected_beacon_address: Some(beacon_cb),
            expected_beacon_codehash: Some(h_beacon_cb),
        };
        let spec_cb_2 = ContractVerificationSpec {
            address: proxy_cb_2,
            expected_codehash: h_proxy,
            mode: ProxyVerificationMode::Eip1967Beacon {
                expected_impl_codehash: h_impl_a,
            },
            proxy_policy: MutableProxyPolicy::PinImplementationStrict,
            expected_beacon_address: Some(beacon_cb),
            expected_beacon_codehash: Some(h_beacon_cb),
        };
        let req_cb_a = test_request(hdr, impl_a, randao_a);
        let mut s_cb_a = build_session(hdr, impl_a, randao_a, &backend);
        let mut local_cb_a = LocalPrestateCache::default();
        let mut caches_cb_a = PrestateCaches {
            local: &mut local_cb_a,
            batch: Some(&shared),
        };
        run_single_contract_verification(
            &mut s_cb_a,
            &spec_cb_1,
            &req_cb_a,
            Some(beacon_cb),
            &mut caches_cb_a,
        )
        .expect("beacon_cb returns COINBASE=impl_a");

        let req_cb_b = test_request(hdr, impl_b, randao_a);
        let mut s_cb_b = build_session(hdr, impl_b, randao_a, &backend);
        let mut local_cb_b = LocalPrestateCache::default();
        let mut caches_cb_b = PrestateCaches {
            local: &mut local_cb_b,
            batch: Some(&shared),
        };
        let err_cb = run_single_contract_verification(
            &mut s_cb_b,
            &spec_cb_2,
            &req_cb_b,
            Some(beacon_cb),
            &mut caches_cb_b,
        )
        .expect_err("different COINBASE must not reuse cached beacon_cb -> impl_a");
        assert!(matches!(err_cb, SimError::VerificationFailed { .. }));

        // 3. BeaconViewKey must isolate PREVRANDAO across distinct proxies sharing beacon_rd.
        let spec_rd_1 = ContractVerificationSpec {
            address: proxy_rd_1,
            expected_codehash: h_proxy,
            mode: ProxyVerificationMode::Eip1967Beacon {
                expected_impl_codehash: h_impl_a,
            },
            proxy_policy: MutableProxyPolicy::PinImplementationStrict,
            expected_beacon_address: Some(beacon_rd),
            expected_beacon_codehash: Some(h_beacon_rd),
        };
        let spec_rd_2 = ContractVerificationSpec {
            address: proxy_rd_2,
            expected_codehash: h_proxy,
            mode: ProxyVerificationMode::Eip1967Beacon {
                expected_impl_codehash: h_impl_a,
            },
            proxy_policy: MutableProxyPolicy::PinImplementationStrict,
            expected_beacon_address: Some(beacon_rd),
            expected_beacon_codehash: Some(h_beacon_rd),
        };
        let req_rd_a = test_request(hdr, beneficiary_b, randao_a);
        let mut s_rd_a = build_session(hdr, beneficiary_b, randao_a, &backend);
        let mut local_rd_a = LocalPrestateCache::default();
        let mut caches_rd_a = PrestateCaches {
            local: &mut local_rd_a,
            batch: Some(&shared),
        };
        run_single_contract_verification(
            &mut s_rd_a,
            &spec_rd_1,
            &req_rd_a,
            Some(beacon_rd),
            &mut caches_rd_a,
        )
        .expect("beacon_rd returns PREVRANDAO=impl_a");

        let req_rd_b = test_request(hdr, beneficiary_b, randao_b);
        let mut s_rd_b = build_session(hdr, beneficiary_b, randao_b, &backend);
        let mut local_rd_b = LocalPrestateCache::default();
        let mut caches_rd_b = PrestateCaches {
            local: &mut local_rd_b,
            batch: Some(&shared),
        };
        let err_rd = run_single_contract_verification(
            &mut s_rd_b,
            &spec_rd_2,
            &req_rd_b,
            Some(beacon_rd),
            &mut caches_rd_b,
        )
        .expect_err("different PREVRANDAO must not reuse cached beacon_rd -> impl_a");
        assert!(matches!(err_rd, SimError::VerificationFailed { .. }));
    }
}
