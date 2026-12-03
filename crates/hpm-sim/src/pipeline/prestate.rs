//! Step 1: context pinning (`FC-01`, `FC-08`) and pre-state contract and proxy verification
//! (`FC-02`).
#![deny(clippy::arithmetic_side_effects)]

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{Address, B256, U256, keccak256};
use hpm_domain::DiagCode;
use hpm_execution_ir::{LoweredBundle, SealedCodePin, SealedProxyExpectation};
use hpm_registry::{
    COMPOUND_UNITROLLER_IMPL_SLOT, DiamondFacetPin, EIP1967_BEACON_SLOT,
    EIP1967_IMPLEMENTATION_SLOT, FACET_ADDRESS_SELECTOR, IMPLEMENTATION_SELECTOR,
    LiveContractObservation, LiveVerificationReceipt, MutableProxyPolicy, ObservedDiamondFacet,
    ProxyVerificationMode, eip7702_designator_codehash, extract_eip7702_delegate,
    verify_eip7702_designator_bytes, verify_live_contract,
};
use hpm_rpc::SnapshotHeader;
use revm::DatabaseRef;
use revm::database::CacheDB;

use super::observe::{collect_managed_custody_accounts, static_view_address};
use super::request::{ContractVerificationSpec, RegistryEnforcement, SimulationRequest};
use crate::chain_rules::{ChainSimulator, SimulationBlockMode};
use crate::db::SimBackendDb;
use crate::error::SimError;

pub(super) struct PreStateVerification {
    pub(super) receipts: Vec<LiveVerificationReceipt>,
    pub(super) verified_beacons: Vec<(Address, B256)>,
    pub(super) verified_eip7702_delegates: BTreeMap<Address, B256>,
}

pub(super) fn merge_verified_codehashes(
    bundle: &LoweredBundle,
    verification_receipts: &[LiveVerificationReceipt],
    verified_beacons: &[(Address, B256)],
) -> Result<BTreeMap<Address, B256>, SimError> {
    let mut verified = bundle.verified_codehashes.clone();
    for (&addr, &hash) in &bundle.verified_impl_codehashes {
        if let Some(&prev) = verified.get(&addr)
            && prev != hash
        {
            return Err(SimError::VerificationFailed {
                code: DiagCode::E3031,
                address: addr,
                detail: format!("contradictory bundle codehash pins for {addr}: {prev} vs {hash}"),
            });
        }
        verified.insert(addr, hash);
    }
    for &(beacon_addr, beacon_hash) in verified_beacons {
        if let Some(&pinned_beacon) = verified.get(&beacon_addr) {
            if pinned_beacon != beacon_hash {
                return Err(SimError::VerificationFailed {
                    code: DiagCode::E3032,
                    address: beacon_addr,
                    detail: format!(
                        "observed EIP-1967 Beacon codehash {beacon_hash} contradicts sealed pin {pinned_beacon}"
                    ),
                });
            }
        } else {
            verified.insert(beacon_addr, beacon_hash);
        }
    }
    for receipt in verification_receipts {
        // FC-02: NEVER let a request-level receipt silently overwrite an already-sealed bundle pin!
        if let Some(&pinned) = verified.get(&receipt.address) {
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
        } else {
            verified.insert(receipt.address, receipt.verified_codehash);
        }
        if let (Some(impl_addr), Some(impl_hash)) = (
            receipt.verified_implementation,
            receipt.verified_impl_codehash,
        ) {
            if let Some(&pinned_impl) = verified.get(&impl_addr) {
                if pinned_impl != impl_hash {
                    return Err(SimError::VerificationFailed {
                        code: DiagCode::E3032,
                        address: impl_addr,
                        detail: format!(
                            "observed proxy implementation codehash {impl_hash} contradicts sealed pin {pinned_impl}"
                        ),
                    });
                }
            } else {
                verified.insert(impl_addr, impl_hash);
            }
        }
        for receipt_facet in &receipt.verified_facets {
            if let Some(&pinned_facet) = verified.get(&receipt_facet.expected_facet_address) {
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
            } else {
                verified.insert(
                    receipt_facet.expected_facet_address,
                    receipt_facet.expected_facet_codehash,
                );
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
) -> Result<(), SimError> {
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
    if let Some(expected_exec_id) = req.expected_execution_id {
        bundle.verify_byte_identity(expected_exec_id)?;
    }
    Ok(())
}

fn sealed_proxy_to_verification_mode(
    overlay: &CacheDB<SimBackendDb>,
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
            for sel in &pin.invoked_selectors {
                if !selector_facets.iter().any(|f| f.selector == *sel) {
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
            let raw = read_account_bytecode(overlay, pin.address)?;
            let _ = verify_eip7702_designator_bytes(pin.address, &raw, *expected_delegate_address)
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

const fn expected_sealed_impl_address(proxy: &SealedProxyExpectation) -> Option<Address> {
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

/// Verifies intermediate EIP-1967 Beacon address and runtime bytecode for BOTH sealed pins and
/// request-level [`ContractVerificationSpec`] entries (`FC-02`).
fn verify_eip1967_beacon_contract(
    overlay: &CacheDB<SimBackendDb>,
    chain_id: hpm_domain::ChainId,
    proxy_address: Address,
    expected_beacon_address: Option<Address>,
    expected_beacon_codehash: Option<B256>,
    req: &SimulationRequest<'_>,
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

    let beacon_slot = U256::from_be_bytes(EIP1967_BEACON_SLOT.0);
    let beacon_val = overlay.storage_ref(proxy_address, beacon_slot)?;
    let actual_beacon = Address::from_word(B256::from(beacon_val.to_be_bytes::<32>()));
    let beacon_runtime = read_account_bytecode(overlay, actual_beacon)?;
    let actual_beacon_hash = hpm_registry::verify_beacon_runtime_bytecode(
        proxy_address,
        actual_beacon,
        exp_beacon,
        exp_beacon_hash,
        &beacon_runtime,
        req.mandate.metamorphic,
    )
    .map_err(|e| SimError::VerificationFailed {
        code: DiagCode::E3032,
        address: proxy_address,
        detail: e.to_string(),
    })?;
    Ok((actual_beacon, actual_beacon_hash))
}

fn verify_sealed_code_pin(
    chain_sim: &ChainSimulator,
    overlay: &CacheDB<SimBackendDb>,
    chain_id: hpm_domain::ChainId,
    pin: &SealedCodePin,
    req: &SimulationRequest<'_>,
) -> Result<(LiveVerificationReceipt, Option<(Address, B256)>), SimError> {
    let mode = sealed_proxy_to_verification_mode(overlay, pin)?;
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
                overlay,
                chain_id,
                pin.address,
                *expected_beacon_address,
                *expected_beacon_codehash,
                req,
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
    let receipt = run_single_contract_verification(chain_sim, overlay, &spec, req)?;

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

fn check_unexpected_eip7702_delegations(
    overlay: &CacheDB<SimBackendDb>,
    bundle: &LoweredBundle,
    req: &SimulationRequest<'_>,
) -> Result<(), SimError> {
    let mut declared_7702: BTreeSet<Address> = bundle
        .sealed_code_pins
        .iter()
        .filter(|p| matches!(p.proxy, SealedProxyExpectation::Eip7702DelegatedEoa { .. }))
        .map(|p| p.address)
        .collect();
    for c in &req.contract_checks {
        if matches!(c.mode, ProxyVerificationMode::Eip7702DelegatedEoa { .. }) {
            declared_7702.insert(c.address);
        }
    }
    let mut eip7702_watch = collect_managed_custody_accounts(bundle, req);
    eip7702_watch.insert(bundle.target_address);
    for &recip in &req.allowed_recipients {
        eip7702_watch.insert(recip);
    }
    for addr in eip7702_watch {
        if declared_7702.contains(&addr) {
            continue;
        }
        let raw = read_account_bytecode(overlay, addr)?;
        if let Some(delegate) = extract_eip7702_delegate(&raw) {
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
    let mut bundle_pins = bundle.verified_codehashes.clone();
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

pub(super) fn verify_pre_state_contracts(
    chain_sim: &ChainSimulator,
    overlay: &CacheDB<SimBackendDb>,
    bundle: &LoweredBundle,
    req: &SimulationRequest<'_>,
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
    check_unexpected_eip7702_delegations(overlay, bundle, req)?;
    let bundle_pins = collect_bundle_code_pins(bundle)?;

    let mut receipts = Vec::new();
    let mut verified_beacons = Vec::new();
    let mut verified_eip7702_delegates = BTreeMap::new();
    let mut sealed_pin_addrs = BTreeSet::new();

    // 1. Verify EVERY sealed `SealedCodePin` first with strict policy (cannot be suppressed,
    //    and cannot downgrade manifest proxy constraints!).
    for pin in &bundle.sealed_code_pins {
        sealed_pin_addrs.insert(pin.address);
        let (receipt, beacon_pin) =
            verify_sealed_code_pin(chain_sim, overlay, bundle.chain.chain_id(), pin, req)?;
        if let Some(beacon) = beacon_pin {
            verified_beacons.push(beacon);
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
            chain_sim,
            overlay,
            bundle.chain.chain_id(),
            &bundle_pins,
            &sealed_pin_addrs,
            spec,
            req,
            &mut receipts,
            &mut verified_beacons,
            &mut verified_eip7702_delegates,
        )?;
    }

    // 3. INDEPENDENTLY verify remaining sealed bundle pins in `verified_codehashes` /
    //    `verified_impl_codehashes` directly against pre-state bytecode AND manifest proxy rules!
    verify_remaining_bundle_pins(
        chain_sim,
        overlay,
        bundle.chain.chain_id(),
        &bundle_pins,
        &sealed_pin_addrs,
        req,
        &mut receipts,
    )?;

    Ok(PreStateVerification {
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
    chain_sim: &ChainSimulator,
    overlay: &CacheDB<SimBackendDb>,
    chain_id: hpm_domain::ChainId,
    bundle_pins: &BTreeMap<Address, B256>,
    sealed_pin_addrs: &BTreeSet<Address>,
    spec: &ContractVerificationSpec,
    req: &SimulationRequest<'_>,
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
    if matches!(spec.mode, ProxyVerificationMode::Eip1967Beacon { .. }) {
        let beacon_pin = verify_eip1967_beacon_contract(
            overlay,
            chain_id,
            spec.address,
            spec.expected_beacon_address,
            spec.expected_beacon_codehash,
            req,
        )?;
        verified_beacons.push(beacon_pin);
    }
    let receipt = run_single_contract_verification(chain_sim, overlay, spec, req)?;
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
    chain_sim: &ChainSimulator,
    overlay: &CacheDB<SimBackendDb>,
    chain_id: hpm_domain::ChainId,
    bundle_pins: &BTreeMap<Address, B256>,
    sealed_pin_addrs: &BTreeSet<Address>,
    req: &SimulationRequest<'_>,
    receipts: &mut Vec<LiveVerificationReceipt>,
) -> Result<(), SimError> {
    let already_receipted: BTreeSet<Address> = receipts.iter().map(|r| r.address).collect();
    for (&addr, &expected_hash) in bundle_pins {
        if sealed_pin_addrs.contains(&addr) || already_receipted.contains(&addr) {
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
        let receipt = run_single_contract_verification(chain_sim, overlay, &spec, req)?;
        receipts.push(receipt);
    }
    Ok(())
}

struct ProxyProbeResult {
    observed_impl: Option<Address>,
    impl_bytes: Option<Vec<u8>>,
    unitroller_slot2: Option<Address>,
    diamond_facets: Vec<ObservedDiamondFacet>,
}

fn probe_proxy_state(
    chain_sim: &ChainSimulator,
    overlay: &CacheDB<SimBackendDb>,
    spec: &ContractVerificationSpec,
    runtime_bytes: &[u8],
) -> Result<ProxyProbeResult, SimError> {
    let mut res = ProxyProbeResult {
        observed_impl: None,
        impl_bytes: None,
        unitroller_slot2: None,
        diamond_facets: Vec::new(),
    };
    match &spec.mode {
        // Plain code, and an account the node runs natively: the code and address are the
        // whole identity.
        ProxyVerificationMode::None | ProxyVerificationMode::NativePrecompile { .. } => {}
        ProxyVerificationMode::Eip1967 { .. } => {
            let slot_u256 = U256::from_be_bytes(EIP1967_IMPLEMENTATION_SLOT.0);
            let slot_val = overlay.storage_ref(spec.address, slot_u256)?;
            let impl_addr = Address::from_word(B256::from(slot_val.to_be_bytes::<32>()));
            res.observed_impl = Some(impl_addr);
            if !impl_addr.is_zero() {
                res.impl_bytes = Some(read_account_bytecode(overlay, impl_addr)?);
            }
        }
        ProxyVerificationMode::Eip1967Beacon { .. } => {
            let beacon_slot = U256::from_be_bytes(EIP1967_BEACON_SLOT.0);
            let beacon_val = overlay.storage_ref(spec.address, beacon_slot)?;
            let beacon_addr = Address::from_word(B256::from(beacon_val.to_be_bytes::<32>()));
            if !beacon_addr.is_zero() {
                let impl_addr =
                    static_view_address(chain_sim, overlay, beacon_addr, &IMPLEMENTATION_SELECTOR)?;
                res.observed_impl = Some(impl_addr);
                if !impl_addr.is_zero() {
                    res.impl_bytes = Some(read_account_bytecode(overlay, impl_addr)?);
                }
            }
        }
        ProxyVerificationMode::Eip1167Clone { .. } => {
            if let Some(target) = hpm_registry::extract_eip1167_clone_target(runtime_bytes) {
                res.observed_impl = Some(target);
                res.impl_bytes = Some(read_account_bytecode(overlay, target)?);
            }
        }
        ProxyVerificationMode::CompoundMTokenDelegator { .. } => {
            let impl_addr =
                static_view_address(chain_sim, overlay, spec.address, &IMPLEMENTATION_SELECTOR)?;
            res.observed_impl = Some(impl_addr);
            if !impl_addr.is_zero() {
                res.impl_bytes = Some(read_account_bytecode(overlay, impl_addr)?);
            }
        }
        ProxyVerificationMode::CompoundUnitroller { .. } => {
            let slot2 = U256::from_be_bytes(COMPOUND_UNITROLLER_IMPL_SLOT.0);
            let slot2_val = overlay.storage_ref(spec.address, slot2)?;
            let slot2_addr = Address::from_word(B256::from(slot2_val.to_be_bytes::<32>()));
            res.unitroller_slot2 = Some(slot2_addr);
            let call_addr = static_view_address(
                chain_sim,
                overlay,
                spec.address,
                &hpm_registry::COMPTROLLER_IMPL_SELECTOR,
            )?;
            res.observed_impl = Some(call_addr);
            if !call_addr.is_zero() {
                res.impl_bytes = Some(read_account_bytecode(overlay, call_addr)?);
            }
        }
        ProxyVerificationMode::Eip2535Diamond { selector_facets } => {
            for pin in selector_facets {
                let mut calldata = Vec::with_capacity(36);
                calldata.extend_from_slice(&FACET_ADDRESS_SELECTOR);
                calldata.extend_from_slice(&pin.selector);
                calldata.extend_from_slice(&[0u8; 28]);
                let facet_addr = static_view_address(chain_sim, overlay, spec.address, &calldata)?;
                let facet_code = read_account_bytecode(overlay, facet_addr)?;
                res.diamond_facets.push(ObservedDiamondFacet {
                    selector: pin.selector,
                    facet_address: facet_addr,
                    facet_runtime_bytecode: facet_code,
                });
            }
        }
        ProxyVerificationMode::Eip7702DelegatedEoa { .. } => {
            if let Some(delegate) = extract_eip7702_delegate(runtime_bytes) {
                res.observed_impl = Some(delegate);
                res.impl_bytes = Some(read_account_bytecode(overlay, delegate)?);
            }
        }
    }
    Ok(res)
}

fn run_single_contract_verification(
    chain_sim: &ChainSimulator,
    overlay: &CacheDB<SimBackendDb>,
    spec: &ContractVerificationSpec,
    req: &SimulationRequest<'_>,
) -> Result<LiveVerificationReceipt, SimError> {
    let runtime_bytes = read_account_bytecode(overlay, spec.address)?;
    let probe = probe_proxy_state(chain_sim, overlay, spec, &runtime_bytes)?;

    let obs = LiveContractObservation {
        address: spec.address,
        expected_codehash: spec.expected_codehash,
        runtime_bytecode: &runtime_bytes,
        observed_implementation: probe.observed_impl,
        implementation_runtime_bytecode: probe.impl_bytes.as_deref(),
        unitroller_slot2_address: probe.unitroller_slot2,
        diamond_facets: &probe.diamond_facets,
    };

    verify_live_contract(&spec.mode, &obs, req.mandate.metamorphic, spec.proxy_policy).map_err(
        |err| match err {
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
                address: spec.address,
                detail: other.to_string(),
            },
        },
    )
}

fn read_account_bytecode(
    overlay: &CacheDB<SimBackendDb>,
    address: Address,
) -> Result<Vec<u8>, SimError> {
    let Some(info) = overlay.basic_ref(address)? else {
        return Ok(Vec::new());
    };
    if let Some(code) = info.code {
        return Ok(code.original_byte_slice().to_vec());
    }
    if info.code_hash == revm::primitives::KECCAK_EMPTY || info.code_hash == B256::ZERO {
        return Ok(Vec::new());
    }
    let code = overlay.code_by_hash_ref(info.code_hash)?;
    Ok(code.original_byte_slice().to_vec())
}

/// Computes `keccak256` over runtime bytecode (convenience helper for test fixtures & verification).
#[must_use]
pub fn runtime_codehash(bytecode: &[u8]) -> B256 {
    keccak256(bytecode)
}
