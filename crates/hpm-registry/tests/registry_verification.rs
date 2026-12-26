//! Integration tests verifying `contracts/manifest.toml` loading (every contract and ABI) and
//! all 6 proxy verification modes plus `E3031`..`E3034` guards.

use std::path::PathBuf;

use alloy_primitives::{Address, B256, KECCAK256_EMPTY, address, keccak256};
use bytes::Bytes;
use hpm_domain::{AbiId, ChainId, ContractId, DiagCode, MetamorphicPolicy};
use hpm_registry::{
    ContractRef, ContractRegistry, DiamondFacetPin, LiveContractObservation, ManifestFile,
    MutableProxyPolicy, ObservedDiamondFacet, ProxyKind, ProxyVerificationMode, RegistryError,
    eip7702_designator_bytes, eip7702_designator_codehash, extract_eip1167_clone_target,
    extract_eip7702_delegate, scan_evm_bytecode_for_selfdestruct, verify_beacon_runtime_bytecode,
    verify_live_contract,
};

fn repo_contracts_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("contracts")
}

#[test]
fn loads_and_verifies_every_manifest_contract_and_abi() {
    let registry = ContractRegistry::load_from_dir(&repo_contracts_dir()).unwrap();
    assert_eq!(registry.schema_version(), "1.0.0");
    let manifest = ManifestFile::from_toml_str(
        &std::fs::read_to_string(repo_contracts_dir().join("manifest.toml")).unwrap(),
    )
    .unwrap();
    assert_eq!(registry.contract_count(), manifest.contracts.len());
    assert!(
        registry.contract_count() >= 118,
        "the pre-desired-state pins are kept"
    );

    // Spot-check WETH Mainnet, Pendle Router v4 Diamond, Moonwell Unitroller, Beefy Clone.
    let weth_id = ContractId::new("weth_eth").unwrap();
    let weth = registry.resolve(&ContractRef::Id(weth_id)).unwrap();
    assert_eq!(weth.chain_id, ChainId(1));
    assert_eq!(
        weth.address,
        address!("C02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2")
    );
    assert_eq!(weth.proxy_kind, ProxyKind::None);
    assert!(weth.abi_ref().function("deposit").is_some());

    let pendle = registry
        .get_by_id(&ContractId::new("pendle_router_v4_eth").unwrap())
        .unwrap();
    assert_eq!(pendle.proxy_kind, ProxyKind::Eip2535Diamond);

    let moonwell = registry
        .get_by_id(&ContractId::new("moonwell_comptroller_base").unwrap())
        .unwrap();
    assert_eq!(moonwell.proxy_kind, ProxyKind::CompoundUnitroller);
    assert!(moonwell.implementation.is_some());
    assert!(moonwell.implementation_codehash.is_some());

    // Resolve BytecodeHash and inline AbiJson ContractRef variants.
    let bc_ref = ContractRef::BytecodeHash {
        chain_id: ChainId(8453),
        address: address!("1111111111111111111111111111111111111111"),
        codehash: weth.codehash,
        abi_id: AbiId::new("erc20").unwrap(),
    };
    let resolved_bc = registry.resolve(&bc_ref).unwrap();
    assert!(resolved_bc.abi_ref().function("balanceOf").is_some());

    let inline_ref = ContractRef::AbiJson {
        chain_id: ChainId(1),
        address: address!("2222222222222222222222222222222222222222"),
        abi_json: Bytes::from_static(br#"[{"type":"function","name":"ping","inputs":[],"outputs":[],"stateMutability":"view"}]"#),
    };
    let resolved_inline = registry.resolve(&inline_ref).unwrap();
    assert!(resolved_inline.abi_ref().function("ping").is_some());
}

#[test]
fn selfdestruct_scanner_skips_push_immediates_and_catches_real_opcode() {
    // PUSH1 0xFF STOP -> 0xFF is immediate data, NOT executable SELFDESTRUCT!
    assert!(!scan_evm_bytecode_for_selfdestruct(&[0x60, 0xFF, 0x00]));
    // PUSH32 (32 bytes of 0xFF) STOP -> still safe!
    let mut push32 = vec![0x7F];
    push32.extend_from_slice(&[0xFF; 32]);
    push32.push(0x00);
    assert!(!scan_evm_bytecode_for_selfdestruct(&push32));
    // PUSH1 0x00 SELFDESTRUCT -> real metamorphic opcode!
    assert!(scan_evm_bytecode_for_selfdestruct(&[0x60, 0x00, 0xFF]));
}

#[test]
fn enforces_e3031_e3033_and_e3034_bytecode_guards() {
    let target = address!("1000000000000000000000000000000000000001");
    let impl_addr = address!("2000000000000000000000000000000000000002");
    let benign_proxy = [0x60u8, 0x80, 0x60, 0x40, 0x52];
    let benign_impl = [0x60u8, 0x01, 0x60, 0x02, 0x01, 0x00];
    let impl_hash = keccak256(benign_impl);

    // 1. E3031 runtime codehash mismatch.
    let err = verify_live_contract(
        &ProxyVerificationMode::None,
        &LiveContractObservation {
            address: target,
            expected_codehash: B256::repeat_byte(0xAA),
            runtime_bytecode: &benign_proxy,
            observed_implementation: None,
            implementation_runtime_bytecode: None,
            unitroller_slot2_address: None,
            diamond_facets: &[],
        },
        MetamorphicPolicy::RejectSelfDestruct,
        MutableProxyPolicy::PinImplementationStrict,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        RegistryError::VerificationFailed {
            code: DiagCode::E3031,
            ..
        }
    ));

    // 2. E3033 metamorphic SELFDESTRUCT rejected fail-closed.
    let metamorphic_code = [0x60u8, 0x00, 0xFF];
    let err = verify_live_contract(
        &ProxyVerificationMode::None,
        &LiveContractObservation {
            address: target,
            expected_codehash: keccak256(metamorphic_code),
            runtime_bytecode: &metamorphic_code,
            observed_implementation: None,
            implementation_runtime_bytecode: None,
            unitroller_slot2_address: None,
            diamond_facets: &[],
        },
        MetamorphicPolicy::RejectSelfDestruct,
        MutableProxyPolicy::PinImplementationStrict,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        RegistryError::VerificationFailed {
            code: DiagCode::E3033,
            ..
        }
    ));

    // 3. E3034 unexpected EIP-7702 delegated EOA vs explicitly pinned delegate.
    let mut eip7702_code = vec![0xef, 0x01, 0x00];
    eip7702_code.extend_from_slice(impl_addr.as_slice());
    assert_eq!(extract_eip7702_delegate(&eip7702_code), Some(impl_addr));

    let err_7702 = verify_live_contract(
        &ProxyVerificationMode::None,
        &LiveContractObservation {
            address: target,
            expected_codehash: keccak256(&eip7702_code),
            runtime_bytecode: &eip7702_code,
            observed_implementation: None,
            implementation_runtime_bytecode: None,
            unitroller_slot2_address: None,
            diamond_facets: &[],
        },
        MetamorphicPolicy::RejectSelfDestruct,
        MutableProxyPolicy::PinImplementationStrict,
    )
    .unwrap_err();
    assert!(matches!(
        err_7702,
        RegistryError::VerificationFailed {
            code: DiagCode::E3034,
            ..
        }
    ));

    let ok_7702 = verify_live_contract(
        &ProxyVerificationMode::Eip7702DelegatedEoa {
            expected_delegate_codehash: impl_hash,
        },
        &LiveContractObservation {
            address: target,
            expected_codehash: keccak256(&eip7702_code),
            runtime_bytecode: &eip7702_code,
            observed_implementation: Some(impl_addr),
            implementation_runtime_bytecode: Some(&benign_impl),
            unitroller_slot2_address: None,
            diamond_facets: &[],
        },
        MetamorphicPolicy::RejectSelfDestruct,
        MutableProxyPolicy::PinImplementationStrict,
    )
    .unwrap();
    assert_eq!(ok_7702.verified_implementation, Some(impl_addr));
}

#[test]
fn enforces_unitroller_slot2_and_empty_eip7702_delegate_guards() {
    let target = address!("1000000000000000000000000000000000000001");
    let impl_addr = address!("2000000000000000000000000000000000000002");
    let benign_proxy = [0x60u8, 0x80, 0x60, 0x40, 0x52];
    let benign_impl = [0x60u8, 0x01, 0x60, 0x02, 0x01, 0x00];
    let impl_hash = keccak256(benign_impl);
    let mut eip7702_code = vec![0xef, 0x01, 0x00];
    eip7702_code.extend_from_slice(impl_addr.as_slice());

    // Empty EIP-7702 delegate bytecode MUST fail closed with E3031!
    let empty_delegate_err = verify_live_contract(
        &ProxyVerificationMode::Eip7702DelegatedEoa {
            expected_delegate_codehash: keccak256([]),
        },
        &LiveContractObservation {
            address: target,
            expected_codehash: keccak256(&eip7702_code),
            runtime_bytecode: &eip7702_code,
            observed_implementation: Some(impl_addr),
            implementation_runtime_bytecode: Some(&[]),
            unitroller_slot2_address: None,
            diamond_facets: &[],
        },
        MetamorphicPolicy::RejectSelfDestruct,
        MutableProxyPolicy::PinImplementationStrict,
    )
    .unwrap_err();
    assert!(matches!(
        empty_delegate_err,
        RegistryError::VerificationFailed {
            code: DiagCode::E3031,
            ..
        }
    ));

    // CompoundUnitroller missing slot-2 observation MUST fail closed with E3032!
    let missing_slot2_err = verify_live_contract(
        &ProxyVerificationMode::CompoundUnitroller {
            expected_impl_codehash: impl_hash,
        },
        &LiveContractObservation {
            address: target,
            expected_codehash: keccak256(benign_proxy),
            runtime_bytecode: &benign_proxy,
            observed_implementation: Some(impl_addr),
            implementation_runtime_bytecode: Some(&benign_impl),
            unitroller_slot2_address: None,
            diamond_facets: &[],
        },
        MetamorphicPolicy::RejectSelfDestruct,
        MutableProxyPolicy::PinImplementationStrict,
    )
    .unwrap_err();
    assert!(matches!(
        missing_slot2_err,
        RegistryError::VerificationFailed {
            code: DiagCode::E3032,
            ..
        }
    ));
}

#[test]
fn verifies_single_impl_and_clone_proxies_and_drift_e3032() {
    let target = address!("1000000000000000000000000000000000000001");
    let impl_addr = address!("2000000000000000000000000000000000000002");
    let benign_proxy = [0x60u8, 0x80, 0x60, 0x40, 0x52];
    let benign_impl = [0x60u8, 0x01, 0x60, 0x02, 0x01, 0x00];
    let drifted_impl = [0x60u8, 0x09, 0x60, 0x09, 0x01, 0x00];
    let proxy_hash = keccak256(benign_proxy);
    let impl_hash = keccak256(benign_impl);

    for mode in [
        ProxyVerificationMode::Eip1967 {
            expected_impl_codehash: impl_hash,
        },
        ProxyVerificationMode::Eip1967Beacon {
            expected_impl_codehash: impl_hash,
        },
        ProxyVerificationMode::CompoundMTokenDelegator {
            expected_impl_codehash: impl_hash,
        },
        ProxyVerificationMode::CompoundUnitroller {
            expected_impl_codehash: impl_hash,
        },
    ] {
        let receipt = verify_live_contract(
            &mode,
            &LiveContractObservation {
                address: target,
                expected_codehash: proxy_hash,
                runtime_bytecode: &benign_proxy,
                observed_implementation: Some(impl_addr),
                implementation_runtime_bytecode: Some(&benign_impl),
                unitroller_slot2_address: Some(impl_addr),
                diamond_facets: &[],
            },
            MetamorphicPolicy::RejectSelfDestruct,
            MutableProxyPolicy::PinImplementationStrict,
        )
        .unwrap();
        assert_eq!(receipt.verified_impl_codehash, Some(impl_hash));
        assert!(!receipt.requires_reapproval);

        let drift_err = verify_live_contract(
            &mode,
            &LiveContractObservation {
                address: target,
                expected_codehash: proxy_hash,
                runtime_bytecode: &benign_proxy,
                observed_implementation: Some(impl_addr),
                implementation_runtime_bytecode: Some(&drifted_impl),
                unitroller_slot2_address: Some(impl_addr),
                diamond_facets: &[],
            },
            MetamorphicPolicy::RejectSelfDestruct,
            MutableProxyPolicy::PinImplementationStrict,
        )
        .unwrap_err();
        assert!(matches!(
            drift_err,
            RegistryError::VerificationFailed {
                code: DiagCode::E3032,
                ..
            }
        ));
    }

    let mut clone_code = vec![0x36, 0x3d, 0x3d, 0x37, 0x3d, 0x3d, 0x3d, 0x36, 0x3d, 0x73];
    clone_code.extend_from_slice(impl_addr.as_slice());
    clone_code.extend_from_slice(&[
        0x5a, 0xf4, 0x3d, 0x82, 0x80, 0x3e, 0x90, 0x3d, 0x91, 0x60, 0x2b, 0x57, 0xfd, 0x5b, 0xf3,
    ]);
    assert_eq!(extract_eip1167_clone_target(&clone_code), Some(impl_addr));
    let clone_ok = verify_live_contract(
        &ProxyVerificationMode::Eip1167Clone {
            expected_impl_codehash: impl_hash,
        },
        &LiveContractObservation {
            address: target,
            expected_codehash: keccak256(&clone_code),
            runtime_bytecode: &clone_code,
            observed_implementation: Some(impl_addr),
            implementation_runtime_bytecode: Some(&benign_impl),
            unitroller_slot2_address: None,
            diamond_facets: &[],
        },
        MetamorphicPolicy::RejectSelfDestruct,
        MutableProxyPolicy::PinImplementationStrict,
    )
    .unwrap();
    assert_eq!(clone_ok.verified_implementation, Some(impl_addr));
}

#[test]
fn verifies_eip2535_diamond_facets_and_drift_e3032() {
    let target = address!("1000000000000000000000000000000000000001");
    let impl_addr = address!("2000000000000000000000000000000000000002");
    let benign_proxy = [0x60u8, 0x80, 0x60, 0x40, 0x52];
    let benign_impl = [0x60u8, 0x01, 0x60, 0x02, 0x01, 0x00];
    let drifted_impl = [0x60u8, 0x09, 0x60, 0x09, 0x01, 0x00];
    let proxy_hash = keccak256(benign_proxy);
    let impl_hash = keccak256(benign_impl);
    let selector = [0xaa, 0xbb, 0xcc, 0xdd];

    let diamond_mode = ProxyVerificationMode::Eip2535Diamond {
        selector_facets: vec![DiamondFacetPin {
            selector,
            expected_facet_address: impl_addr,
            expected_facet_codehash: impl_hash,
        }],
    };
    let facets_ok = [ObservedDiamondFacet {
        selector,
        facet_address: impl_addr,
        facet_runtime_bytecode: benign_impl.to_vec(),
    }];
    verify_live_contract(
        &diamond_mode,
        &LiveContractObservation {
            address: target,
            expected_codehash: proxy_hash,
            runtime_bytecode: &benign_proxy,
            observed_implementation: None,
            implementation_runtime_bytecode: None,
            unitroller_slot2_address: None,
            diamond_facets: &facets_ok,
        },
        MetamorphicPolicy::RejectSelfDestruct,
        MutableProxyPolicy::PinImplementationStrict,
    )
    .unwrap();

    let facets_bad = [ObservedDiamondFacet {
        selector,
        facet_address: Address::repeat_byte(0xEE),
        facet_runtime_bytecode: drifted_impl.to_vec(),
    }];
    let diamond_err = verify_live_contract(
        &diamond_mode,
        &LiveContractObservation {
            address: target,
            expected_codehash: proxy_hash,
            runtime_bytecode: &benign_proxy,
            observed_implementation: None,
            implementation_runtime_bytecode: None,
            unitroller_slot2_address: None,
            diamond_facets: &facets_bad,
        },
        MetamorphicPolicy::RejectSelfDestruct,
        MutableProxyPolicy::PinImplementationStrict,
    )
    .unwrap_err();
    assert!(matches!(
        diamond_err,
        RegistryError::VerificationFailed {
            code: DiagCode::E3032,
            ..
        }
    ));
}

#[test]
fn fc02_enforces_eip7702_designator_pin_and_manifest_proxy_preservation() {
    let eoa = address!("1000000000000000000000000000000000000001");
    let expected_delegate = address!("2000000000000000000000000000000000000002");
    let rogue_delegate = address!("3000000000000000000000000000000000000003");
    let delegate_code = [0x60u8, 0x01, 0x60, 0x02, 0x01, 0x00];
    let delegate_hash = keccak256(delegate_code);

    let expected_designator_hash = eip7702_designator_codehash(expected_delegate);
    let rogue_designator = eip7702_designator_bytes(rogue_delegate);

    // 1. Even if rogue_delegate has the SAME bytecode hash, swapped EIP-7702 designator MUST fail!
    let err = verify_live_contract(
        &ProxyVerificationMode::Eip7702DelegatedEoa {
            expected_delegate_codehash: delegate_hash,
        },
        &LiveContractObservation {
            address: eoa,
            expected_codehash: expected_designator_hash,
            runtime_bytecode: &rogue_designator,
            observed_implementation: Some(rogue_delegate),
            implementation_runtime_bytecode: Some(&delegate_code),
            unitroller_slot2_address: None,
            diamond_facets: &[],
        },
        MetamorphicPolicy::RejectSelfDestruct,
        MutableProxyPolicy::PinImplementationStrict,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        RegistryError::VerificationFailed {
            code: DiagCode::E3034,
            ..
        }
    ));

    // 2. Contradictory observed_implementation vs designator address MUST fail closed!
    let expected_designator = eip7702_designator_bytes(expected_delegate);
    let contradiction = verify_live_contract(
        &ProxyVerificationMode::Eip7702DelegatedEoa {
            expected_delegate_codehash: delegate_hash,
        },
        &LiveContractObservation {
            address: eoa,
            expected_codehash: expected_designator_hash,
            runtime_bytecode: &expected_designator,
            observed_implementation: Some(rogue_delegate),
            implementation_runtime_bytecode: Some(&delegate_code),
            unitroller_slot2_address: None,
            diamond_facets: &[],
        },
        MetamorphicPolicy::RejectSelfDestruct,
        MutableProxyPolicy::PinImplementationStrict,
    )
    .unwrap_err();
    assert!(matches!(
        contradiction,
        RegistryError::VerificationFailed {
            code: DiagCode::E3034,
            ..
        }
    ));

    // 3. Reject keccak256("") empty codehash pins fail-closed!
    let empty_hash_err = verify_live_contract(
        &ProxyVerificationMode::None,
        &LiveContractObservation {
            address: eoa,
            expected_codehash: KECCAK256_EMPTY,
            runtime_bytecode: &delegate_code,
            observed_implementation: None,
            implementation_runtime_bytecode: None,
            unitroller_slot2_address: None,
            diamond_facets: &[],
        },
        MetamorphicPolicy::RejectSelfDestruct,
        MutableProxyPolicy::PinImplementationStrict,
    )
    .unwrap_err();
    assert!(matches!(
        empty_hash_err,
        RegistryError::VerificationFailed {
            code: DiagCode::E3031,
            ..
        }
    ));
}

#[test]
fn fc02_registry_preserves_manifest_proxy_constraints_fail_closed() {
    // ContractRegistry preserves manifest proxy constraints even through Mode B/C refs
    // and rejects downgrading a manifest proxy to ProxyVerificationMode::None!
    let registry = ContractRegistry::load_from_dir(&repo_contracts_dir()).unwrap();
    let moonwell = registry
        .get_by_id(&ContractId::new("moonwell_comptroller_base").unwrap())
        .unwrap();
    assert_eq!(moonwell.proxy_kind, ProxyKind::CompoundUnitroller);

    let resolved_mode_c = registry
        .resolve(&ContractRef::BytecodeHash {
            chain_id: moonwell.chain_id,
            address: moonwell.address,
            codehash: moonwell.codehash,
            abi_id: AbiId::new("erc20").unwrap(),
        })
        .unwrap();
    assert_eq!(resolved_mode_c.proxy_kind, ProxyKind::CompoundUnitroller);
    assert_eq!(resolved_mode_c.implementation, moonwell.implementation);
    assert_eq!(
        resolved_mode_c.implementation_codehash,
        moonwell.implementation_codehash
    );

    // Redeclaring a manifest proxy as ProxyVerificationMode::None MUST fail with E3032!
    let downgrade_err = registry
        .validate_proxy_mode_for_address(
            moonwell.chain_id,
            moonwell.address,
            &ProxyVerificationMode::None,
        )
        .unwrap_err();
    assert!(matches!(
        downgrade_err,
        RegistryError::VerificationFailed {
            code: DiagCode::E3032,
            ..
        }
    ));

    // Matching proxy mode derived from manifest succeeds cleanly.
    let valid_mode = moonwell
        .default_proxy_verification_mode(Vec::new())
        .unwrap();
    registry
        .validate_proxy_mode_for_address(moonwell.chain_id, moonwell.address, &valid_mode)
        .unwrap();
}

#[test]
fn fc02_verifies_beacon_runtime_bytecode_and_manifest_beacon_pins() {
    let proxy = address!("1000000000000000000000000000000000000001");
    let beacon = address!("2000000000000000000000000000000000000002");
    let rogue_beacon = address!("3000000000000000000000000000000000000003");
    let beacon_code = [0x60u8, 0x80, 0x60, 0x40, 0x52, 0x00];
    let beacon_hash = keccak256(beacon_code);

    assert_eq!(
        verify_beacon_runtime_bytecode(
            proxy,
            beacon,
            beacon,
            beacon_hash,
            &beacon_code,
            MetamorphicPolicy::RejectSelfDestruct,
        )
        .unwrap(),
        beacon_hash
    );

    // Wrong beacon address, wrong codehash, empty code, and SELFDESTRUCT all fail closed!
    assert!(matches!(
        verify_beacon_runtime_bytecode(
            proxy,
            rogue_beacon,
            beacon,
            beacon_hash,
            &beacon_code,
            MetamorphicPolicy::RejectSelfDestruct,
        ),
        Err(RegistryError::VerificationFailed {
            code: DiagCode::E3032,
            ..
        })
    ));
    assert!(matches!(
        verify_beacon_runtime_bytecode(
            proxy,
            beacon,
            beacon,
            B256::repeat_byte(0xAA),
            &beacon_code,
            MetamorphicPolicy::RejectSelfDestruct,
        ),
        Err(RegistryError::VerificationFailed {
            code: DiagCode::E3032,
            ..
        })
    ));
    assert!(matches!(
        verify_beacon_runtime_bytecode(
            proxy,
            beacon,
            beacon,
            KECCAK256_EMPTY,
            &[],
            MetamorphicPolicy::RejectSelfDestruct,
        ),
        Err(RegistryError::VerificationFailed {
            code: DiagCode::E3032,
            ..
        })
    ));
    let metamorphic = [0x60u8, 0x00, 0xFF];
    assert!(matches!(
        verify_beacon_runtime_bytecode(
            proxy,
            beacon,
            beacon,
            keccak256(metamorphic),
            &metamorphic,
            MetamorphicPolicy::RejectSelfDestruct,
        ),
        Err(RegistryError::VerificationFailed {
            code: DiagCode::E3033,
            ..
        })
    ));

    // Manifest Beacon proxy rejects missing beacon_address or beacon_codehash via validate_beacon_pin!
    let registry = ContractRegistry::load_from_dir(&repo_contracts_dir()).unwrap();
    let beacon_contract = registry
        .iter_contracts()
        .find(|c| c.proxy_kind == ProxyKind::Eip1967Beacon)
        .unwrap();
    assert!(matches!(
        beacon_contract.validate_beacon_pin(None, Some(beacon_hash)),
        Err(RegistryError::VerificationFailed {
            code: DiagCode::E3032,
            ..
        })
    ));
    assert!(matches!(
        beacon_contract.validate_beacon_pin(Some(beacon), None),
        Err(RegistryError::VerificationFailed {
            code: DiagCode::E3032,
            ..
        })
    ));
    beacon_contract
        .validate_beacon_pin(Some(beacon), Some(beacon_hash))
        .unwrap();
}

#[test]
fn registry_shares_arc_abis_and_exposes_zero_clone_abi_ref() {
    let registry = ContractRegistry::load_from_dir(&repo_contracts_dir()).unwrap();
    let weth_id = ContractId::new("weth_eth").unwrap();
    let weth = registry.get_by_id(&weth_id).unwrap();
    assert!(weth.abi_ref().function("deposit").is_some());

    let (sha_std, arc_std) = registry.abi_arc("erc20").unwrap();
    let (sha_path, abi_ref_path) = registry.abi_ref("abis/standards/ERC20.json").unwrap();
    assert_eq!(sha_std, sha_path);
    assert_eq!(arc_std.as_ref(), abi_ref_path);

    let (_, arc_path) = registry.abi_arc("abis/standards/ERC20.json").unwrap();
    assert!(std::sync::Arc::ptr_eq(&arc_std, &arc_path));

    let weth_arc = registry.contract_abi_arc(&weth_id).unwrap();
    let (_, weth_by_path) = registry.abi_arc(&weth.abi_path).unwrap();
    assert!(std::sync::Arc::ptr_eq(&weth_arc, &weth_by_path));
}

#[test]
fn proxy_impl_clone_target_and_diamond_facet_reject_eip7702_even_under_reapproval() {
    let proxy_addr = address!("1000000000000000000000000000000000000001");
    let impl_addr = address!("2000000000000000000000000000000000000002");
    let evil_delegate = address!("3000000000000000000000000000000000000003");
    let eip7702_impl = eip7702_designator_bytes(evil_delegate);
    let benign_proxy = [0x60u8, 0x80, 0x60, 0x40, 0x52, 0x00];
    let pinned_impl_hash = keccak256([0x60u8, 0x01, 0x00]);

    // 1. Single-impl proxy (EIP-1967 / Beacon / Unitroller / MToken) upgraded to EIP-7702 EOA.
    let err_eip1967 = verify_live_contract(
        &ProxyVerificationMode::Eip1967 {
            expected_impl_codehash: pinned_impl_hash,
        },
        &LiveContractObservation {
            address: proxy_addr,
            expected_codehash: keccak256(benign_proxy),
            runtime_bytecode: &benign_proxy,
            observed_implementation: Some(impl_addr),
            implementation_runtime_bytecode: Some(&eip7702_impl),
            unitroller_slot2_address: None,
            diamond_facets: &[],
        },
        MetamorphicPolicy::RejectSelfDestruct,
        MutableProxyPolicy::AllowUpgradedWithReapproval,
    )
    .unwrap_err();
    assert!(matches!(
        err_eip1967,
        RegistryError::VerificationFailed {
            code: DiagCode::E3034,
            ..
        }
    ));

    // 2. EIP-1167 minimal clone whose target became an EIP-7702 delegated EOA.
    let mut clone_code = Vec::with_capacity(45);
    clone_code.extend_from_slice(&[0x36, 0x3d, 0x3d, 0x37, 0x3d, 0x3d, 0x3d, 0x36, 0x3d, 0x73]);
    clone_code.extend_from_slice(impl_addr.as_slice());
    clone_code.extend_from_slice(&[
        0x5a, 0xf4, 0x3d, 0x82, 0x80, 0x3e, 0x90, 0x3d, 0x91, 0x60, 0x2b, 0x57, 0xfd, 0x5b, 0xf3,
    ]);
    let err_clone = verify_live_contract(
        &ProxyVerificationMode::Eip1167Clone {
            expected_impl_codehash: pinned_impl_hash,
        },
        &LiveContractObservation {
            address: proxy_addr,
            expected_codehash: keccak256(&clone_code),
            runtime_bytecode: &clone_code,
            observed_implementation: Some(impl_addr),
            implementation_runtime_bytecode: Some(&eip7702_impl),
            unitroller_slot2_address: None,
            diamond_facets: &[],
        },
        MetamorphicPolicy::RejectSelfDestruct,
        MutableProxyPolicy::AllowUpgradedWithReapproval,
    )
    .unwrap_err();
    assert!(matches!(
        err_clone,
        RegistryError::VerificationFailed {
            code: DiagCode::E3034,
            ..
        }
    ));

    // 3. EIP-2535 Diamond whose facet upgraded to an EIP-7702 delegated EOA.
    let selector = [0xaa, 0xbb, 0xcc, 0xdd];
    let err_diamond = verify_live_contract(
        &ProxyVerificationMode::Eip2535Diamond {
            selector_facets: vec![DiamondFacetPin {
                selector,
                expected_facet_address: impl_addr,
                expected_facet_codehash: pinned_impl_hash,
            }],
        },
        &LiveContractObservation {
            address: proxy_addr,
            expected_codehash: keccak256(benign_proxy),
            runtime_bytecode: &benign_proxy,
            observed_implementation: None,
            implementation_runtime_bytecode: None,
            unitroller_slot2_address: None,
            diamond_facets: &[ObservedDiamondFacet {
                selector,
                facet_address: impl_addr,
                facet_runtime_bytecode: eip7702_impl.to_vec(),
            }],
        },
        MetamorphicPolicy::RejectSelfDestruct,
        MutableProxyPolicy::AllowUpgradedWithReapproval,
    )
    .unwrap_err();
    assert!(matches!(
        err_diamond,
        RegistryError::VerificationFailed {
            code: DiagCode::E3034,
            ..
        }
    ));
}

#[test]
fn selfdestruct_scanner_strips_solidity_cbor_metadata_without_hiding_real_opcodes() {
    // Construct canonical Solidity 0.8 CBOR metadata:
    // { "ipfs": <34 bytes with 0xFF inside hash>, "solc": 0x00081c }
    let mut cbor = Vec::new();
    cbor.push(0xa2); // map(2)
    cbor.push(0x64); // tstr(4) "ipfs"
    cbor.extend_from_slice(b"ipfs");
    cbor.extend_from_slice(&[0x58, 0x22]); // bstr(34)
    cbor.extend_from_slice(&[0x12, 0x20]); // sha2-256 multihash prefix
    cbor.extend_from_slice(&[0xab, 0xcd, 0xFF, 0x11]); // contains 0xFF!
    cbor.extend_from_slice(&[0x42; 28]);
    cbor.push(0x64); // tstr(4) "solc"
    cbor.extend_from_slice(b"solc");
    cbor.extend_from_slice(&[0x43, 0x00, 0x08, 0x1c]); // bstr(3)
    let cbor_len = u16::try_from(cbor.len()).unwrap();

    // 1. Benign contract terminated by INVALID (0xfe) + CBOR metadata containing 0xFF -> SAFE.
    let mut benign = vec![0x60, 0x80, 0x60, 0x40, 0x52, 0x00, 0xfe];
    benign.extend_from_slice(&cbor);
    benign.extend_from_slice(&cbor_len.to_be_bytes());
    assert!(!scan_evm_bytecode_for_selfdestruct(&benign));

    // 2. Real executable SELFDESTRUCT before valid CBOR metadata -> STILL DETECTED.
    let mut malicious = vec![0x60, 0x00, 0xFF, 0xfe];
    malicious.extend_from_slice(&cbor);
    malicious.extend_from_slice(&cbor_len.to_be_bytes());
    assert!(scan_evm_bytecode_for_selfdestruct(&malicious));

    // 3. Unterminated code prefix followed by CBOR-like bytes containing 0xFF -> DETECTED.
    let mut unterminated = vec![0x60, 0x00]; // no STOP/RETURN/REVERT/INVALID/JUMP
    unterminated.extend_from_slice(&cbor);
    unterminated.extend_from_slice(&cbor_len.to_be_bytes());
    assert!(scan_evm_bytecode_for_selfdestruct(&unterminated));

    // 4. Non-Solidity CBOR key attempting to smuggle 0xFF -> DETECTED.
    let mut bogus_cbor = Vec::new();
    bogus_cbor.push(0xa1);
    bogus_cbor.push(0x64);
    bogus_cbor.extend_from_slice(b"evil");
    bogus_cbor.extend_from_slice(&[0x42, 0x5b, 0xFF]);
    let bogus_len = u16::try_from(bogus_cbor.len()).unwrap();
    let mut smuggled = vec![0x60, 0x00, 0xfe];
    smuggled.extend_from_slice(&bogus_cbor);
    smuggled.extend_from_slice(&bogus_len.to_be_bytes());
    assert!(scan_evm_bytecode_for_selfdestruct(&smuggled));
}
