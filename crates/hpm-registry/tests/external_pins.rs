//! The external Base pins of design Appendix A.1 and A.3 and the Base predeploys of §5.9, as
//! `contracts/manifest.toml` records them and the registry loads them (task 7.2).
//!
//! Offline: the live half, every Base entry against its code at the pin, is
//! `hpm-fork-proofs/tests/manifest_live_pins.rs`.

#![expect(
    clippy::unwrap_used,
    clippy::panic,
    reason = "the helpers fail the test loudly when the manifest does not load"
)]

use std::collections::BTreeMap;
use std::path::PathBuf;

use alloy_primitives::{Address, address, keccak256};
use hpm_domain::{ChainId, ContractId, ProtocolArchetype};
use hpm_registry::manifest::DeploymentStatus;
use hpm_registry::{ContractEntry, ContractRegistry, ManifestFile, ProxyKind, VerifiedContract};

/// The Base block every pin of design Appendix A was read at.
const PIN_BLOCK: u64 = 64_184_800;
const BASE: ChainId = ChainId(8453);

fn contracts_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../contracts")
}

fn manifest() -> ManifestFile {
    let raw = std::fs::read_to_string(contracts_dir().join("manifest.toml")).unwrap();
    ManifestFile::from_toml_str(&raw).unwrap()
}

fn registry() -> ContractRegistry {
    ContractRegistry::load_from_dir(&contracts_dir()).unwrap()
}

fn pinned<'r>(registry: &'r ContractRegistry, id: &str) -> &'r VerifiedContract {
    registry
        .get_by_id(&ContractId::new(id).unwrap())
        .unwrap_or_else(|| panic!("{id} is pinned"))
}

/// The entries this task adds: every one under the protocol slug of its system.
fn external_entries(manifest: &ManifestFile) -> Vec<&ContractEntry> {
    manifest
        .contracts
        .iter()
        .filter(|c| matches!(c.protocol.as_str(), "aero" | "safe" | "base"))
        .collect()
}

#[test]
fn base_pins_move_to_the_appendix_a_block() {
    let manifest = manifest();
    assert_eq!(manifest.verified_blocks.get("8453"), Some(&PIN_BLOCK));
    assert_eq!(registry().verified_blocks().get(&BASE), Some(&PIN_BLOCK));

    let entries = external_entries(&manifest);
    assert_eq!(entries.len(), 36, "24 + 3 aero, 5 Safe, 4 predeploys");
    for entry in entries {
        assert_eq!(entry.chain_id, BASE.0, "{}", entry.id);
        assert_eq!(entry.chain_name, "base", "{}", entry.id);
        assert_eq!(entry.verified_at_block, PIN_BLOCK, "{}", entry.id);
        assert_eq!(
            entry.verified_rpc, "https://mainnet.base.org",
            "{}",
            entry.id
        );
        assert_eq!(entry.status, DeploymentStatus::Deployed, "{}", entry.id);
        assert!(entry.deployment.is_none(), "{}", entry.id);
        assert!(entry.id.ends_with("_base"), "{}", entry.id);
    }
}

#[test]
fn every_external_system_pin_is_a_plain_contract() {
    let registry = registry();
    for contract in registry
        .iter_contracts()
        .filter(|c| matches!(c.protocol.as_str(), "aero" | "safe"))
    {
        assert_eq!(contract.proxy_kind, ProxyKind::None, "{}", contract.id);
        assert!(contract.implementation.is_none(), "{}", contract.id);
        assert!(contract.beacon_address.is_none(), "{}", contract.id);
    }
}

/// The `registry_ref` names design §9.3's provider module pins its contracts by.
#[test]
fn the_provider_module_references_resolve() {
    let registry = registry();
    let named: [(&str, Address, ProtocolArchetype); 11] = [
        (
            "aero_token_base",
            address!("0x3f5bF3EdAc59d650D8fDf9657a71F2f904A3a4Ee"),
            ProtocolArchetype::VoteEscrowStake,
        ),
        (
            "aero_staking_escrow_base",
            address!("0xBF7977E1521e9a3032bf7243Ee4712f311f13915"),
            ProtocolArchetype::VoteEscrowStake,
        ),
        (
            "aero_voter_base",
            address!("0x49d7d4f17Ec56Ef8fA04E464AF5D1A4942CC31e6"),
            ProtocolArchetype::Ve33GaugeVoter,
        ),
        (
            "aero_leaf_voter_base",
            address!("0x382409fad8503FbCdbB27A4211551fa03e884078"),
            ProtocolArchetype::Ve33GaugeVoter,
        ),
        (
            "aero_factory_registry_base",
            address!("0x7b2A2c12dC5Ea2a31455952a05031C3E4BB28F3E"),
            ProtocolArchetype::SolidlyFactoryRegistry,
        ),
        (
            "aero_metarouter_base",
            address!("0x0fEf9e88A7b76BCDBF451780C6774FE32965Ee98"),
            ProtocolArchetype::CommandRouter,
        ),
        (
            "aero_metaquoter_base",
            address!("0x1dDfeC5058180C207F55BB77D95AcDd0d8227868"),
            ProtocolArchetype::CommandRouter,
        ),
        (
            "aero_cl_factory_base",
            address!("0x9CB220581b91b0C83223012FE69688b92aD07a76"),
            ProtocolArchetype::ClmmSolidly,
        ),
        (
            "aero_cl_nfpm_base",
            address!("0x4857DB576eE0e45F10525eC59527BfD10beeC60b"),
            ProtocolArchetype::ClmmSolidly,
        ),
        (
            "aero_cl_pool_impl_base",
            address!("0x1642634C8CB1C9f1B84c9a1a08534F8c3F4E89f8"),
            ProtocolArchetype::ClmmSolidlyPool,
        ),
        (
            "aero_cl_gauge_impl_base",
            address!("0x89E91A960154b1ed6c093039a8F0725ab67D14E0"),
            ProtocolArchetype::Ve33Gauge,
        ),
    ];
    for (id, address, archetype) in named {
        let contract = pinned(&registry, id);
        assert_eq!(contract.chain_id, BASE, "{id}");
        assert_eq!(contract.address, address, "{id}");
        assert_eq!(contract.archetype, archetype, "{id}");
        assert_eq!(
            registry
                .get_by_address(BASE, address)
                .map(|c| c.id.as_str()),
            Some(id)
        );
    }
}

/// Where the pin kinds of design §5.11 sit on Base; no EIP-7702 delegate is pinned (DD-37).
///
/// The design defines no token archetype (§5.11 pins no tokens), yet Appendix A.1 pins the AERO
/// token; this manifest files it under `VoteEscrowStake`, next to the escrow that locks it, a
/// placement the design does not state yet. A consumer finds the escrow's ERC-721 collection by
/// its id or its `first_block`, never by archetype alone.
#[test]
fn base_pins_sit_under_their_archetypes() {
    let registry = registry();
    let mut on_base: BTreeMap<ProtocolArchetype, Vec<&str>> = BTreeMap::new();
    for contract in registry.iter_contracts().filter(|c| c.chain_id == BASE) {
        on_base
            .entry(contract.archetype)
            .or_default()
            .push(contract.id.as_str());
    }
    let ids = |archetype| on_base.get(&archetype).cloned().unwrap_or_default();

    assert_eq!(
        ids(ProtocolArchetype::VoteEscrowStake),
        ["aero_staking_escrow_base", "aero_token_base"]
    );
    assert_eq!(
        ids(ProtocolArchetype::SmartAccount),
        [
            "safe_compatibility_fallback_handler_base",
            "safe_l2_singleton_base",
            "safe_simulate_tx_accessor_base",
        ]
    );
    assert_eq!(
        ids(ProtocolArchetype::SmartAccountFactory),
        ["safe_proxy_factory_base"]
    );
    assert_eq!(
        ids(ProtocolArchetype::MultiSendCallOnly),
        ["safe_multi_send_call_only_base"]
    );
    assert_eq!(
        ids(ProtocolArchetype::BasePredeploy),
        [
            "activation_registry_base",
            "gas_price_oracle_base",
            "l1_block_base",
            "policy_registry_base",
        ]
    );
    let router = ids(ProtocolArchetype::CommandRouter);
    assert_eq!(
        router.len(),
        9,
        "the router, its seven libraries, its quoter"
    );
    assert!(
        registry
            .iter_contracts()
            .all(|c| c.archetype != ProtocolArchetype::Eip7702Delegate),
        "no EIP-7702 delegate is pinned (DD-37)"
    );
}

/// The Metarouter's libraries run by `DELEGATECALL`: pinned by code, called through no ABI.
#[test]
fn router_libraries_are_pinned_by_code_alone() {
    let registry = registry();
    let libraries: Vec<&VerifiedContract> = registry
        .iter_contracts()
        .filter(|c| {
            c.id.as_str().starts_with("aero_metarouter_") && c.id.as_str().ends_with("_lib_base")
        })
        .collect();
    assert_eq!(libraries.len(), 7);
    for library in libraries {
        assert_eq!(library.archetype, ProtocolArchetype::CommandRouter);
        assert_eq!(library.abi_path, "abis/aero/MetarouterLibrary.json");
        assert!(library.abi_ref().functions.is_empty(), "{}", library.id);
        assert!(library.abi_ref().events.is_empty() && library.abi_ref().errors.is_empty());
    }
}

/// The two ERC-721 collections that hold bound resources name where their operator scan starts
/// (DD-45): their creation blocks, read by `eth_getCode` at the block and the one before it.
#[test]
fn only_the_bound_collections_name_a_first_block() {
    let registry = registry();
    let with_first_block: Vec<(&str, u64)> = registry
        .iter_contracts()
        .filter_map(|c| c.first_block.map(|block| (c.id.as_str(), block)))
        .collect();
    assert_eq!(
        with_first_block,
        [
            ("aero_cl_nfpm_base", 52_881_675),
            ("aero_staking_escrow_base", 52_688_150),
        ]
    );
    for (id, first_block) in with_first_block {
        assert!(
            first_block <= pinned(&registry, id).verified_at_block,
            "{id}"
        );
    }
}

/// `L1Block` and `GasPriceOracle` sit behind EIP-1967 predeploy proxies whose implementation a
/// network upgrade replaces, so both codes are pinned; Base's native registries run in the node
/// and carry the one-byte marker code `0xef`.
#[test]
fn predeploys_pin_what_an_upgrade_would_change() {
    let registry = registry();
    for (id, implementation) in [
        (
            "l1_block_base",
            address!("0x8BDE8F549F56D405f07e1aA15Df9e1FC69839881"),
        ),
        (
            "gas_price_oracle_base",
            address!("0x4f1db3c6AbD250ba86E0928471A8F7DB3AFd88F1"),
        ),
    ] {
        let contract = pinned(&registry, id);
        assert_eq!(contract.proxy_kind, ProxyKind::Eip1967, "{id}");
        assert_eq!(contract.implementation, Some(implementation), "{id}");
        assert!(contract.implementation_codehash.is_some(), "{id}");
    }
    for id in ["activation_registry_base", "policy_registry_base"] {
        let contract = pinned(&registry, id);
        assert_eq!(contract.proxy_kind, ProxyKind::None, "{id}");
        assert_eq!(contract.codehash, keccak256([0xef]), "{id}: code is 0xef");
    }
    assert!(
        registry
            .get_by_address(BASE, address!("0xB20F000000000000000000000000000000000000"))
            .is_none(),
        "the B20 factory has no code at the pin, so no codehash pins it"
    );
}

/// Each ABI carries the calls design §8 to §9.6 builds against the pinned deployment. This test
/// checks the ABI files only; their selectors were matched against the deployed code at the pin
/// when the ABIs were built.
#[test]
fn interface_abis_carry_the_calls_the_design_uses() {
    let registry = registry();
    let calls: [(&str, &[&str]); 12] = [
        (
            "aero_staking_escrow_base",
            &[
                "createStake(uint128,uint48,bool)",
                "increaseStakeAmount(uint256,uint128)",
                "increaseStakingPeriod(uint256,uint48)",
                "isAuthorized(address,uint256)",
                "isApprovedForAll(address,address)",
                "getApproved(uint256)",
            ],
        ),
        (
            "aero_voter_base",
            &[
                "allocationChainAmounts(uint256,uint256)",
                "isSuspended(uint256)",
            ],
        ),
        (
            "aero_leaf_voter_base",
            &[
                "allocationCooldown()",
                "maxGauges()",
                "allocations(uint256,address)",
                "allocatedGauges(uint256)",
                "isActivated(address)",
                "chainStatus()",
            ],
        ),
        (
            "aero_factory_registry_base",
            &[
                "targetToGauge(address)",
                "gaugeToRewards(address)",
                "emissionCap(address)",
                "targetToFactory(address)",
            ],
        ),
        ("aero_metarouter_base", &["execute(bytes,bytes[],uint256)"]),
        (
            "aero_voting_rewards_manager_sample_base",
            &["earnedFees(uint256,uint256)", "incentiveCount()"],
        ),
        ("aero_cl_pool_impl_base", &["observe(uint32[])"]),
        ("aero_cl_gauge_impl_base", &["withdraw(uint256)"]),
        (
            "safe_l2_singleton_base",
            &[
                "execTransaction(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,bytes)",
                "approveHash(bytes32)",
                "setup(address[],uint256,address,bytes,address,address,uint256,address)",
                "simulateAndRevert(address,bytes)",
            ],
        ),
        (
            "safe_proxy_factory_base",
            &["createProxyWithNonce(address,bytes,uint256)"],
        ),
        ("safe_multi_send_call_only_base", &["multiSend(bytes)"]),
        ("gas_price_oracle_base", &["getL1Fee(bytes)"]),
    ];
    for (id, signatures) in calls {
        let abi = pinned(&registry, id).abi_ref();
        for signature in signatures {
            assert!(
                abi.functions().any(|f| f.signature() == *signature),
                "{id} lacks {signature}"
            );
        }
    }
}

/// The pre-merger Aerodrome and Velodrome pins stay as they were (decision D5): same blocks.
#[test]
fn pre_merger_pins_are_untouched() {
    let manifest = manifest();
    let legacy: Vec<&ContractEntry> = manifest
        .contracts
        .iter()
        .filter(|c| c.protocol == "aerodrome" || c.protocol == "velodrome")
        .collect();
    assert_eq!(legacy.len(), 17);
    for entry in legacy {
        let block = match entry.chain_id {
            8453 => 63_456_538,
            10 => 160_141_453,
            other => panic!("{}: unexpected pre-merger chain {other}", entry.id),
        };
        assert_eq!(entry.verified_at_block, block, "{}", entry.id);
    }
}
