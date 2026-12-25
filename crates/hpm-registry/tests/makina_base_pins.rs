//! The Makina pins on Base of design Appendix A.5, as `contracts/manifest.toml` records them and
//! the registry loads them (task 11.1): seven vaults, each a machine, a depositor and a redeemer
//! behind EIP-1967 beacons plus a plain share token, and the sanctions oracle the depositors read.
//!
//! Offline: the live half, every Base entry against its code at the pin, is
//! `hpm-fork-proofs/tests/manifest_live_pins.rs`, which covers these entries without an edit.

#![expect(
    clippy::unwrap_used,
    clippy::panic,
    reason = "the helpers fail the test loudly when the manifest does not load"
)]

use std::path::PathBuf;

use alloy_primitives::{Address, B256, address, b256};
use hpm_domain::{ChainId, ContractId, ProtocolArchetype};
use hpm_registry::manifest::DeploymentStatus;
use hpm_registry::verify::PrecompileClass;
use hpm_registry::{
    ContractEntry, ContractRegistry, ManifestFile, ProxyKind, ProxyVerificationMode,
    VerifiedContract,
};

/// The Base block every pin of design Appendix A was read at.
const PIN_BLOCK: u64 = 64_184_800;
const BASE: ChainId = ChainId(8453);

/// One vault of Appendix A.5: its object name and the addresses of its contracts.
struct Vault {
    name: &'static str,
    machine: Address,
    depositor: Address,
    redeemer: Address,
    share: Address,
    /// The B20 token the vault accounts in; pinned by `precompile("b20")`, not by the manifest.
    accounting: Address,
}

const VAULTS: [Vault; 7] = [
    Vault {
        name: "yaaplc",
        machine: address!("0x2ad7de46614FefEE6702b626dACa480538132510"),
        depositor: address!("0x26Bdb065602dA3525B3a98B2c598650b97C8AB60"),
        redeemer: address!("0x2A996c09fc5cd48e0688a234F41177875e0b6C51"),
        share: address!("0x91Faa9a75aED4CcF3e96f84C50BB9C2A5f3E6d1d"),
        accounting: address!("0xb200000000000000000000C2e324d24d7eEcd1fb"),
    },
    Vault {
        name: "yamznc",
        machine: address!("0x55f1B3CB53d2bfbC67F7cb01D3D84d240Af7c2c4"),
        depositor: address!("0xD91E7e63DCA7899c72646a6d0FB145C167cdd18B"),
        redeemer: address!("0x21d6569a214646c3267d089D806d570f2168Eb50"),
        share: address!("0x2864E4da1e818aAE5982C2D9B7634e459c4e2E86"),
        accounting: address!("0xb200000000000000000000d9192b6B456483C2E8"),
    },
    Vault {
        name: "ygooglc",
        machine: address!("0x82FC5772a6fd76D308444963359c796954Ff3651"),
        depositor: address!("0x26B50023Bd7e3618020a18bC7F9C6d2A777418AD"),
        redeemer: address!("0x2c42830Da2eF0c240CE599381d5D5483aE1327A6"),
        share: address!("0x4fAce8A423fc7C99E10c0dfe92fBd9633aA863fD"),
        accounting: address!("0xb2000000000000000000002D0BA3164cc74f58B7"),
    },
    Vault {
        name: "ymetac",
        machine: address!("0xc4aD7A9146bFEC1E0ce71345199172CA8824A220"),
        depositor: address!("0x06cC7569b7708D3557B9af9A5E752Decb1AE7bf0"),
        redeemer: address!("0xac2c363D5bbD9B3C00a3aF013Db89aa1C8322F8C"),
        share: address!("0x34Ee32b53E8F167240a16b771B54F4D96d454ACD"),
        accounting: address!("0xb2000000000000000000008bC8786B856E61707C"),
    },
    Vault {
        name: "ymsftc",
        machine: address!("0x073d562A17815e0266be74CAF15FbBD9D0f9B9a1"),
        depositor: address!("0xD72DB733a9D4b90Cf71060a45C2b87aB61400B04"),
        redeemer: address!("0xe547f9F14af41f25C2Cb705404ADCE1a8061f3Ba"),
        share: address!("0xAA27E79974EFa53276A866697FFF626f1cd0C7B4"),
        accounting: address!("0xB200000000000000000000Ab99cFa739E253872B"),
    },
    Vault {
        name: "ynvdac",
        machine: address!("0x473aD980F67487C03A8cf2A50C2a501C488bF9a3"),
        depositor: address!("0xC35dc5e4a2BeF3295E8C7d7b62Be12306000a3f8"),
        redeemer: address!("0x4026E6fBaB698F338046ef86007aE5936aDDa1a7"),
        share: address!("0xB862067aa005bE1530cB0CEDFdF33658f9Bb1E01"),
        accounting: address!("0xb20000000000000000000078ee7ce2fE4908108C"),
    },
    Vault {
        name: "ytslac",
        machine: address!("0x584BEC800e3C0AE5B12FC329C9bCb30fD424f758"),
        depositor: address!("0x5611666e40798cf7046Adf01D7A60F89299Aaf57"),
        redeemer: address!("0x3F5666d4d73A4d300bf85aA52c51Aa2243511E0B"),
        share: address!("0x0dE17a4Ec93e389A501925139E5FeEF30BE3d368"),
        accounting: address!("0xb2000000000000000000001e800a7f5189430cD0"),
    },
];

/// What every instance of one role shares (Appendix A.5): one proxy codehash per role and, for
/// the beacon proxies, one beacon and one implementation.
struct RolePin {
    role: &'static str,
    archetype: ProtocolArchetype,
    abi_path: &'static str,
    codehash: B256,
    /// `(beacon, beacon codehash, implementation, implementation codehash)`.
    beacon: Option<(Address, B256, Address, B256)>,
}

const ROLES: [RolePin; 4] = [
    RolePin {
        role: "machine",
        archetype: ProtocolArchetype::MakinaMachineVault,
        abi_path: "abis/makina/Machine.json",
        codehash: b256!("688d084a1103f15f79a9890d794b0a89d61129d748d4b521a08dca89c5eea64e"),
        beacon: Some((
            address!("0x27637175E624938ADbA174c1d88F10B880938382"),
            b256!("0a4e17063d34c795845c8c225c925456f9d860dee9bdaba87ab93d3f358dbd79"),
            address!("0x9117Aaf6759d5bc160553c9887E826Bd8fc5dEAe"),
            b256!("0ac31728b02f7991c3483a04fe0f9a7741385c35fa120ff4455568f20de409f5"),
        )),
    },
    RolePin {
        role: "depositor",
        archetype: ProtocolArchetype::MakinaPeriphery,
        abi_path: "abis/makina/Depositor.json",
        codehash: b256!("d3df712f74f7fee1d33e2164f8583a4aa63cef464fe36f85914b1cf9eb614f98"),
        beacon: Some((
            address!("0x8843B9eA936744Bc4c7A22636897e07CFFF1e722"),
            b256!("8805016280895ab34b71affd9e47a447e21fec2f0d956eb81bc07bc42531e581"),
            address!("0x5e993bA959086259747b63421cDC9fc04f9Faa3e"),
            b256!("2aea25de1a71ba302b5d1e8e5af11da55f3e717c91415ecc93c37b7fa0c298c8"),
        )),
    },
    RolePin {
        role: "redeemer",
        archetype: ProtocolArchetype::MakinaPeriphery,
        abi_path: "abis/makina/Redeemer.json",
        codehash: b256!("868e3b92571002be2020dc8dcfcb28e4d349a9d8d8d3ccf394eb41b933012017"),
        beacon: Some((
            address!("0xAeEC616DEBF8Dc09F00238BE00dD6e8788Aa450E"),
            b256!("8805016280895ab34b71affd9e47a447e21fec2f0d956eb81bc07bc42531e581"),
            address!("0xfEB4E0d8c0cB2366f09A52E89376d1B18aB6CB26"),
            b256!("d1d772c62d228d4c7b1dd960f65a1d676f9a74d867944b04bee166df5f0e8e35"),
        )),
    },
    RolePin {
        role: "share",
        archetype: ProtocolArchetype::MakinaMachineVault,
        abi_path: "abis/standards/ERC20.json",
        codehash: b256!("51dd6eef9060913ff6fa9987cdab7bdf1c2ffb4ffd0b1262524bc0bec8905c86"),
        beacon: None,
    },
];

const SANCTIONS_ORACLE: Address = address!("0x3A91A31cB3dC49b4db9Ce721F50a9D076c8D739B");
const SANCTIONS_ORACLE_CODEHASH: B256 =
    b256!("7f071e09da8c4dd74a602df8a02b94c1f79b4e8a16c23b87d64326dcde3aa79a");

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

impl Vault {
    fn address_of(&self, role: &str) -> Address {
        match role {
            "machine" => self.machine,
            "depositor" => self.depositor,
            "redeemer" => self.redeemer,
            "share" => self.share,
            other => panic!("no role {other}"),
        }
    }
}

/// The entries this task adds: Makina's, on Base.
fn makina_base_entries(manifest: &ManifestFile) -> Vec<&ContractEntry> {
    manifest
        .contracts
        .iter()
        .filter(|c| c.protocol == "makina" && c.chain_id == BASE.0)
        .collect()
}

#[test]
fn makina_base_pins_are_read_at_the_appendix_a_block() {
    let manifest = manifest();
    assert_eq!(manifest.verified_blocks.get("8453"), Some(&PIN_BLOCK));
    let entries = makina_base_entries(&manifest);
    assert_eq!(
        entries.len(),
        29,
        "7 vaults x 4 roles + the sanctions oracle"
    );
    for entry in entries {
        assert_eq!(entry.chain_name, "base", "{}", entry.id);
        assert_eq!(entry.version, "v1", "{}", entry.id);
        assert_eq!(entry.verified_at_block, PIN_BLOCK, "{}", entry.id);
        assert_eq!(
            entry.verified_rpc, "https://mainnet.base.org",
            "{}",
            entry.id
        );
        assert_eq!(entry.status, DeploymentStatus::Deployed, "{}", entry.id);
        assert!(entry.deployment.is_none(), "{}", entry.id);
        assert!(entry.first_block.is_none(), "{}", entry.id);
        assert!(
            entry.id.starts_with("makina_") && entry.id.ends_with("_base"),
            "{}",
            entry.id
        );
    }
}

/// Every vault's four contracts sit at their Appendix A.5 addresses under the role's pins.
#[test]
fn every_vault_pins_its_machine_depositor_redeemer_and_share_token() {
    let registry = registry();
    for vault in &VAULTS {
        for pin in &ROLES {
            let id = format!("makina_{}_{}_base", vault.name, pin.role);
            let contract = pinned(&registry, &id);
            let address = vault.address_of(pin.role);
            assert_eq!(contract.chain_id, BASE, "{id}");
            assert_eq!(contract.address, address, "{id}");
            assert_eq!(
                registry
                    .get_by_address(BASE, address)
                    .map(|c| c.id.as_str()),
                Some(id.as_str())
            );
            assert_eq!(contract.archetype, pin.archetype, "{id}");
            assert_eq!(contract.abi_path, pin.abi_path, "{id}");
            assert_eq!(contract.codehash, pin.codehash, "{id}");
            let expected_kind = if pin.beacon.is_some() {
                ProxyKind::Eip1967Beacon
            } else {
                ProxyKind::None
            };
            assert_eq!(contract.proxy_kind, expected_kind, "{id}");
            assert_eq!(
                (
                    contract.beacon_address,
                    contract.beacon_codehash,
                    contract.implementation,
                    contract.implementation_codehash,
                ),
                pin.beacon
                    .map_or((None, None, None, None), |(b, bh, i, ih)| {
                        (Some(b), Some(bh), Some(i), Some(ih))
                    }),
                "{id}: beacon and implementation pins"
            );
        }
    }
}

/// The beacon proxies are usable as the runtime uses them: the beacon pin is complete (the
/// runtime refuses a beacon proxy without one, `E3032`) and the default mode pins the
/// implementation.
#[test]
fn makina_beacon_proxies_carry_complete_beacon_pins() {
    let registry = registry();
    let beacons: Vec<&VerifiedContract> = registry
        .iter_contracts()
        .filter(|c| c.protocol == "makina" && c.chain_id == BASE)
        .filter(|c| c.proxy_kind == ProxyKind::Eip1967Beacon)
        .collect();
    assert_eq!(beacons.len(), 21, "7 machines, 7 depositors, 7 redeemers");
    for contract in beacons {
        let id = contract.id.as_str();
        assert!(
            contract
                .validate_beacon_pin(contract.beacon_address, contract.beacon_codehash)
                .is_ok(),
            "{id}"
        );
        let implementation_codehash = contract.implementation_codehash.unwrap();
        assert_eq!(
            contract.default_proxy_verification_mode(Vec::new()).ok(),
            Some(ProxyVerificationMode::Eip1967Beacon {
                expected_impl_codehash: implementation_codehash,
            }),
            "{id}"
        );
    }
}

/// The oracle every depositor and redeemer reads from `sanctionsOracle()`: plain code, one call.
#[test]
fn the_sanctions_oracle_is_pinned_with_its_one_function() {
    let registry = registry();
    let oracle = pinned(&registry, "makina_sanctions_oracle_base");
    assert_eq!(oracle.address, SANCTIONS_ORACLE);
    assert_eq!(oracle.codehash, SANCTIONS_ORACLE_CODEHASH);
    assert_eq!(oracle.proxy_kind, ProxyKind::None);
    assert_eq!(oracle.archetype, ProtocolArchetype::MakinaPeriphery);
    assert_eq!(oracle.abi_path, "abis/makina/SanctionsList.json");
    let functions: Vec<_> = oracle.abi_ref().functions().collect();
    assert_eq!(functions.len(), 1);
    let is_sanctioned = functions.first().unwrap();
    assert_eq!(is_sanctioned.signature(), "isSanctioned(address)");
    assert_eq!(is_sanctioned.selector().0, [0xdf, 0x59, 0x2f, 0x7d]);
    assert_eq!(
        is_sanctioned.state_mutability,
        alloy_json_abi::StateMutability::View
    );
    assert_eq!(
        is_sanctioned
            .outputs
            .iter()
            .map(|o| o.ty.as_str())
            .collect::<Vec<_>>(),
        ["bool"]
    );
    assert!(
        oracle.abi_ref().events().next().is_none() && oracle.abi_ref().errors().next().is_none()
    );
}

/// Each ABI carries the calls design §9.6 builds against the vault. The selectors of every Makina
/// ABI were matched against the Base implementations at the pin (Machine 87/87, Depositor 12/12,
/// Redeemer 36/36, Caliber 52/52, ERC-20 9/9 on each share token, `SanctionsList` 1/1).
#[test]
fn makina_abis_carry_the_calls_the_design_uses() {
    let registry = registry();
    let calls: [(&str, &[&str]); 4] = [
        (
            "machine",
            &[
                "convertToAssets(uint256)",
                "convertToShares(uint256)",
                "maxMint()",
                "recoveryMode()",
                "depositor()",
                "redeemer()",
                "shareToken()",
                "accountingToken()",
            ],
        ),
        (
            "depositor",
            &[
                "deposit(uint256,address,uint256,bytes32)",
                "isWhitelistEnabled()",
                "isWhitelistedUser(address)",
                "isSanctionsCheckEnabled()",
                "sanctionsOracle()",
                "machine()",
            ],
        ),
        (
            "redeemer",
            &[
                "requestRedeem(uint256,address,uint256)",
                "claimAssets(uint256)",
                "finalizationDelay()",
                "minRedeemAmount()",
                "machine()",
            ],
        ),
        ("share", &["balanceOf(address)", "approve(address,uint256)"]),
    ];
    for vault in &VAULTS {
        for (role, signatures) in calls {
            let id = format!("makina_{}_{role}_base", vault.name);
            let abi = pinned(&registry, &id).abi_ref();
            for signature in signatures {
                assert!(
                    abi.functions().any(|f| f.signature() == *signature),
                    "{id} lacks {signature}"
                );
            }
        }
    }
}

/// The Base entries reuse the Ethereum entries' Makina ABIs byte for byte, and the share tokens
/// use the `erc20` standard ABI.
#[test]
fn makina_base_entries_reuse_the_existing_abis() {
    let registry = registry();
    for (base, ethereum) in [
        ("makina_ynvdac_machine_base", "makina_deth_machine_eth"),
        ("makina_ynvdac_depositor_base", "makina_deth_depositor_eth"),
        ("makina_ynvdac_redeemer_base", "makina_deth_redeemer_eth"),
    ] {
        let (base, ethereum) = (pinned(&registry, base), pinned(&registry, ethereum));
        assert_eq!(base.abi_path, ethereum.abi_path, "{}", base.id);
        assert_eq!(base.abi_sha256, ethereum.abi_sha256, "{}", base.id);
    }
    let (erc20_sha, _) = registry.abi_ref("erc20").unwrap();
    assert_eq!(
        pinned(&registry, "makina_ynvdac_share_base").abi_sha256,
        erc20_sha
    );
}

/// The vaults' accounting tokens are B20 precompiles: no manifest entry (design §5.11), and each
/// is an address where the node runs a B20 token, so `precompile("b20")` can pin it.
#[test]
fn accounting_tokens_are_b20_precompiles_not_manifest_entries() {
    let registry = registry();
    for vault in &VAULTS {
        assert!(
            registry.get_by_address(BASE, vault.accounting).is_none(),
            "{}: tokens are not added to the manifest",
            vault.name
        );
        assert_eq!(
            PrecompileClass::of_address(vault.accounting),
            Some(PrecompileClass::B20),
            "{}",
            vault.name
        );
    }
    assert!(
        registry
            .iter_contracts()
            .all(|c| c.proxy_kind != ProxyKind::NativePrecompile),
        "no manifest entry is a native precompile yet"
    );
}

/// Appendix A.5 pins no Caliber on Base (its ABI was only selector-checked), and the Ethereum
/// Makina pins stay as they were.
#[test]
fn no_base_caliber_and_the_ethereum_makina_pins_are_untouched() {
    let registry = registry();
    assert!(
        registry
            .iter_contracts()
            .filter(|c| c.chain_id == BASE)
            .all(|c| c.archetype != ProtocolArchetype::MakinaCaliberVM)
    );
    let manifest = manifest();
    let ethereum: Vec<&ContractEntry> = manifest
        .contracts
        .iter()
        .filter(|c| c.protocol == "makina" && c.chain_id == 1)
        .collect();
    assert_eq!(ethereum.len(), 6);
    for entry in ethereum {
        assert_eq!(entry.verified_at_block, 26_514_793, "{}", entry.id);
    }
}
