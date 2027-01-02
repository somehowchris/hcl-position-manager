//! The guard's CREATE2 deployment on a proof node (design §11.5, Appendix A.4, A.6).
//!
//! `HpmPostConditionGuard` has no constructor, persistent storage or immutables, so the
//! deterministic deployment proxy puts the one guard artifact
//! ([`hpm_execution_ir::guard_artifact`]) at the same address on every chain, and anyone can put
//! it there: `hpm` holds no deploy key (INV-CLI-06). [`ensure_guard`] is the only way a proof
//! obtains a guard. It checks that the manifest pins exactly that artifact at exactly that
//! address, deploys it from a fresh funded key only when the address holds no code, and accepts
//! the code there only when its codehash is the artifact's and the manifest's.

use alloy_primitives::{Address, B256, Bytes as AlloyBytes, TxKind, U256};
use bytes::Bytes;
use hpm_domain::{Chain, ChainId, MetamorphicPolicy, ProtocolArchetype};
use hpm_execution_ir::guard_artifact::{
    CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH, DETERMINISTIC_DEPLOYMENT_PROXY,
    HPM_POST_CONDITION_GUARD_CREATION_CODE, HPM_POST_CONDITION_GUARD_INITCODE_KECCAK,
    HPM_POST_CONDITION_GUARD_SALT,
};
use hpm_registry::manifest::DeploymentStatus;
use hpm_registry::registry::Create2Deployment;
use hpm_registry::{ContractRegistry, ProxyKind, VerifiedContract};
use hpm_rpc::SnapshotHeader;

use crate::accounts::{ProofRole, admit_account};
use crate::error::ForkProofError;
use crate::harness::EphemeralAnvilHarness;

/// Gas limit of the guard's deployment through the proxy: the code deposit (200 gas per runtime
/// byte, about 1.6 M for the 8 KiB runtime) plus calldata and `CREATE2` overhead, with headroom
/// over the 1,847,425 that `eth_estimateGas` reports on Base and Ethereum.
const GUARD_DEPLOYMENT_GAS_LIMIT: u64 = 3_000_000;

/// Funding of the fresh key that sends the deployment, 1 ETH: over three times the gas limit at
/// 100 gwei (0.3 ETH), which no proof node's fee floor (`max(2 × base fee, 2 gwei)`) comes near,
/// plus Base's L1 data fee for the 8 KiB of init code.
const GUARD_DEPLOYER_FUNDING_WEI: u128 = 1_000_000_000_000_000_000;

/// The guard's CREATE2 recipe as the artifact pins it: the proxy, the salt and the init-code hash.
/// Its address is [`hpm_execution_ir::guard_artifact::HPM_POST_CONDITION_GUARD_ADDRESS`].
#[must_use]
pub const fn guard_create2_recipe() -> Create2Deployment {
    Create2Deployment {
        factory: DETERMINISTIC_DEPLOYMENT_PROXY,
        salt: HPM_POST_CONDITION_GUARD_SALT,
        initcode_keccak: HPM_POST_CONDITION_GUARD_INITCODE_KECCAK,
    }
}

/// Byte length of [`guard_deployment_calldata`]: 32-byte CREATE2 salt plus init code.
const GUARD_DEPLOYMENT_CALLDATA_LEN: usize = 32 + HPM_POST_CONDITION_GUARD_CREATION_CODE.len();

/// Precomputed `salt ‖ init code` deployment payload stored in read-only static memory so
/// [`guard_deployment_calldata`] returns a zero-allocation borrowed [`AlloyBytes`] handle.
static GUARD_DEPLOYMENT_CALLDATA: [u8; GUARD_DEPLOYMENT_CALLDATA_LEN] =
    build_guard_deployment_calldata();

const fn build_guard_deployment_calldata() -> [u8; GUARD_DEPLOYMENT_CALLDATA_LEN] {
    let mut out = [0_u8; GUARD_DEPLOYMENT_CALLDATA_LEN];
    if let Some((salt_dst, code_dst)) = out.split_first_chunk_mut::<32>() {
        salt_dst.copy_from_slice(&HPM_POST_CONDITION_GUARD_SALT.0);
        code_dst.copy_from_slice(HPM_POST_CONDITION_GUARD_CREATION_CODE);
    }
    out
}

/// The deployment calldata the proxy turns into the guard: `salt ‖ init code`. Owner action O3
/// sends exactly these bytes to [`DETERMINISTIC_DEPLOYMENT_PROXY`] on Base and Ethereum.
#[must_use]
pub fn guard_deployment_calldata() -> AlloyBytes {
    AlloyBytes::from_static(&GUARD_DEPLOYMENT_CALLDATA)
}

/// Why the manifest's guard pin for a chain is not the artifact's CREATE2 deployment.
///
/// `xtask verify-contracts` holds the workspace manifest to the same rule offline.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[expect(
    clippy::exhaustive_enums,
    reason = "closed set of the ways a manifest guard pin can contradict the artifact (design §11.5)"
)]
pub enum GuardPinRefusal {
    /// The manifest pins no `PostConditionGuard` on the chain.
    #[error("the manifest pins no PostConditionGuard")]
    NoGuard,
    /// The manifest pins more than one `PostConditionGuard` on the chain.
    #[error("the manifest pins more than one PostConditionGuard")]
    SeveralGuards,
    /// The guard entry names no CREATE2 recipe.
    #[error("the guard entry names no CREATE2 recipe")]
    NoRecipe,
    /// The guard entry's CREATE2 recipe is not the artifact's (another factory, salt or init
    /// code).
    #[error("the guard entry's CREATE2 recipe ({manifest}) is not the artifact's")]
    Recipe {
        /// The entry's recipe.
        manifest: Create2Deployment,
    },
    /// The guard entry pins another runtime codehash than the artifact's.
    #[error("the guard entry pins codehash {manifest}, the artifact's is {artifact}", artifact = CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH)]
    Codehash {
        /// The entry's codehash.
        manifest: B256,
    },
    /// The guard entry is declared as a proxy rather than a direct (`ProxyKind::None`) contract.
    #[error("the guard entry declares proxy_kind {proxy_kind:?}, expected ProxyKind::None")]
    GuardProxyKind {
        /// The entry's proxy kind.
        proxy_kind: ProxyKind,
    },
    /// The manifest pins no `DeterministicDeployer` at the proxy's address on the chain.
    #[error("the manifest pins no DeterministicDeployer at {proxy}", proxy = DETERMINISTIC_DEPLOYMENT_PROXY)]
    NoFactory,
    /// The factory entry is declared as a proxy rather than a direct (`ProxyKind::None`) contract.
    #[error(
        "the DeterministicDeployer entry declares proxy_kind {proxy_kind:?}, expected ProxyKind::None"
    )]
    FactoryProxyKind {
        /// The entry's proxy kind.
        proxy_kind: ProxyKind,
    },
    /// The factory entry is not marked as deployed on chain (`DeploymentStatus::Deployed`).
    #[error(
        "the DeterministicDeployer entry status is {status:?}, expected DeploymentStatus::Deployed"
    )]
    FactoryNotDeployed {
        /// The entry's deployment status.
        status: DeploymentStatus,
    },
}

/// The manifest's pins of the guard and of its factory on one chain, checked against the artifact.
#[derive(Clone, Copy, Debug)]
pub struct GuardPin<'r> {
    /// The `PostConditionGuard` entry: at
    /// [`hpm_execution_ir::guard_artifact::HPM_POST_CONDITION_GUARD_ADDRESS`], pinning the
    /// artifact's code.
    pub guard: &'r VerifiedContract,
    /// The `DeterministicDeployer` entry at [`DETERMINISTIC_DEPLOYMENT_PROXY`].
    pub factory: &'r VerifiedContract,
}

/// Finds the manifest's guard pin on `chain` and checks it against the artifact.
///
/// The pin is exactly one `PostConditionGuard` entry whose CREATE2 recipe
/// ([`guard_create2_recipe`]) and codehash are the artifact's (so its address is the artifact's,
/// which the registry checks on load), and a `DeterministicDeployer` entry at the recipe's
/// factory.
///
/// # Errors
///
/// Returns the [`GuardPinRefusal`] naming the first contradiction.
pub fn guard_pin(
    registry: &ContractRegistry,
    chain: ChainId,
) -> Result<GuardPin<'_>, GuardPinRefusal> {
    let mut guards = registry
        .iter_contracts()
        .filter(|c| c.chain_id == chain && c.archetype == ProtocolArchetype::PostConditionGuard);
    let guard = guards.next().ok_or(GuardPinRefusal::NoGuard)?;
    if guards.next().is_some() {
        return Err(GuardPinRefusal::SeveralGuards);
    }
    let recipe = guard.deployment.ok_or(GuardPinRefusal::NoRecipe)?;
    if recipe != guard_create2_recipe() {
        return Err(GuardPinRefusal::Recipe { manifest: recipe });
    }
    if guard.codehash != CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH {
        return Err(GuardPinRefusal::Codehash {
            manifest: guard.codehash,
        });
    }
    if guard.proxy_kind != ProxyKind::None {
        return Err(GuardPinRefusal::GuardProxyKind {
            proxy_kind: guard.proxy_kind,
        });
    }
    let factory = registry
        .get_by_address(chain, DETERMINISTIC_DEPLOYMENT_PROXY)
        .filter(|c| c.archetype == ProtocolArchetype::DeterministicDeployer)
        .ok_or(GuardPinRefusal::NoFactory)?;
    if factory.proxy_kind != ProxyKind::None {
        return Err(GuardPinRefusal::FactoryProxyKind {
            proxy_kind: factory.proxy_kind,
        });
    }
    if factory.status != DeploymentStatus::Deployed {
        return Err(GuardPinRefusal::FactoryNotDeployed {
            status: factory.status,
        });
    }
    Ok(GuardPin { guard, factory })
}

/// How [`ensure_guard`] found the guard.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the guard was either on the node already or deployed by this call"
)]
pub enum GuardProvenance {
    /// The guard's code was already at its address (deployed earlier, or forked from a chain
    /// where it is deployed); nothing was sent.
    AlreadyDeployed,
    /// This call deployed it.
    DeployedNow {
        /// The deployment transaction.
        tx_hash: B256,
        /// The block that mined it.
        block_number: u64,
    },
}

/// The guard on a proof node, as [`ensure_guard`] left it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnsuredGuard {
    /// Its address, [`hpm_execution_ir::guard_artifact::HPM_POST_CONDITION_GUARD_ADDRESS`].
    pub address: Address,
    /// The codehash read there: the artifact's and the manifest's.
    pub codehash: B256,
    /// Whether this call deployed it.
    pub provenance: GuardProvenance,
}

/// Makes sure the guard is deployed on `harness`'s node and is the artifact the manifest pins
/// (design §11.5).
///
/// Checks the manifest's pin first ([`guard_pin`]) and the proxy's code against its manifest
/// entry. When the guard's address holds no code, a fresh key funded by a signed transfer sends
/// `salt ‖ init code` ([`guard_deployment_calldata`]) to the proxy. The code at the address must
/// then hash to the artifact's and the manifest's codehash. Calling it again on the same node
/// finds the guard and sends nothing.
///
/// # Errors
///
/// Returns [`ForkProofError::AssertionFailed`] when the manifest's pin is not the artifact
/// ([`GuardPinRefusal`]), [`ForkProofError::Registry`] when the proxy's or the guard's code is not
/// the pinned code, [`ForkProofError::DeployFailed`] when the deployment reverts, and the
/// harness's errors for funding, submission and RPC reads.
pub async fn ensure_guard(
    harness: &EphemeralAnvilHarness,
    registry: &ContractRegistry,
) -> Result<EnsuredGuard, ForkProofError> {
    let chain = harness.chain();
    let pin =
        guard_pin(registry, chain.chain_id()).map_err(|refusal| refused_pin(chain, refusal))?;
    let head = harness.latest_header().await?;
    let address = pin.guard.address;
    let (factory_res, existing_res) = tokio::join!(
        code_at_head(harness, &head, DETERMINISTIC_DEPLOYMENT_PROXY),
        code_at_head(harness, &head, address),
    );
    let factory_code = factory_res?;
    verify_code(pin.factory, &factory_code)?;

    let existing = existing_res?;
    let (code, provenance) = if existing.is_empty() {
        let provenance = deploy_guard(harness).await?;
        (code_at(harness, address).await?, provenance)
    } else {
        (existing, GuardProvenance::AlreadyDeployed)
    };
    let codehash = verify_code(pin.guard, &code)?;
    Ok(EnsuredGuard {
        address,
        codehash,
        provenance,
    })
}

/// Sends the guard's deployment to the proxy from a fresh funded key.
async fn deploy_guard(harness: &EphemeralAnvilHarness) -> Result<GuardProvenance, ForkProofError> {
    let deployer = harness
        .create_funded_eoa(U256::from(GUARD_DEPLOYER_FUNDING_WEI))
        .await?;
    admit_account(deployer.address(), ProofRole::Deployer)?;
    let receipt = harness
        .send_signed_eip1559_tx(
            &deployer,
            TxKind::Call(DETERMINISTIC_DEPLOYMENT_PROXY),
            U256::ZERO,
            guard_deployment_calldata(),
            GUARD_DEPLOYMENT_GAS_LIMIT,
        )
        .await?;
    let tx_hash = receipt.transaction_hash;
    if !receipt.status() {
        return Err(ForkProofError::DeployFailed {
            contract: "HpmPostConditionGuard",
            detail: format!("CREATE2 deployment {tx_hash} through the proxy reverted"),
        });
    }
    let block_number = receipt
        .block_number
        .ok_or_else(|| ForkProofError::DeployFailed {
            contract: "HpmPostConditionGuard",
            detail: format!("the receipt of {tx_hash} names no block"),
        })?;
    Ok(GuardProvenance::DeployedNow {
        tx_hash,
        block_number,
    })
}

/// The runtime code at `address` on the node's latest block.
async fn code_at(
    harness: &EphemeralAnvilHarness,
    address: Address,
) -> Result<Bytes, ForkProofError> {
    let header = harness.latest_header().await?;
    code_at_head(harness, &header, address).await
}

/// The runtime code at `address` pinned to `header` (uncached).
async fn code_at_head(
    harness: &EphemeralAnvilHarness,
    header: &SnapshotHeader,
    address: Address,
) -> Result<Bytes, ForkProofError> {
    Ok(harness
        .erpc()
        .get_code_pinned_uncached(header, address)
        .await?)
}

/// Verifies `code` against a plain manifest entry and returns its codehash.
fn verify_code(entry: &VerifiedContract, code: &[u8]) -> Result<B256, ForkProofError> {
    let receipt = entry.verify_live_code(code, MetamorphicPolicy::RejectSelfDestruct)?;
    Ok(receipt.verified_codehash)
}

fn refused_pin(chain: Chain, refusal: GuardPinRefusal) -> ForkProofError {
    ForkProofError::AssertionFailed {
        detail: format!("guard pin on {chain}: {refusal}"),
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use alloy_primitives::{U256, keccak256};
    use alloy_sol_types::{SolCall, sol};
    use hpm_domain::DiagCode;
    use hpm_execution_ir::guard_artifact::{
        HPM_POST_CONDITION_GUARD_ADDRESS, HPM_POST_CONDITION_GUARD_RUNTIME_CODE,
    };
    use hpm_lowering::multicall3::{Call3Value, aggregate3ValueCall};
    use hpm_registry::manifest::{DeploymentRecipe, DeploymentStatus};
    use hpm_registry::{ContractEntry, ManifestFile, RegistryError};

    use super::*;
    use crate::harness::workspace_root_dir;
    use crate::node::AnvilLaunchConfig;

    sol! {
        /// `HpmPostConditionGuard.SnapshotBalanceDeltaCheck`.
        struct SnapshotBalanceDeltaCheck {
            address token;
            address account;
            uint256 minIncrease;
            uint256 maxDecrease;
        }
        /// `HpmPostConditionGuard.snapshotBalances` (`0x0ed2a9bc`).
        function snapshotBalances(address account, address[] tokens) external;
        /// `HpmPostConditionGuard.assertSnapshotBalanceDeltas` (`0x8c65eb82`).
        function assertSnapshotBalanceDeltas(SnapshotBalanceDeltaCheck[] checks) external view;
        /// WETH9 `deposit()`.
        function deposit() external payable;
        /// ERC-20 `transfer`.
        function transfer(address to, uint256 amount) external returns (bool);
    }

    const BASE: u64 = 8453;

    fn contracts_dir() -> PathBuf {
        workspace_root_dir().join("contracts")
    }

    fn workspace_registry() -> ContractRegistry {
        ContractRegistry::load_from_dir(&contracts_dir()).unwrap()
    }

    /// The workspace manifest with `edit` applied to its entries, loaded as a registry.
    fn edited_registry(edit: impl FnOnce(&mut Vec<ContractEntry>)) -> ContractRegistry {
        let raw = std::fs::read_to_string(contracts_dir().join("manifest.toml")).unwrap();
        let mut manifest = ManifestFile::from_toml_str(&raw).unwrap();
        edit(&mut manifest.contracts);
        ContractRegistry::from_manifest(&contracts_dir(), &manifest).unwrap()
    }

    /// The workspace manifest with `edit` applied to every guard entry.
    fn registry_with_guard_edit(edit: impl Fn(&mut ContractEntry)) -> ContractRegistry {
        edited_registry(|contracts| {
            contracts
                .iter_mut()
                .filter(|c| c.archetype == "PostConditionGuard")
                .for_each(edit);
        })
    }

    /// A self-consistent manifest CREATE2 recipe (the registry loads it) and the address it
    /// deploys to.
    fn create2_entry(factory: Address, salt: B256) -> (String, Option<DeploymentRecipe>) {
        let recipe = DeploymentRecipe::Create2 {
            factory: factory.to_checksum(None),
            salt: salt.to_string(),
            initcode_keccak: HPM_POST_CONDITION_GUARD_INITCODE_KECCAK.to_string(),
        };
        let address = factory.create2(salt, HPM_POST_CONDITION_GUARD_INITCODE_KECCAK);
        (address.to_checksum(None), Some(recipe))
    }

    fn base_entry<'c>(contracts: &'c [ContractEntry], archetype: &str) -> &'c ContractEntry {
        contracts
            .iter()
            .find(|c| c.chain_id == BASE && c.archetype == archetype)
            .unwrap()
    }

    /// Base gains a second pinned `DeterministicDeployer`, and the Base guard entry deploys the
    /// artifact's init code with the artifact's salt through it instead of the proxy.
    fn guard_through_a_second_pinned_deployer(contracts: &mut Vec<ContractEntry>) -> Address {
        let other_factory = Address::repeat_byte(0xfa);
        let mut deployer = base_entry(contracts, "DeterministicDeployer").clone();
        deployer.id = "second_deterministic_deployer_base".to_owned();
        deployer.address = other_factory.to_checksum(None);
        contracts.push(deployer);
        let guard = contracts
            .iter_mut()
            .find(|c| c.chain_id == BASE && c.archetype == "PostConditionGuard")
            .unwrap();
        (guard.address, guard.deployment) =
            create2_entry(other_factory, HPM_POST_CONDITION_GUARD_SALT);
        other_factory
    }

    /// Base gains a second guard entry: the artifact through the proxy with another salt.
    fn second_guard_on_base(contracts: &mut Vec<ContractEntry>) {
        let mut second = base_entry(contracts, "PostConditionGuard").clone();
        second.id = "hpm_post_condition_guard_v1_base_second".to_owned();
        (second.address, second.deployment) =
            create2_entry(DETERMINISTIC_DEPLOYMENT_PROXY, B256::repeat_byte(0x5a));
        contracts.push(second);
    }

    #[test]
    fn ensure_guard_predicts_the_create2_address_from_its_definition() {
        // keccak256(0xff ‖ proxy ‖ salt ‖ keccak256(init code))[12:], spelled out.
        let preimage = [
            &[0xff_u8][..],
            DETERMINISTIC_DEPLOYMENT_PROXY.as_slice(),
            keccak256("hpm.HpmPostConditionGuard.v1").as_slice(),
            keccak256(HPM_POST_CONDITION_GUARD_CREATION_CODE).as_slice(),
        ]
        .concat();
        let digest = keccak256(&preimage);
        let (_, tail) = digest.split_at(12);
        let by_definition = Address::from_slice(tail);

        assert_eq!(
            guard_create2_recipe().address(),
            by_definition,
            "the formula"
        );
        assert_eq!(
            by_definition, HPM_POST_CONDITION_GUARD_ADDRESS,
            "Appendix A.6"
        );
    }

    #[test]
    fn ensure_guard_deployment_calldata_is_the_salt_then_the_init_code() {
        let calldata = guard_deployment_calldata();
        let (salt, initcode) = calldata.split_at(32);
        assert_eq!(salt, HPM_POST_CONDITION_GUARD_SALT.as_slice(), "salt first");
        assert_eq!(
            initcode, HPM_POST_CONDITION_GUARD_CREATION_CODE,
            "then the init code"
        );
    }

    #[test]
    fn ensure_guard_pins_the_artifact_on_base_and_ethereum() {
        let registry = workspace_registry();
        for chain in [Chain::Base, Chain::EthereumMainnet] {
            let pin = guard_pin(&registry, chain.chain_id()).unwrap();
            assert_eq!(
                pin.guard.address, HPM_POST_CONDITION_GUARD_ADDRESS,
                "{chain}"
            );
            assert_eq!(
                pin.guard.codehash, CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH,
                "{chain}"
            );
            assert_eq!(
                pin.factory.address, DETERMINISTIC_DEPLOYMENT_PROXY,
                "{chain}"
            );
        }
    }

    #[test]
    fn ensure_guard_refuses_a_chain_without_a_guard_pin() {
        assert_eq!(
            guard_pin(&workspace_registry(), Chain::Optimism.chain_id()).unwrap_err(),
            GuardPinRefusal::NoGuard
        );
    }

    #[test]
    fn ensure_guard_refuses_a_manifest_guard_that_is_not_the_artifact() {
        let other = B256::repeat_byte(0x42);
        let registry = registry_with_guard_edit(|c| c.codehash = other.to_string());
        assert_eq!(
            guard_pin(&registry, Chain::Base.chain_id()).unwrap_err(),
            GuardPinRefusal::Codehash { manifest: other }
        );
    }

    #[test]
    fn ensure_guard_refuses_a_guard_entry_without_the_artifacts_recipe() {
        let registry = registry_with_guard_edit(|c| {
            c.status = DeploymentStatus::Deployed;
            c.deployment = None;
        });
        assert_eq!(
            guard_pin(&registry, Chain::EthereumMainnet.chain_id()).unwrap_err(),
            GuardPinRefusal::NoRecipe
        );
    }

    #[test]
    fn ensure_guard_refuses_a_guard_deployed_through_another_pinned_deployer() {
        let mut other_factory = Address::ZERO;
        let registry = edited_registry(|contracts| {
            other_factory = guard_through_a_second_pinned_deployer(contracts);
        });
        assert_eq!(
            guard_pin(&registry, Chain::Base.chain_id()).unwrap_err(),
            GuardPinRefusal::Recipe {
                manifest: Create2Deployment {
                    factory: other_factory,
                    ..guard_create2_recipe()
                }
            },
            "the artifact's guard comes from the proxy only"
        );
    }

    #[test]
    fn ensure_guard_refuses_two_guard_pins_on_one_chain() {
        let registry = edited_registry(second_guard_on_base);
        assert_eq!(
            guard_pin(&registry, Chain::Base.chain_id()).unwrap_err(),
            GuardPinRefusal::SeveralGuards
        );
        assert!(
            guard_pin(&registry, Chain::EthereumMainnet.chain_id()).is_ok(),
            "the other chain keeps its one pin"
        );
    }

    #[test]
    fn w3_guard_pin_refuses_proxied_guard_and_proxied_factory() {
        let impl_addr = Address::repeat_byte(0x11).to_checksum(None);
        let impl_hash = B256::repeat_byte(0x22).to_string();

        // Deployed guard declared as a proxy MUST be refused by `guard_pin`!
        let proxied_guard = registry_with_guard_edit(|g| {
            g.status = DeploymentStatus::Deployed;
            g.verified_at_block = 1;
            g.proxy_kind = ProxyKind::Eip1967;
            g.implementation = Some(impl_addr.clone());
            g.implementation_codehash = Some(impl_hash.clone());
        });
        assert_eq!(
            guard_pin(&proxied_guard, Chain::Base.chain_id()).unwrap_err(),
            GuardPinRefusal::GuardProxyKind {
                proxy_kind: ProxyKind::Eip1967,
            }
        );

        // Factory declared as a proxy MUST be refused by `guard_pin`!
        let proxied_factory = edited_registry(|contracts| {
            let f = contracts
                .iter_mut()
                .find(|c| c.chain_id == BASE && c.archetype == "DeterministicDeployer")
                .unwrap();
            f.proxy_kind = ProxyKind::Eip1967;
            f.implementation = Some(impl_addr);
            f.implementation_codehash = Some(impl_hash);
        });
        assert_eq!(
            guard_pin(&proxied_factory, Chain::Base.chain_id()).unwrap_err(),
            GuardPinRefusal::FactoryProxyKind {
                proxy_kind: ProxyKind::Eip1967,
            }
        );

        // Workspace pins satisfy direct ProxyKind::None on both guard & factory, and Deployed on factory.
        let ws = workspace_registry();
        for chain in [Chain::Base, Chain::EthereumMainnet] {
            let pin = guard_pin(&ws, chain.chain_id()).unwrap();
            assert_eq!(pin.guard.proxy_kind, ProxyKind::None);
            assert_eq!(pin.factory.proxy_kind, ProxyKind::None);
            assert_eq!(pin.factory.status, DeploymentStatus::Deployed);
        }
    }

    #[test]
    fn ensure_guard_refuses_code_that_is_not_the_pinned_code() {
        let registry = workspace_registry();
        let pin = guard_pin(&registry, Chain::Base.chain_id()).unwrap();
        let not_deployed = verify_code(pin.guard, &[]).unwrap_err();
        assert!(
            matches!(
                not_deployed,
                ForkProofError::Registry(RegistryError::VerificationFailed {
                    code: DiagCode::E6101,
                    ..
                })
            ),
            "a predicted guard without code is not deployed: {not_deployed}"
        );
        let other_code = verify_code(pin.factory, &[0x60, 0x00]).unwrap_err();
        assert!(
            matches!(
                other_code,
                ForkProofError::Registry(RegistryError::VerificationFailed {
                    code: DiagCode::E3031,
                    ..
                })
            ),
            "{other_code}"
        );
        assert_eq!(
            verify_code(pin.guard, HPM_POST_CONDITION_GUARD_RUNTIME_CODE).unwrap(),
            CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH,
            "the artifact's runtime is the pinned code"
        );
    }

    /// Offline: twice on one local node gives one address and one deployment.
    async fn ensure_guard_deploys_once(cfg: AnvilLaunchConfig) {
        let harness = EphemeralAnvilHarness::spawn(cfg).await.unwrap();
        let registry = workspace_registry();

        let first = ensure_guard(&harness, &registry).await.unwrap();
        assert_eq!(first.address, HPM_POST_CONDITION_GUARD_ADDRESS);
        assert_eq!(first.codehash, CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH);
        let head_after_deployment = harness.latest_header().await.unwrap().block_number;
        assert!(
            matches!(
                first.provenance,
                GuardProvenance::DeployedNow { block_number, .. } if block_number == head_after_deployment
            ),
            "a fresh node has no guard, so the call deploys it in the last block: {first:?}"
        );

        let second = ensure_guard(&harness, &registry).await.unwrap();
        assert_eq!(
            second,
            EnsuredGuard {
                provenance: GuardProvenance::AlreadyDeployed,
                ..first
            },
            "the same guard, found"
        );
        assert_eq!(
            harness.latest_header().await.unwrap().block_number,
            head_after_deployment,
            "finding the guard sends nothing"
        );
        let balance = harness
            .erpc()
            .get_balance_pinned(&harness.latest_header().await.unwrap(), first.address)
            .await
            .unwrap();
        assert_eq!(balance, U256::ZERO, "the guard holds no funds");
    }

    #[tokio::test]
    async fn ensure_guard_deploys_once_on_local_base() {
        ensure_guard_deploys_once(AnvilLaunchConfig::local_base()).await;
    }

    #[tokio::test]
    async fn ensure_guard_deploys_once_on_local_ethereum() {
        ensure_guard_deploys_once(AnvilLaunchConfig::local_mainnet()).await;
    }

    /// `Multicall3.aggregate3Value` of `calls`, each required to succeed.
    fn batch(calls: Vec<(Address, U256, Vec<u8>)>) -> AlloyBytes {
        aggregate3ValueCall {
            calls: calls
                .into_iter()
                .map(|(target, value, data)| Call3Value {
                    target,
                    allowFailure: false,
                    value,
                    callData: data.into(),
                })
                .collect(),
        }
        .abi_encode()
        .into()
    }

    /// The guard's snapshot-relative gain check on `recipient`'s WETH.
    fn assert_gain(weth: Address, recipient: Address, min_increase: U256) -> Vec<u8> {
        assertSnapshotBalanceDeltasCall {
            checks: vec![SnapshotBalanceDeltaCheck {
                token: weth,
                account: recipient,
                minIncrease: min_increase,
                maxDecrease: U256::ZERO,
            }],
        }
        .abi_encode()
    }

    /// Offline, on a stock local node: the CREATE2-deployed guard's transient snapshot (DD-19,
    /// design §11.7). One signed transaction opens with `snapshotBalances`, wraps ETH, checks
    /// delivery before passing on the WETH, and checks the same snapshot again after the spend.
    /// The batch contract is `msg.sender` of the guard calls, as a Safe running `MultiSendCallOnly` is (Multicall3
    /// stands in for it here; a shared public router must not do this in production).
    #[tokio::test]
    async fn ensure_guard_snapshot_bounds_one_transaction_on_local_base() {
        let harness = EphemeralAnvilHarness::spawn(AnvilLaunchConfig::local_base())
            .await
            .unwrap();
        let suite = harness
            .deploy_proof_suite(&workspace_root_dir())
            .await
            .unwrap();
        assert_eq!(
            suite.guard, HPM_POST_CONDITION_GUARD_ADDRESS,
            "the CREATE2 guard"
        );
        let sender = harness
            .create_funded_eoa(U256::from(1_000_000_000_000_000_000_u128))
            .await
            .unwrap();
        let recipient = harness
            .create_funded_eoa(U256::from(1))
            .await
            .unwrap()
            .address();
        admit_account(recipient, ProofRole::Recipient).unwrap();
        let amount = U256::from(1_000_000_000_000_000_u128);
        let one_more = amount.checked_add(U256::from(1)).unwrap();
        assert_eq!(snapshotBalancesCall::SELECTOR, [0x0e, 0xd2, 0xa9, 0xbc]);
        assert_eq!(
            assertSnapshotBalanceDeltasCall::SELECTOR,
            [0x8c, 0x65, 0xeb, 0x82]
        );

        let wrap_and_pass_on = |min_increase: U256| {
            batch(vec![
                (
                    suite.guard,
                    U256::ZERO,
                    snapshotBalancesCall {
                        account: suite.multicall3,
                        tokens: vec![suite.weth],
                    }
                    .abi_encode(),
                ),
                (suite.weth, amount, depositCall {}.abi_encode()),
                (
                    suite.guard,
                    U256::ZERO,
                    assert_gain(suite.weth, suite.multicall3, min_increase),
                ),
                (
                    suite.weth,
                    U256::ZERO,
                    transferCall {
                        to: recipient,
                        amount,
                    }
                    .abi_encode(),
                ),
                (
                    suite.guard,
                    U256::ZERO,
                    assert_gain(suite.weth, suite.multicall3, U256::ZERO),
                ),
            ])
        };
        let send = |input: AlloyBytes, value: U256| {
            harness.send_signed_eip1559_tx(
                &sender,
                TxKind::Call(suite.multicall3),
                value,
                input,
                500_000,
            )
        };
        let recipient_weth = || async {
            let header = harness.latest_header().await.unwrap();
            harness
                .query_erc20_balance(&header, suite.weth, recipient)
                .await
                .unwrap()
        };

        let above = send(wrap_and_pass_on(one_more), amount).await.unwrap();
        assert!(
            !above.status(),
            "a bound one above the gain reverts the batch"
        );
        assert_eq!(recipient_weth().await, U256::ZERO, "nothing moved");

        let exact = send(wrap_and_pass_on(amount), amount).await.unwrap();
        assert!(exact.status(), "the exact gain passes both snapshot checks");
        assert_eq!(recipient_weth().await, amount);

        let later = send(
            batch(vec![(
                suite.guard,
                U256::ZERO,
                assert_gain(suite.weth, suite.multicall3, U256::ZERO),
            )]),
            U256::ZERO,
        )
        .await
        .unwrap();
        assert!(
            !later.status(),
            "a snapshot never outlives its transaction: the check alone finds none"
        );
    }

    #[test]
    fn guard_deployment_calldata_is_static_and_matches_salt_plus_creation_code() {
        let first = guard_deployment_calldata();
        let second = guard_deployment_calldata();
        let expected = [
            HPM_POST_CONDITION_GUARD_SALT.as_slice(),
            HPM_POST_CONDITION_GUARD_CREATION_CODE,
        ]
        .concat();
        assert_eq!(first.as_ref(), expected.as_slice());
        assert_eq!(second.as_ref(), expected.as_slice());
        assert_eq!(
            first.as_ptr(),
            second.as_ptr(),
            "calls should share the precomputed static buffer without heap allocation"
        );
    }
}
