//! Canonical RPC reads of Merkl campaign configuration and imported Distributor proofs.

use alloy_primitives::{Address, B256, U256, keccak256};
use alloy_sol_types::{SolCall, SolValue, sol};
use hpm_domain::merkle::verify_merkle_proof;
use hpm_domain::{BlockRef, Chain, ContractId, DomainError, MetamorphicPolicy, ProtocolArchetype};
use hpm_registry::{
    ContractRegistry, EIP1967_IMPLEMENTATION_SLOT, LiveContractObservation, MutableProxyPolicy,
    ProxyKind, RegistryError, VerifiedContract, verify_live_contract,
};
use hpm_rpc::{ErpcClient, RpcError, SnapshotHeader};

mod campaign;

pub use campaign::{MerklCampaignParameters, ObservedMerklCampaign, observe_merkl_campaign};

mod abi {
    use super::sol;

    sol! {
        function getMerkleRoot() external view returns (bytes32);
        function claimed(address beneficiary, address token)
            external view returns (uint208 amount, uint48 timestamp, bytes32 merkleRoot);
    }
}

/// The wallet and token covered by a proof on its distribution chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MerklRewardScope {
    /// Distribution chain, which can differ from the chain where the reward was earned.
    pub chain: Chain,
    /// Beneficiary in the Merkle leaf.
    pub beneficiary: Address,
    /// ERC-20 contract in the leaf, before any delivery wrapper.
    pub token: Address,
}

/// Untrusted proof inputs from an imported reward record.
#[derive(Debug)]
pub struct ImportedMerklProof<'a> {
    /// Wallet and token to verify.
    pub scope: MerklRewardScope,
    /// Cumulative reward amount, in the leaf token's native units.
    pub cumulative_amount: U256,
    /// Sibling hashes ordered from the leaf to the root.
    pub siblings: &'a [B256],
}

/// Entitlement observed at one canonical block. A claim receipt and delivery evidence are
/// still required to create spendable inventory.
#[derive(Debug, PartialEq, Eq)]
pub struct VerifiedMerklEntitlement {
    scope: MerklRewardScope,
    distributor: Address,
    block: BlockRef,
    effective_root: B256,
    cumulative_amount: U256,
    claimed_amount: U256,
    outstanding_amount: U256,
}

impl VerifiedMerklEntitlement {
    /// Wallet, leaf token and distribution chain covered by the proof.
    #[must_use]
    pub const fn scope(&self) -> MerklRewardScope {
        self.scope
    }

    /// Registry-pinned Distributor proxy address.
    #[must_use]
    pub const fn distributor(&self) -> Address {
        self.distributor
    }

    /// Canonical block at which the proof and counter were verified.
    #[must_use]
    pub const fn block(&self) -> BlockRef {
        self.block
    }

    /// Effective Distributor root at the verification block.
    #[must_use]
    pub const fn effective_root(&self) -> B256 {
        self.effective_root
    }

    /// Proven cumulative amount in the leaf token's native units.
    #[must_use]
    pub const fn cumulative_amount(&self) -> U256 {
        self.cumulative_amount
    }

    /// Cumulative amount already claimed at the verification block.
    #[must_use]
    pub const fn claimed_amount(&self) -> U256 {
        self.claimed_amount
    }

    /// Proven cumulative amount less the on-chain claimed counter.
    #[must_use]
    pub const fn outstanding_amount(&self) -> U256 {
        self.outstanding_amount
    }
}

/// Failure to establish canonical Merkl evidence.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum MerklError {
    /// The proof's distribution chain differs from the snapshot network.
    #[error("Merkl proof and snapshot use different distribution chains")]
    ChainMismatch,
    /// The chain has no configured Merkl deployments.
    #[error("no pinned Merkl contracts on {0}")]
    UnsupportedChain(Chain),
    /// The trusted registry lacks a valid chain-specific EIP-1967 deployment record.
    #[error("missing or invalid Merkl deployment pin {0}")]
    InvalidDeploymentPin(&'static str),
    /// The EIP-1967 slot has drifted or contains invalid address padding.
    #[error("Merkl contract implementation differs from its registry pin")]
    ImplementationMismatch,
    /// The returned on-chain ID differs from the requested campaign.
    #[error("Merkl campaign response contains a different on-chain ID")]
    CampaignIdMismatch,
    /// Campaign parameters contain a zero campaign ID, creator, or reward token.
    #[error("invalid Merkl campaign parameters: {0}")]
    InvalidCampaignParameters(&'static str),
    /// The campaign contract points to a different Distributor than the registry.
    #[error("Merkl campaign contract points to an unpinned Distributor")]
    DistributorMismatch,
    /// The input amount does not fit the Distributor's cumulative claim counter.
    #[error("Merkl cumulative amount exceeds the Distributor's uint208 counter")]
    AmountOutOfRange,
    /// The Distributor returned an empty effective root.
    #[error("Merkl Distributor has no effective Merkle root")]
    EmptyRoot,
    /// The proof does not resolve to the effective root.
    #[error("Merkl proof does not match the Distributor's effective root")]
    InvalidProof,
    /// The verified cumulative amount is lower than the on-chain claimed amount.
    #[error("Merkl claimed counter exceeds the proven cumulative amount")]
    Overclaimed,
    /// A typed Merkl result could not be decoded.
    #[error("invalid Merkl contract ABI response")]
    Decode(#[from] alloy_sol_types::Error),
    /// Registry identifier validation failed.
    #[error(transparent)]
    Identifier(#[from] DomainError),
    /// Registry verification failed.
    #[error(transparent)]
    Registry(#[from] RegistryError),
    /// Pinned RPC or canonicality check failed.
    #[error(transparent)]
    Rpc(#[from] RpcError),
}

/// Verifies an imported proof against the canonical Ethereum or Base Distributor.
///
/// The registry must be the operator's trusted contract manifest. All state reads use the
/// supplied snapshot hash. The canonical header is rechecked before returning evidence.
///
/// # Errors
///
/// Returns [`MerklError`] on chain, bytecode, proof, ABI, counter or canonicality failure.
pub async fn verify_merkl_entitlement(
    rpc: &ErpcClient,
    registry: &ContractRegistry,
    header: &SnapshotHeader,
    proof: &ImportedMerklProof<'_>,
) -> Result<VerifiedMerklEntitlement, MerklError> {
    if header.chain != proof.scope.chain {
        return Err(MerklError::ChainMismatch);
    }
    if proof.cumulative_amount.bit_len() > 208 {
        return Err(MerklError::AmountOutOfRange);
    }
    let (id, distributor) = merkl_contract(registry, header.chain, MerklContract::Distributor)?;
    verify_merkl_proxy(rpc, header, id, distributor).await?;
    let address = distributor.address;

    let claimed = abi::claimedCall {
        beneficiary: proof.scope.beneficiary,
        token: proof.scope.token,
    };
    let (root_bytes, claimed_bytes) = tokio::try_join!(
        rpc.eth_call_pinned(
            header,
            address,
            abi::getMerkleRootCall {}.abi_encode().into()
        ),
        rpc.eth_call_pinned(header, address, claimed.abi_encode().into()),
    )?;
    let effective_root = abi::getMerkleRootCall::abi_decode_returns_validate(&root_bytes)?;
    let claimed = abi::claimedCall::abi_decode_returns_validate(&claimed_bytes)?;
    if effective_root == B256::ZERO {
        return Err(MerklError::EmptyRoot);
    }
    let leaf = keccak256(
        (
            proof.scope.beneficiary,
            proof.scope.token,
            proof.cumulative_amount,
        )
            .abi_encode_params(),
    );
    if !verify_merkle_proof(leaf, proof.siblings, effective_root) {
        return Err(MerklError::InvalidProof);
    }
    let claimed_amount = U256::from(claimed.amount);
    let outstanding_amount = proof
        .cumulative_amount
        .checked_sub(claimed_amount)
        .ok_or(MerklError::Overclaimed)?;
    rpc.verify_header_canonical(header).await?;

    Ok(VerifiedMerklEntitlement {
        scope: proof.scope,
        distributor: address,
        block: header.to_block_ref(),
        effective_root,
        cumulative_amount: proof.cumulative_amount,
        claimed_amount,
        outstanding_amount,
    })
}

enum MerklContract {
    Distributor,
    DistributionCreator,
}

fn merkl_contract(
    registry: &ContractRegistry,
    chain: Chain,
    kind: MerklContract,
) -> Result<(&'static str, &VerifiedContract), MerklError> {
    let id = match (chain, kind) {
        (Chain::EthereumMainnet, MerklContract::Distributor) => "merkl_distributor_eth",
        (Chain::Base, MerklContract::Distributor) => "merkl_distributor_base",
        (Chain::EthereumMainnet, MerklContract::DistributionCreator) => "merkl_creator_eth",
        (Chain::Base, MerklContract::DistributionCreator) => "merkl_creator_base",
        _ => return Err(MerklError::UnsupportedChain(chain)),
    };
    let contract = registry
        .get_by_id(&ContractId::new(id)?)
        .filter(|contract| {
            contract.chain_id == chain.chain_id()
                && contract.protocol == "merkl"
                && contract.proxy_kind == ProxyKind::Eip1967
                && contract.archetype == ProtocolArchetype::IncentiveDistributor
        })
        .ok_or(MerklError::InvalidDeploymentPin(id))?;
    Ok((id, contract))
}

async fn verify_merkl_proxy(
    rpc: &ErpcClient,
    header: &SnapshotHeader,
    id: &'static str,
    contract: &VerifiedContract,
) -> Result<(), MerklError> {
    let address = contract.address;
    let implementation = contract
        .implementation
        .ok_or(MerklError::InvalidDeploymentPin(id))?;
    let mode = contract.default_proxy_verification_mode(Vec::new())?;
    let (slot, proxy_code, implementation_code) = tokio::try_join!(
        rpc.get_storage_at_pinned(
            header,
            address,
            U256::from_be_bytes(EIP1967_IMPLEMENTATION_SLOT.0),
        ),
        rpc.get_code_pinned_uncached(header, address),
        rpc.get_code_pinned_uncached(header, implementation),
    )?;
    if slot != implementation.into_word() {
        return Err(MerklError::ImplementationMismatch);
    }
    verify_live_contract(
        &mode,
        &LiveContractObservation {
            address,
            expected_codehash: contract.codehash,
            runtime_bytecode: proxy_code.as_ref(),
            observed_implementation: Some(implementation),
            implementation_runtime_bytecode: Some(implementation_code.as_ref()),
            unitroller_slot2_address: None,
            diamond_facets: &[],
        },
        MetamorphicPolicy::RejectSelfDestruct,
        MutableProxyPolicy::PinImplementationStrict,
    )?;
    Ok(())
}
