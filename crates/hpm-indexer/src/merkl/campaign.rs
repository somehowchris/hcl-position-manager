use alloy_primitives::{Address, B256, U256};
use alloy_sol_types::{SolCall, sol};
use bytes::Bytes;
use hpm_domain::BlockRef;
use hpm_registry::ContractRegistry;
use hpm_rpc::{ErpcClient, SnapshotHeader};

use super::{MerklContract, MerklError, merkl_contract, verify_merkl_proxy};

sol! {
    struct CampaignParameters {
        bytes32 campaignId;
        address creator;
        address rewardToken;
        uint256 amount;
        uint32 campaignType;
        uint32 startTimestamp;
        uint32 duration;
        bytes campaignData;
    }

    function distributor() external view returns (address);
    function getLatestCampaignParams(bytes32 campaignId) external view returns (CampaignParameters);
}

/// The on-chain configuration of a Merkl campaign, including any applied override.
#[derive(Debug, PartialEq, Eq)]
pub struct MerklCampaignParameters {
    /// On-chain bytes32 campaign ID.
    pub id: B256,
    /// Campaign creator address.
    pub creator: Address,
    /// Configured reward token address.
    pub reward_token: Address,
    /// Total configured campaign reward, in native token units.
    pub reward_amount: U256,
    /// Identifier selecting the payload format and distribution rules.
    pub campaign_type: u32,
    /// Configured start time, in Unix seconds.
    pub starts_at: u32,
    /// Configured duration, in seconds.
    pub duration: u32,
    /// Raw campaign payload. Target matching requires a decoder for this campaign type.
    pub payload: Bytes,
}

/// Campaign configuration read from a registry-pinned deployment at a canonical block.
#[derive(Debug, PartialEq, Eq)]
pub struct ObservedMerklCampaign {
    block: BlockRef,
    distribution_creator: Address,
    distributor: Address,
    parameters: MerklCampaignParameters,
}

impl ObservedMerklCampaign {
    /// Canonical configuration block, including the chain where the campaign was created.
    #[must_use]
    pub const fn block(&self) -> BlockRef {
        self.block
    }

    /// Pinned proxy that recorded the campaign.
    #[must_use]
    pub const fn distribution_creator(&self) -> Address {
        self.distribution_creator
    }

    /// Distributor configured by the campaign contract on the same chain.
    #[must_use]
    pub const fn distributor(&self) -> Address {
        self.distributor
    }

    /// Raw campaign configuration with its latest override applied.
    #[must_use]
    pub const fn parameters(&self) -> &MerklCampaignParameters {
        &self.parameters
    }
}

/// Reads known on-chain campaign configuration through a trusted registry and eRPC.
///
/// This establishes the recorded configuration. Listing, active eligibility, forwarding and
/// beneficiary attribution require additional evidence.
///
/// # Errors
///
/// Returns [`MerklError`] on an unavailable campaign, deployment drift, malformed response,
/// a mismatched campaign ID or Distributor, or a noncanonical snapshot.
pub async fn observe_merkl_campaign(
    rpc: &ErpcClient,
    registry: &ContractRegistry,
    header: &SnapshotHeader,
    campaign_id: B256,
) -> Result<ObservedMerklCampaign, MerklError> {
    if campaign_id.is_zero() {
        return Err(MerklError::InvalidCampaignParameters(
            "campaign_id must be non-zero",
        ));
    }
    let (id, creator) = merkl_contract(registry, header.chain, MerklContract::DistributionCreator)?;
    let (_, distributor) = merkl_contract(registry, header.chain, MerklContract::Distributor)?;
    verify_merkl_proxy(rpc, header, id, creator).await?;

    let address = creator.address;
    let query = getLatestCampaignParamsCall {
        campaignId: campaign_id,
    };
    let (config_bytes, distributor_bytes) = tokio::try_join!(
        rpc.eth_call_pinned(header, address, query.abi_encode().into()),
        rpc.eth_call_pinned(header, address, distributorCall {}.abi_encode().into()),
    )?;
    let configuration = getLatestCampaignParamsCall::abi_decode_returns_validate(&config_bytes)?;
    let configured_distributor = distributorCall::abi_decode_returns_validate(&distributor_bytes)?;
    if configured_distributor != distributor.address {
        return Err(MerklError::DistributorMismatch);
    }
    if configuration.campaignId != campaign_id {
        return Err(MerklError::CampaignIdMismatch);
    }
    if configuration.creator.is_zero() {
        return Err(MerklError::InvalidCampaignParameters(
            "campaign creator address must be non-zero",
        ));
    }
    if configuration.rewardToken.is_zero() {
        return Err(MerklError::InvalidCampaignParameters(
            "campaign reward_token address must be non-zero",
        ));
    }
    rpc.verify_header_canonical(header).await?;

    Ok(ObservedMerklCampaign {
        block: header.to_block_ref(),
        distribution_creator: address,
        distributor: configured_distributor,
        parameters: MerklCampaignParameters {
            id: configuration.campaignId,
            creator: configuration.creator,
            reward_token: configuration.rewardToken,
            reward_amount: configuration.amount,
            campaign_type: configuration.campaignType,
            starts_at: configuration.startTimestamp,
            duration: configuration.duration,
            payload: configuration.campaignData.into(),
        },
    })
}
