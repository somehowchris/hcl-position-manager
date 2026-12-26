use alloy_primitives::{Address, B256, U256};
use alloy_sol_types::{SolCall, sol};
use bytes::Bytes;
use hpm_domain::BlockRef;
use hpm_registry::ContractRegistry;
use hpm_rpc::{ErpcClient, MulticallRequest, RpcError, SnapshotHeader};

use super::{
    MERKL_MULTICALL_CONCURRENCY, MerklContract, MerklError, merkl_contract, prepare_merkl_proxy,
    verify_merkl_proxy,
};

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

fn validate_campaign_parameters(
    expected_campaign_id: B256,
    configuration: CampaignParameters,
) -> Result<MerklCampaignParameters, MerklError> {
    if configuration.campaignId != expected_campaign_id {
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
    Ok(MerklCampaignParameters {
        id: configuration.campaignId,
        creator: configuration.creator,
        reward_token: configuration.rewardToken,
        reward_amount: configuration.amount,
        campaign_type: configuration.campaignType,
        starts_at: configuration.startTimestamp,
        duration: configuration.duration,
        payload: configuration.campaignData.into(),
    })
}

/// Reads known on-chain campaign configuration through a trusted registry and eRPC.
///
/// This establishes the recorded configuration. Listing, active eligibility, forwarding and
/// beneficiary attribution require additional evidence.
///
/// # Errors
///
/// Returns [`MerklError`] on an unavailable campaign, deployment drift, malformed response,
/// a mismatched campaign ID or Distributor, or a noncanonical snapshot. Proxy verification
/// errors always take precedence over state-read failures.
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
    let proxy_check = prepare_merkl_proxy(id, creator)?;

    let address = creator.address;
    let query = getLatestCampaignParamsCall {
        campaignId: campaign_id,
    };
    let (proxy_res, config_res, distributor_res) = tokio::join!(
        verify_merkl_proxy(rpc, header, &proxy_check),
        rpc.eth_call_pinned(header, address, query.abi_encode().into()),
        rpc.eth_call_pinned(header, address, distributorCall {}.abi_encode().into()),
    );
    proxy_res?;
    let config_bytes = config_res?;
    let distributor_bytes = distributor_res?;

    let configuration = getLatestCampaignParamsCall::abi_decode_returns_validate(&config_bytes)?;
    let configured_distributor = distributorCall::abi_decode_returns_validate(&distributor_bytes)?;
    if configured_distributor != distributor.address {
        return Err(MerklError::DistributorMismatch);
    }
    let parameters = validate_campaign_parameters(campaign_id, configuration)?;
    rpc.verify_header_canonical(header).await?;

    Ok(ObservedMerklCampaign {
        block: header.to_block_ref(),
        distribution_creator: address,
        distributor: configured_distributor,
        parameters,
    })
}

/// Reads a batch of known on-chain campaign configurations at a shared pinned [`SnapshotHeader`].
///
/// All campaign IDs and registry pins are validated before issuing any RPC. An empty slice
/// returns `Ok(Vec::new())` with zero RPCs, a single-item slice delegates to
/// [`observe_merkl_campaign`], and multi-item batches verify the `DistributionCreator` proxy once
/// uncached concurrently with batched `Multicall3` state reads before executing a single closing
/// canonicality check.
///
/// # Errors
///
/// Returns [`MerklError`] on an invalid campaign ID, missing deployment pin, proxy/bytecode
/// drift, malformed ABI response, mismatched campaign ID or Distributor, or a noncanonical
/// snapshot. Proxy verification errors always take precedence over state-read failures.
pub async fn observe_merkl_campaigns_batch(
    rpc: &ErpcClient,
    registry: &ContractRegistry,
    header: &SnapshotHeader,
    campaign_ids: &[B256],
) -> Result<Vec<ObservedMerklCampaign>, MerklError> {
    if campaign_ids.is_empty() {
        return Ok(Vec::new());
    }
    if let [single] = campaign_ids {
        return observe_merkl_campaign(rpc, registry, header, *single)
            .await
            .map(|observed| vec![observed]);
    }
    for &campaign_id in campaign_ids {
        if campaign_id.is_zero() {
            return Err(MerklError::InvalidCampaignParameters(
                "campaign_id must be non-zero",
            ));
        }
    }
    let (id, creator) = merkl_contract(registry, header.chain, MerklContract::DistributionCreator)?;
    let (_, distributor) = merkl_contract(registry, header.chain, MerklContract::Distributor)?;
    let proxy_check = prepare_merkl_proxy(id, creator)?;
    let address = creator.address;

    let mut calls = Vec::with_capacity(campaign_ids.len().saturating_add(1));
    calls.push(MulticallRequest::revert_on_failure(
        address,
        distributorCall {}.abi_encode().into(),
    ));
    for &campaign_id in campaign_ids {
        let query = getLatestCampaignParamsCall {
            campaignId: campaign_id,
        };
        calls.push(MulticallRequest::revert_on_failure(
            address,
            query.abi_encode().into(),
        ));
    }

    let (proxy_res, multicall_res) = tokio::join!(
        verify_merkl_proxy(rpc, header, &proxy_check),
        rpc.multicall3_pinned_concurrent(header, &calls, MERKL_MULTICALL_CONCURRENCY),
    );
    proxy_res?;
    let results = multicall_res?;

    let mut results_iter = results.into_iter();
    let distributor_result = results_iter.next().ok_or_else(|| {
        MerklError::Rpc(RpcError::MulticallDecode(
            "Multicall3 returned empty response for Merkl campaign batch".to_owned(),
        ))
    })?;
    if !distributor_result.succeeded {
        return Err(MerklError::Rpc(RpcError::RpcCallFailed {
            chain: header.chain,
            method: "eth_call",
            detail: "Multicall3 Merkl distributor sub-call reverted".to_owned(),
        }));
    }
    let configured_distributor =
        distributorCall::abi_decode_returns_validate(&distributor_result.return_data)?;
    if configured_distributor != distributor.address {
        return Err(MerklError::DistributorMismatch);
    }

    let block = header.to_block_ref();
    let mut campaigns = Vec::with_capacity(campaign_ids.len());
    for &campaign_id in campaign_ids {
        let config_result = results_iter.next().ok_or_else(|| {
            MerklError::Rpc(RpcError::MulticallDecode(
                "Multicall3 returned fewer results than Merkl campaign calls".to_owned(),
            ))
        })?;
        if !config_result.succeeded {
            return Err(MerklError::Rpc(RpcError::RpcCallFailed {
                chain: header.chain,
                method: "eth_call",
                detail: "Multicall3 Merkl getLatestCampaignParams sub-call reverted".to_owned(),
            }));
        }
        let configuration =
            getLatestCampaignParamsCall::abi_decode_returns_validate(&config_result.return_data)?;
        let parameters = validate_campaign_parameters(campaign_id, configuration)?;
        campaigns.push(ObservedMerklCampaign {
            block,
            distribution_creator: address,
            distributor: configured_distributor,
            parameters,
        });
    }
    if results_iter.next().is_some() {
        return Err(MerklError::Rpc(RpcError::MulticallDecode(
            "Multicall3 returned more results than Merkl campaign calls".to_owned(),
        )));
    }

    rpc.verify_header_canonical(header).await?;
    Ok(campaigns)
}
