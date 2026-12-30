use alloy_primitives::{Address, B256, U256};
use alloy_sol_types::{SolCall, sol};
use bytes::{Buf as _, Bytes};
use hpm_domain::BlockRef;
use hpm_registry::ContractRegistry;
use hpm_rpc::{ErpcClient, MulticallRequest, MulticallResult, RpcError, SnapshotHeader};

use super::{
    MERKL_MULTICALL_CONCURRENCY, MerklContract, MerklError, merkl_contract, prepare_merkl_proxy,
    verify_merkl_proxy,
};

/// Upper bound guarded before the direct ABI fast path; larger payloads delegate to
/// `alloy-sol-types` so its exact `DEFAULT_MEMORY_LIMIT` behavior is preserved.
const DIRECT_ABI_MAX_BYTES: usize = 1usize << 29;
const CAMPAIGN_CALLDATA_LEN: usize = 36;
const CAMPAIGN_TUPLE_HEAD_LEN: usize = 256;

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

#[inline]
fn encode_campaign_params_calldata(campaign_id: B256) -> Bytes {
    let mut buf = [0u8; CAMPAIGN_CALLDATA_LEN];
    if let Some(sel) = buf.get_mut(..4) {
        sel.copy_from_slice(&getLatestCampaignParamsCall::SELECTOR);
    }
    if let Some(arg) = buf.get_mut(4..CAMPAIGN_CALLDATA_LEN) {
        arg.copy_from_slice(campaign_id.as_slice());
    }
    Bytes::copy_from_slice(&buf)
}

fn build_campaign_batch_calls(address: Address, campaign_ids: &[B256]) -> Vec<MulticallRequest> {
    let mut calls = Vec::with_capacity(campaign_ids.len().saturating_add(1));
    calls.push(MulticallRequest::revert_on_failure(
        address,
        Bytes::from_static(&distributorCall::SELECTOR),
    ));
    let mut slab_buf = Vec::with_capacity(campaign_ids.len().saturating_mul(CAMPAIGN_CALLDATA_LEN));
    for &campaign_id in campaign_ids {
        slab_buf.extend_from_slice(&getLatestCampaignParamsCall::SELECTOR);
        slab_buf.extend_from_slice(campaign_id.as_slice());
    }
    let slab = Bytes::from(slab_buf);
    for idx in 0..campaign_ids.len() {
        let start = idx.saturating_mul(CAMPAIGN_CALLDATA_LEN);
        let end = start.saturating_add(CAMPAIGN_CALLDATA_LEN);
        calls.push(MulticallRequest::revert_on_failure(
            address,
            slab.slice(start..end),
        ));
    }
    calls
}

#[inline]
fn abi_read_usize(buf: &[u8], offset: usize) -> Option<usize> {
    let word = buf.get(offset..offset.checked_add(32)?)?;
    if word.get(..24) != Some([0u8; 24].as_slice()) {
        return None;
    }
    let tail: [u8; 8] = word.get(24..32)?.try_into().ok()?;
    usize::try_from(u64::from_be_bytes(tail)).ok()
}

#[inline]
fn abi_read_address_validated(head: &[u8], offset: usize) -> Option<Address> {
    let word = head.get(offset..offset.checked_add(32)?)?;
    if word.get(..12) != Some([0u8; 12].as_slice()) {
        return None;
    }
    let raw: [u8; 20] = word.get(12..32)?.try_into().ok()?;
    Some(Address::from(raw))
}

#[inline]
fn abi_read_u32_validated(head: &[u8], offset: usize) -> Option<u32> {
    let word = head.get(offset..offset.checked_add(32)?)?;
    if word.get(..28) != Some([0u8; 28].as_slice()) {
        return None;
    }
    let raw: [u8; 4] = word.get(28..32)?.try_into().ok()?;
    Some(u32::from_be_bytes(raw))
}

#[inline]
fn decode_distributor_address(raw: &[u8]) -> Result<Address, MerklError> {
    if let Some(addr) = abi_read_address_validated(raw, 0) {
        return Ok(addr);
    }
    Ok(distributorCall::abi_decode_returns_validate(raw)?)
}

struct ParsedCampaignHeader {
    id: B256,
    creator: Address,
    reward_token: Address,
    reward_amount: U256,
    campaign_type: u32,
    starts_at: u32,
    duration: u32,
    data_start: usize,
    data_len: usize,
}

#[inline]
fn try_parse_campaign_params_header(buf: &[u8]) -> Option<ParsedCampaignHeader> {
    if buf.len() > DIRECT_ABI_MAX_BYTES {
        return None;
    }
    let outer_off = abi_read_usize(buf, 0)?;
    let head = buf.get(outer_off..outer_off.checked_add(CAMPAIGN_TUPLE_HEAD_LEN)?)?;

    let id_bytes: [u8; 32] = head.get(0..32)?.try_into().ok()?;
    let creator = abi_read_address_validated(head, 32)?;
    let reward_token = abi_read_address_validated(head, 64)?;
    let amount_bytes: [u8; 32] = head.get(96..128)?.try_into().ok()?;
    let campaign_type = abi_read_u32_validated(head, 128)?;
    let starts_at = abi_read_u32_validated(head, 160)?;
    let duration = abi_read_u32_validated(head, 192)?;
    let data_rel_off = abi_read_usize(head, 224)?;

    let data_head = outer_off.checked_add(data_rel_off)?;
    let data_len = abi_read_usize(buf, data_head)?;
    let data_start = data_head.checked_add(32)?;
    let data_end = data_start.checked_add(data_len)?;
    if data_end > buf.len() {
        return None;
    }

    Some(ParsedCampaignHeader {
        id: B256::from(id_bytes),
        creator,
        reward_token,
        reward_amount: U256::from_be_bytes(amount_bytes),
        campaign_type,
        starts_at,
        duration,
        data_start,
        data_len,
    })
}

#[cold]
#[inline(never)]
fn decode_raw_campaign_parameters_cold(raw: &[u8]) -> Result<MerklCampaignParameters, MerklError> {
    let configuration = getLatestCampaignParamsCall::abi_decode_returns_validate(raw)?;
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

#[inline]
fn decode_raw_campaign_parameters(mut raw: Bytes) -> Result<MerklCampaignParameters, MerklError> {
    if let Some(parsed) = try_parse_campaign_params_header(raw.as_ref()) {
        let payload = if parsed.data_len == 0 {
            Bytes::new()
        } else {
            raw.advance(parsed.data_start);
            raw.truncate(parsed.data_len);
            raw
        };
        return Ok(MerklCampaignParameters {
            id: parsed.id,
            creator: parsed.creator,
            reward_token: parsed.reward_token,
            reward_amount: parsed.reward_amount,
            campaign_type: parsed.campaign_type,
            starts_at: parsed.starts_at,
            duration: parsed.duration,
            payload,
        });
    }
    decode_raw_campaign_parameters_cold(raw.as_ref())
}

fn validate_merkl_campaign_parameters(
    expected_campaign_id: B256,
    parameters: MerklCampaignParameters,
) -> Result<MerklCampaignParameters, MerklError> {
    if parameters.id != expected_campaign_id {
        return Err(MerklError::CampaignIdMismatch);
    }
    if parameters.creator.is_zero() {
        return Err(MerklError::InvalidCampaignParameters(
            "campaign creator address must be non-zero",
        ));
    }
    if parameters.reward_token.is_zero() {
        return Err(MerklError::InvalidCampaignParameters(
            "campaign reward_token address must be non-zero",
        ));
    }
    Ok(parameters)
}

fn decode_campaign_batch_results(
    block: BlockRef,
    distribution_creator: Address,
    expected_distributor: Address,
    campaign_ids: &[B256],
    results: Vec<MulticallResult>,
) -> Result<Vec<ObservedMerklCampaign>, MerklError> {
    let mut results_iter = results.into_iter();
    let distributor_result = results_iter.next().ok_or_else(|| {
        MerklError::Rpc(RpcError::MulticallDecode(
            "Multicall3 returned empty response for Merkl campaign batch".to_owned(),
        ))
    })?;
    if !distributor_result.succeeded {
        return Err(MerklError::Rpc(RpcError::RpcCallFailed {
            chain: block.chain,
            method: "eth_call",
            detail: "Multicall3 Merkl distributor sub-call reverted".to_owned(),
        }));
    }
    let configured_distributor = decode_distributor_address(&distributor_result.return_data)?;
    if configured_distributor != expected_distributor {
        return Err(MerklError::DistributorMismatch);
    }

    let mut campaigns = Vec::with_capacity(campaign_ids.len());
    for &campaign_id in campaign_ids {
        let config_result = results_iter.next().ok_or_else(|| {
            MerklError::Rpc(RpcError::MulticallDecode(
                "Multicall3 returned fewer results than Merkl campaign calls".to_owned(),
            ))
        })?;
        if !config_result.succeeded {
            return Err(MerklError::Rpc(RpcError::RpcCallFailed {
                chain: block.chain,
                method: "eth_call",
                detail: "Multicall3 Merkl getLatestCampaignParams sub-call reverted".to_owned(),
            }));
        }
        let raw_params = decode_raw_campaign_parameters(config_result.return_data)?;
        let parameters = validate_merkl_campaign_parameters(campaign_id, raw_params)?;
        campaigns.push(ObservedMerklCampaign {
            block,
            distribution_creator,
            distributor: configured_distributor,
            parameters,
        });
    }
    if results_iter.next().is_some() {
        return Err(MerklError::Rpc(RpcError::MulticallDecode(
            "Multicall3 returned more results than Merkl campaign calls".to_owned(),
        )));
    }
    Ok(campaigns)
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
    let (proxy_res, config_res, distributor_res) = tokio::join!(
        verify_merkl_proxy(rpc, header, &proxy_check),
        rpc.eth_call_pinned(
            header,
            address,
            encode_campaign_params_calldata(campaign_id)
        ),
        rpc.eth_call_pinned(
            header,
            address,
            Bytes::from_static(&distributorCall::SELECTOR)
        ),
    );
    proxy_res?;
    let config_bytes = config_res?;
    let distributor_bytes = distributor_res?;

    let raw_params = decode_raw_campaign_parameters(config_bytes)?;
    let configured_distributor = decode_distributor_address(&distributor_bytes)?;
    if configured_distributor != distributor.address {
        return Err(MerklError::DistributorMismatch);
    }
    let parameters = validate_merkl_campaign_parameters(campaign_id, raw_params)?;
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

    let calls = build_campaign_batch_calls(address, campaign_ids);

    let (proxy_res, multicall_res) = tokio::join!(
        verify_merkl_proxy(rpc, header, &proxy_check),
        rpc.multicall3_pinned_concurrent(header, &calls, MERKL_MULTICALL_CONCURRENCY),
    );
    proxy_res?;
    let results = multicall_res?;

    let campaigns = decode_campaign_batch_results(
        header.to_block_ref(),
        address,
        distributor.address,
        campaign_ids,
        results,
    )?;

    rpc.verify_header_canonical(header).await?;
    Ok(campaigns)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hpm_domain::Chain;

    fn sample_campaign(id_byte: u8, payload: Vec<u8>) -> CampaignParameters {
        CampaignParameters {
            campaignId: B256::repeat_byte(id_byte),
            creator: Address::repeat_byte(0x11),
            rewardToken: Address::repeat_byte(0x22),
            amount: U256::from(1_000_000_000_000_000_000u128),
            campaignType: 4,
            startTimestamp: 1_750_000_000,
            duration: 86_400,
            campaignData: payload.into(),
        }
    }

    #[test]
    fn slab_encoder_and_zero_copy_decoder_match_alloy_sol_types() {
        let creator = Address::repeat_byte(0xAA);
        let distributor = Address::repeat_byte(0xBB);
        let ids: Vec<B256> = (1u8..=32).map(B256::repeat_byte).collect();

        let calls = build_campaign_batch_calls(creator, &ids);
        assert_eq!(calls.len(), ids.len().saturating_add(1));
        assert_eq!(
            calls.first().map(|c| c.call_data.as_ref()),
            Some(distributorCall {}.abi_encode().as_slice())
        );
        for (idx, &cid) in ids.iter().enumerate() {
            let expected = getLatestCampaignParamsCall { campaignId: cid }.abi_encode();
            assert_eq!(
                calls.get(idx + 1).map(|c| c.call_data.as_ref()),
                Some(expected.as_slice())
            );
            assert_eq!(
                encode_campaign_params_calldata(cid).as_ref(),
                expected.as_slice()
            );
        }

        // Differential parity across empty, 3B, 32B, 256B, 2KB payloads + trailing bytes.
        for payload_len in [0usize, 3, 32, 256, 2048] {
            let payload: Vec<u8> = (0..payload_len)
                .map(|i| u8::try_from(i & 0xFF).unwrap_or(0))
                .collect();
            let cfg = sample_campaign(0x42, payload);
            let mut encoded = getLatestCampaignParamsCall::abi_encode_returns(&cfg);
            let fast = decode_raw_campaign_parameters(Bytes::from(encoded.clone())).expect("fast");
            let cold = decode_raw_campaign_parameters_cold(&encoded).expect("cold");
            assert_eq!(fast, cold, "mismatch for payload_len={payload_len}");

            encoded.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
            let fast_trail =
                decode_raw_campaign_parameters(Bytes::from(encoded.clone())).expect("fast trail");
            let cold_trail = decode_raw_campaign_parameters_cold(&encoded).expect("cold trail");
            assert_eq!(fast_trail, cold_trail, "trailing bytes mismatch");
        }

        // Non-canonical outer and inner ABI offsets (e.g. outer=64, inner=288).
        let mut non_canon = vec![0u8; 64 + 288 + 64];
        for (idx, val) in [
            (31usize, 64u8),
            (64 + 127, 99),
            (64 + 159, 7),
            (64 + 191, 8),
            (64 + 223, 9),
            (64 + 254, 1),
            (64 + 255, 0x20),
            (64 + 288 + 31, 5),
        ] {
            if let Some(slot) = non_canon.get_mut(idx) {
                *slot = val;
            }
        }
        if let Some(s) = non_canon.get_mut(64..96) {
            s.fill(0x33);
        }
        if let Some(s) = non_canon.get_mut(64 + 44..64 + 64) {
            s.fill(0x11);
        }
        if let Some(s) = non_canon.get_mut(64 + 76..64 + 96) {
            s.fill(0x22);
        }
        if let Some(s) = non_canon.get_mut(64 + 288 + 32..64 + 288 + 37) {
            s.copy_from_slice(b"merkl");
        }
        assert_eq!(
            decode_raw_campaign_parameters(Bytes::from(non_canon.clone())).expect("non_canon fast"),
            decode_raw_campaign_parameters_cold(&non_canon).expect("non_canon cold")
        );

        // Distributor decode parity + batch round-trip.
        let dist_raw = distributorCall::abi_encode_returns(&distributor);
        assert_eq!(
            decode_distributor_address(&dist_raw).expect("dist"),
            distributor
        );

        let mut results = Vec::with_capacity(ids.len() + 1);
        results.push(MulticallResult {
            succeeded: true,
            return_data: Bytes::from(dist_raw),
        });
        for &cid in &ids {
            let cfg = sample_campaign(cid.0[0], vec![1, 2, 3, 4, 5]);
            results.push(MulticallResult {
                succeeded: true,
                return_data: Bytes::from(getLatestCampaignParamsCall::abi_encode_returns(&cfg)),
            });
        }
        let block = BlockRef {
            chain: Chain::Base,
            number: 22_000_000,
            hash: B256::repeat_byte(0x01),
            parent_hash: B256::repeat_byte(0x02),
            state_root: B256::repeat_byte(0x03),
            timestamp: 1_750_000_000,
        };
        let batch = decode_campaign_batch_results(block, creator, distributor, &ids, results)
            .expect("batch");
        assert_eq!(batch.len(), ids.len());
    }

    #[test]
    fn dirty_words_and_truncations_fall_back_identically_to_alloy() {
        let cfg = sample_campaign(0x55, vec![0xAA; 19]);
        let valid = getLatestCampaignParamsCall::abi_encode_returns(&cfg);

        // Every dirty upper-byte position must fall back and match alloy error identically.
        for dirty_idx in [
            0usize,   // outer_off upper byte
            32 + 32,  // creator upper byte
            32 + 64,  // rewardToken upper byte
            32 + 128, // campaignType upper byte
            32 + 160, // startTimestamp upper byte
            32 + 192, // duration upper byte
            32 + 224, // data_rel_off upper byte
            32 + 256, // data_len upper byte
        ] {
            let mut bad = valid.clone();
            if let Some(slot) = bad.get_mut(dirty_idx) {
                *slot = 0x01;
            }
            let fast = decode_raw_campaign_parameters(Bytes::from(bad.clone()));
            let cold = decode_raw_campaign_parameters_cold(&bad);
            assert_eq!(
                fast.err().map(|e| format!("{e:?}")),
                cold.err().map(|e| format!("{e:?}")),
                "dirty byte mismatch at idx={dirty_idx}"
            );
        }

        // Truncated buffers at every critical boundary.
        for trunc in [0usize, 16, 31, 32, 287, 288, 319, 320, 338] {
            let slice = valid.get(..trunc).expect("valid prefix");
            let fast = decode_raw_campaign_parameters(Bytes::copy_from_slice(slice));
            let cold = decode_raw_campaign_parameters_cold(slice);
            assert_eq!(
                fast.err().map(|e| format!("{e:?}")),
                cold.err().map(|e| format!("{e:?}")),
                "truncation mismatch at len={trunc}"
            );
        }

        // Dirty distributor word falls back identically.
        let mut bad_dist = distributorCall::abi_encode_returns(&Address::repeat_byte(0xBB));
        if let Some(slot) = bad_dist.first_mut() {
            *slot = 0xFF;
        }
        assert_eq!(
            decode_distributor_address(&bad_dist)
                .err()
                .map(|e| format!("{e:?}")),
            distributorCall::abi_decode_returns_validate(&bad_dist)
                .map_err(MerklError::from)
                .err()
                .map(|e| format!("{e:?}"))
        );
    }
}
