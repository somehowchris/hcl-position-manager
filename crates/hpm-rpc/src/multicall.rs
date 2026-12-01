//! Canonical `Multicall3` (`0xcA11bde05977b3631167028862bE2a173976CA11`) `aggregate3` encoder,
//! decoder, and size-bounded batch partitioner (`SPEC-08 §3.1`).

use alloy_primitives::{Address, U256, address};
use alloy_sol_types::{SolCall, sol};
use bytes::Bytes;
use hpm_domain::Chain;

use crate::types::{RpcError, SnapshotHeader};

/// Canonical `Multicall3` deployment address across Mainnet, Base, Optimism, and Arbitrum.
pub const MULTICALL3_ADDRESS: Address = address!("cA11bde05977b3631167028862bE2a173976CA11");

/// Canonical Arbitrum Nitro `ArbSys` precompile (`0x0000000000000000000000000000000000000064`),
/// queried for true L2 block number & parent block hash instead of Solidity's L1 `block.number`.
pub const ARB_SYS_ADDRESS: Address = address!("0000000000000000000000000000000000000064");

/// Maximum calls packed into a single `Multicall3.aggregate3` RPC request (`SPEC-08 §3.1`).
pub const MAX_MULTICALL_BATCH_SIZE: usize = 250;

/// Maximum aggregate calldata bytes packed into a single `Multicall3.aggregate3` RPC request.
pub const MAX_MULTICALL_CALLDATA_BYTES: usize = 128 * 1024;

sol! {
    /// Canonical `Multicall3.Call3` tuple.
    struct Call3 {
        address target;
        bool allowFailure;
        bytes callData;
    }

    /// Canonical `Multicall3.Result` tuple.
    struct Result3 {
        bool success;
        bytes returnData;
    }

    /// Canonical `Multicall3.aggregate3` call interface.
    function aggregate3(Call3[] calldata calls) external payable returns (Result3[] memory returnData);

    /// Returns the block height observed by the aggregate call.
    function getBlockNumber() external view returns (uint256);
    /// Returns the block timestamp observed by the aggregate call.
    function getCurrentBlockTimestamp() external view returns (uint256);
    /// Returns the parent block hash observed by the aggregate call.
    function getLastBlockHash() external view returns (bytes32);
    /// Returns the native balance of an account in the aggregate's block context.
    function getEthBalance(address addr) external view returns (uint256 balance);

    /// Arbitrum Nitro `ArbSys.arbBlockNumber()` returning the true L2 block height.
    function arbBlockNumber() external view returns (uint256);
    /// Arbitrum Nitro `ArbSys.arbBlockHash(uint256)` returning the L2 block hash for `arbBlockNum`.
    function arbBlockHash(uint256 arbBlockNum) external view returns (bytes32);
}

/// Per-call failure policy inside a `Multicall3` batch (enum, zero bool parameters).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed Multicall3 per-subcall failure policy"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MulticallFailurePolicy {
    /// Sub-call revert aborts the batch (`allowFailure = false`).
    RevertOnFailure,
    /// Sub-call revert returns `succeeded = false` without reverting sibling calls.
    AllowIndividualFailure,
}

/// Single read call scheduled inside a `Multicall3.aggregate3` batch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MulticallRequest {
    /// Target contract address.
    pub target: Address,
    /// ABI-encoded view call bytes.
    pub call_data: Bytes,
    /// Individual failure policy.
    pub failure_policy: MulticallFailurePolicy,
}

/// Decoded per-call outcome from `Multicall3.aggregate3`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MulticallResult {
    /// `true` iff the individual sub-call succeeded.
    pub succeeded: bool,
    /// Raw ABI return data (or revert payload if `!succeeded`).
    pub return_data: Bytes,
}

/// Partitions `calls` into sub-batches respecting both [`MAX_MULTICALL_BATCH_SIZE`] (`250`) and
/// [`MAX_MULTICALL_CALLDATA_BYTES`] (`128 KiB`) without cloning any calldata buffers.
#[must_use]
pub fn partition_multicall_batches(calls: &[MulticallRequest]) -> Vec<&[MulticallRequest]> {
    partition_with_suffix(calls, &[])
}

pub(crate) fn partition_with_suffix<'a>(
    calls: &'a [MulticallRequest],
    suffix: &[MulticallRequest],
) -> Vec<&'a [MulticallRequest]> {
    let mut batches = Vec::new();
    let mut start: usize = 0;
    let reserved_bytes = suffix.iter().map(|call| call.call_data.len()).sum();

    while start < calls.len() {
        let mut end = start;
        let mut bytes_acc: usize = reserved_bytes;

        while end < calls.len() {
            let count = end.saturating_sub(start);
            if count.saturating_add(suffix.len()) >= MAX_MULTICALL_BATCH_SIZE && count > 0 {
                break;
            }
            let call_len = calls.get(end).map_or(0, |c| c.call_data.len());
            // Always admit at least 1 call even if a single call exceeds the soft byte cap.
            if count > 0 && bytes_acc.saturating_add(call_len) > MAX_MULTICALL_CALLDATA_BYTES {
                break;
            }
            bytes_acc = bytes_acc.saturating_add(call_len);
            end = end.saturating_add(1);
        }

        if let Some(slice) = calls.get(start..end) {
            batches.push(slice);
        }
        start = end;
    }

    batches
}

/// ABI-encodes a slice of [`MulticallRequest`]s into `Multicall3.aggregate3` calldata.
#[must_use]
pub fn encode_aggregate3_call(calls: &[MulticallRequest]) -> Bytes {
    encode_with_suffix(calls, &[])
}

pub(crate) fn encode_with_suffix(calls: &[MulticallRequest], suffix: &[MulticallRequest]) -> Bytes {
    let encoded_calls: Vec<Call3> = calls
        .iter()
        .chain(suffix)
        .map(|req| Call3 {
            target: req.target,
            allowFailure: req.failure_policy == MulticallFailurePolicy::AllowIndividualFailure,
            callData: req.call_data.clone().into(),
        })
        .collect();
    Bytes::from(
        aggregate3Call {
            calls: encoded_calls,
        }
        .abi_encode(),
    )
}

pub(crate) fn block_context_calls(header: &SnapshotHeader) -> [MulticallRequest; 3] {
    if header.chain == Chain::ArbitrumOne {
        // On Arbitrum Nitro, Solidity `block.number` and `blockhash(block.number - 1)` inside
        // `Multicall3` reflect the L1 block number rather than the L2 header height/hash; query
        // the `ArbSys` precompile (`0x64`) for canonical L2 height and parent hash!
        let parent_height = U256::from(header.block_number.saturating_sub(1));
        return [
            MulticallRequest {
                target: ARB_SYS_ADDRESS,
                call_data: Bytes::copy_from_slice(&arbBlockNumberCall::SELECTOR),
                failure_policy: MulticallFailurePolicy::AllowIndividualFailure,
            },
            MulticallRequest {
                target: MULTICALL3_ADDRESS,
                call_data: Bytes::copy_from_slice(&getCurrentBlockTimestampCall::SELECTOR),
                failure_policy: MulticallFailurePolicy::AllowIndividualFailure,
            },
            MulticallRequest {
                target: ARB_SYS_ADDRESS,
                call_data: Bytes::from(
                    arbBlockHashCall {
                        arbBlockNum: parent_height,
                    }
                    .abi_encode(),
                ),
                failure_policy: MulticallFailurePolicy::AllowIndividualFailure,
            },
        ];
    }

    [
        getBlockNumberCall::SELECTOR,
        getCurrentBlockTimestampCall::SELECTOR,
        getLastBlockHashCall::SELECTOR,
    ]
    .map(|selector| MulticallRequest {
        target: MULTICALL3_ADDRESS,
        call_data: Bytes::copy_from_slice(&selector),
        failure_policy: MulticallFailurePolicy::AllowIndividualFailure,
    })
}

pub(crate) fn verify_block_context(
    header: &SnapshotHeader,
    probes: &[MulticallResult],
) -> Result<(), RpcError> {
    let mismatch = |detail| RpcError::BlockContextMismatch {
        chain: header.chain,
        block: header.block_number,
        detail,
    };
    let [number, timestamp, parent] = probes else {
        return Err(mismatch("expected three block context results"));
    };
    for (result, expected, name) in [
        (
            number,
            U256::from(header.block_number).to_be_bytes::<32>(),
            "block number",
        ),
        (
            timestamp,
            U256::from(header.timestamp).to_be_bytes::<32>(),
            "block timestamp",
        ),
        (parent, header.parent_hash.0, "parent block hash"),
    ] {
        if !result.succeeded || result.return_data.as_ref() != expected {
            return Err(mismatch(name));
        }
    }
    Ok(())
}

/// ABI-decodes raw `eth_call` return bytes from `Multicall3.aggregate3`.
///
/// # Errors
///
/// Returns [`RpcError::MulticallDecode`] if ABI decoding fails or output count mismatches
/// `expected_len`.
pub fn decode_aggregate3_output(
    raw_output: &[u8],
    expected_len: usize,
) -> Result<Vec<MulticallResult>, RpcError> {
    let decoded = aggregate3Call::abi_decode_returns(raw_output)
        .map_err(|e| RpcError::MulticallDecode(e.to_string()))?;
    if decoded.len() != expected_len {
        return Err(RpcError::MulticallDecode(format!(
            "expected {expected_len} Multicall3 results, decoded {}",
            decoded.len()
        )));
    }
    Ok(decoded
        .into_iter()
        .map(|r| MulticallResult {
            succeeded: r.success,
            return_data: Bytes::from(r.returnData.to_vec()),
        })
        .collect())
}
