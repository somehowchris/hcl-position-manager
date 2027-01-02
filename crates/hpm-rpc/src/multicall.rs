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

/// Fixed ABI outer overhead of `aggregate3(Call3[])`: 4-byte selector + 32-byte array offset +
/// 32-byte array length.
const AGGREGATE3_HEADER_BYTES: usize = 68;

/// Fixed ABI per-element overhead of a `Call3` tuple: 32-byte element offset + 32-byte `target` +
/// 32-byte `allowFailure` + 32-byte `callData` offset + 32-byte `callData` length.
const CALL3_OVERHEAD_BYTES: usize = 160;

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

impl MulticallRequest {
    /// Constructs a [`MulticallRequest`] with `allowFailure = true` so individual sub-call
    /// reverts do not abort sibling calls in heterogeneous multi-protocol batches.
    #[must_use]
    pub const fn allow_failure(target: Address, call_data: Bytes) -> Self {
        Self {
            target,
            call_data,
            failure_policy: MulticallFailurePolicy::AllowIndividualFailure,
        }
    }

    /// Constructs a [`MulticallRequest`] with `allowFailure = false` so a revert aborts the batch.
    #[must_use]
    pub const fn revert_on_failure(target: Address, call_data: Bytes) -> Self {
        Self {
            target,
            call_data,
            failure_policy: MulticallFailurePolicy::RevertOnFailure,
        }
    }
}

/// Decoded per-call outcome from `Multicall3.aggregate3`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MulticallResult {
    /// `true` iff the individual sub-call succeeded.
    pub succeeded: bool,
    /// Raw ABI return data (or revert payload if `!succeeded`).
    pub return_data: Bytes,
}

/// In place of what an unreadable call returns. A contract that reverts with this text only gives up
/// its own value.
const UNREADABLE: &[u8] = b"the call uses up all the gas or returns too much";

impl MulticallResult {
    /// For a call that used up all the gas or returned too much.
    pub(crate) const fn unreadable() -> Self {
        Self {
            succeeded: false,
            return_data: Bytes::from_static(UNREADABLE),
        }
    }

    /// Whether the call used up 19.6 million gas or returned more than 18,000 bytes, although other
    /// calls in the aggregate were fine. Its value is then missing, which is not the same as a revert.
    #[must_use]
    pub fn is_unreadable(&self) -> bool {
        !self.succeeded && self.return_data == UNREADABLE
    }
}

const fn call3_abi_wire_bytes(call_data_len: usize) -> usize {
    let padded_data = call_data_len.div_ceil(32).saturating_mul(32);
    CALL3_OVERHEAD_BYTES.saturating_add(padded_data)
}

/// Computes the exact ABI-encoded calldata byte length produced by [`encode_aggregate3_call`] for
/// `calls` without allocating.
#[must_use]
pub fn estimated_aggregate3_calldata_bytes(calls: &[MulticallRequest]) -> usize {
    calls.iter().fold(AGGREGATE3_HEADER_BYTES, |acc, call| {
        acc.saturating_add(call3_abi_wire_bytes(call.call_data.len()))
    })
}

/// Partitions `calls` into size-bounded sub-batches without cloning calldata buffers.
///
/// Each batch respects both [`MAX_MULTICALL_BATCH_SIZE`] (`250`) and
/// [`MAX_MULTICALL_CALLDATA_BYTES`] (`128 KiB`, counting full `aggregate3` ABI wire overhead).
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
    let reserved_bytes = estimated_aggregate3_calldata_bytes(suffix);

    while start < calls.len() {
        let mut end = start;
        let mut bytes_acc: usize = reserved_bytes;

        while end < calls.len() {
            let count = end.saturating_sub(start);
            if count.saturating_add(suffix.len()) >= MAX_MULTICALL_BATCH_SIZE && count > 0 {
                break;
            }
            let call_wire_len = calls
                .get(end)
                .map_or(0, |c| call3_abi_wire_bytes(c.call_data.len()));
            // Always admit at least 1 call even if a single call exceeds the soft byte cap.
            if count > 0 && bytes_acc.saturating_add(call_wire_len) > MAX_MULTICALL_CALLDATA_BYTES {
                break;
            }
            bytes_acc = bytes_acc.saturating_add(call_wire_len);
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
    let total_calls = calls.len().saturating_add(suffix.len());
    let total_bytes = calls
        .iter()
        .chain(suffix)
        .fold(AGGREGATE3_HEADER_BYTES, |acc, call| {
            acc.saturating_add(call3_abi_wire_bytes(call.call_data.len()))
        });

    // Single pre-sized ABI buffer: selector + outer offset/length + Call3[] head offsets + bodies.
    let mut buf = Vec::with_capacity(total_bytes);
    buf.extend_from_slice(&aggregate3Call::SELECTOR);
    buf.extend_from_slice(&U256::from(32_usize).to_be_bytes::<32>());
    buf.extend_from_slice(&U256::from(total_calls).to_be_bytes::<32>());

    let mut elem_offset = total_calls.saturating_mul(32);
    for req in calls.iter().chain(suffix) {
        buf.extend_from_slice(&U256::from(elem_offset).to_be_bytes::<32>());
        let padded_data = req.call_data.len().div_ceil(32).saturating_mul(32);
        // Tuple body: target (32) + allowFailure (32) + callData offset (32) + len (32) + data.
        elem_offset = elem_offset.saturating_add(128).saturating_add(padded_data);
    }

    let allow_false_word = [0_u8; 32];
    let allow_true_word = U256::from(1_u8).to_be_bytes::<32>();
    let call_data_offset_word = U256::from(96_usize).to_be_bytes::<32>();
    for req in calls.iter().chain(suffix) {
        let mut target_word = [0_u8; 32];
        if let Some(dst) = target_word.get_mut(12..) {
            dst.copy_from_slice(req.target.as_slice());
        }
        buf.extend_from_slice(&target_word);

        let allow_word = if req.failure_policy == MulticallFailurePolicy::AllowIndividualFailure {
            &allow_true_word
        } else {
            &allow_false_word
        };
        buf.extend_from_slice(allow_word);

        buf.extend_from_slice(&call_data_offset_word);
        let data_len = req.call_data.len();
        buf.extend_from_slice(&U256::from(data_len).to_be_bytes::<32>());
        buf.extend_from_slice(req.call_data.as_ref());
        let rem = data_len % 32;
        if rem != 0 {
            buf.resize(buf.len().saturating_add(32 - rem), 0);
        }
    }

    Bytes::from(buf)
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
                call_data: Bytes::from_static(&arbBlockNumberCall::SELECTOR),
                failure_policy: MulticallFailurePolicy::AllowIndividualFailure,
            },
            MulticallRequest {
                target: MULTICALL3_ADDRESS,
                call_data: Bytes::from_static(&getCurrentBlockTimestampCall::SELECTOR),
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
        &getBlockNumberCall::SELECTOR,
        &getCurrentBlockTimestampCall::SELECTOR,
        &getLastBlockHashCall::SELECTOR,
    ]
    .map(|selector| MulticallRequest {
        target: MULTICALL3_ADDRESS,
        call_data: Bytes::from_static(selector),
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

fn decode_err(msg: &'static str) -> RpcError {
    RpcError::MulticallDecode(String::from(msg))
}

fn read_abi_word(raw: &[u8], offset: usize) -> Result<&[u8; 32], RpcError> {
    let end = offset
        .checked_add(32)
        .ok_or_else(|| decode_err("ABI offset overflow"))?;
    let slice = raw
        .get(offset..end)
        .ok_or_else(|| decode_err("truncated Multicall3 ABI payload"))?;
    slice
        .try_into()
        .map_err(|_| decode_err("invalid ABI word length"))
}

fn read_abi_usize(raw: &[u8], offset: usize) -> Result<usize, RpcError> {
    let word = read_abi_word(raw, offset)?;
    usize::try_from(U256::from_be_bytes(*word))
        .map_err(|_| decode_err("ABI offset or length exceeds usize"))
}

fn decode_aggregate3_with(
    raw: &[u8],
    expected_len: usize,
    mut slice_bytes: impl FnMut(usize, usize) -> Bytes,
) -> Result<Vec<MulticallResult>, RpcError> {
    let array_offset = read_abi_usize(raw, 0)?;
    let count = read_abi_usize(raw, array_offset)?;
    if count != expected_len {
        return Err(RpcError::MulticallDecode(format!(
            "expected {expected_len} Multicall3 results, decoded {count}"
        )));
    }
    let elems_base = array_offset
        .checked_add(32)
        .ok_or_else(|| decode_err("ABI array base overflow"))?;
    let head_bytes = count
        .checked_mul(32)
        .and_then(|bytes| elems_base.checked_add(bytes))
        .ok_or_else(|| decode_err("ABI head table overflow"))?;
    if head_bytes > raw.len() {
        return Err(decode_err("truncated Multicall3 result offset table"));
    }

    let mut results = Vec::with_capacity(count);
    for idx in 0..count {
        let elem_offset_pos = elems_base.saturating_add(idx.saturating_mul(32));
        let elem_rel_offset = read_abi_usize(raw, elem_offset_pos)?;
        let elem_start = elems_base
            .checked_add(elem_rel_offset)
            .ok_or_else(|| decode_err("ABI element offset overflow"))?;

        let success_word = read_abi_word(raw, elem_start)?;
        let succeeded = match success_word.split_last() {
            Some((&0, prefix)) if prefix.iter().all(|&b| b == 0) => false,
            Some((&1, prefix)) if prefix.iter().all(|&b| b == 0) => true,
            _ => return Err(decode_err("invalid bool encoding in Multicall3 Result3")),
        };

        let data_offset_pos = elem_start
            .checked_add(32)
            .ok_or_else(|| decode_err("ABI tuple offset overflow"))?;
        let data_rel_offset = read_abi_usize(raw, data_offset_pos)?;
        let data_len_pos = elem_start
            .checked_add(data_rel_offset)
            .ok_or_else(|| decode_err("ABI bytes offset overflow"))?;
        let data_len = read_abi_usize(raw, data_len_pos)?;
        let data_start = data_len_pos
            .checked_add(32)
            .ok_or_else(|| decode_err("ABI bytes start overflow"))?;
        let padded_len = data_len
            .div_ceil(32)
            .checked_mul(32)
            .ok_or_else(|| decode_err("ABI bytes padded length overflow"))?;
        let data_end = data_start
            .checked_add(data_len)
            .ok_or_else(|| decode_err("ABI bytes end overflow"))?;
        let padded_end = data_start
            .checked_add(padded_len)
            .ok_or_else(|| decode_err("ABI bytes padded end overflow"))?;
        if padded_end > raw.len() {
            return Err(decode_err("truncated Multicall3 returnData slice"));
        }
        let return_data = if data_len == 0 {
            Bytes::new()
        } else {
            slice_bytes(data_start, data_end)
        };
        results.push(MulticallResult {
            succeeded,
            return_data,
        });
    }
    Ok(results)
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
    decode_aggregate3_with(raw_output, expected_len, |start, end| {
        Bytes::copy_from_slice(raw_output.get(start..end).unwrap_or_default())
    })
}

/// Zero-copy ABI decoder for `Multicall3.aggregate3` responses already owned in a [`Bytes`] buffer.
pub(crate) fn decode_aggregate3_output_bytes(
    raw_output: &Bytes,
    expected_len: usize,
) -> Result<Vec<MulticallResult>, RpcError> {
    decode_aggregate3_with(raw_output.as_ref(), expected_len, |start, end| {
        raw_output.slice(start..end)
    })
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{Address, address};
    use alloy_sol_types::SolCall;
    use bytes::Bytes;

    use super::{
        Call3, MulticallRequest, MulticallResult, Result3, aggregate3Call,
        decode_aggregate3_output, decode_aggregate3_output_bytes, encode_aggregate3_call,
        encode_with_suffix,
    };

    fn reference_encode(calls: &[MulticallRequest], suffix: &[MulticallRequest]) -> Vec<u8> {
        let encoded_calls: Vec<Call3> = calls
            .iter()
            .chain(suffix)
            .map(|req| Call3 {
                target: req.target,
                allowFailure: req.failure_policy
                    == super::MulticallFailurePolicy::AllowIndividualFailure,
                callData: Bytes::clone(&req.call_data).into(),
            })
            .collect();
        aggregate3Call {
            calls: encoded_calls,
        }
        .abi_encode()
    }

    #[test]
    fn single_alloc_encode_is_bit_exact_with_sol_abi_encode() {
        assert_eq!(
            encode_aggregate3_call(&[]).as_ref(),
            reference_encode(&[], &[])
        );

        let payloads: &[usize] = &[0, 1, 4, 31, 32, 33, 63, 64, 65, 196, 1024];
        let calls: Vec<MulticallRequest> = payloads
            .iter()
            .enumerate()
            .map(|(idx, &len)| {
                let target = Address::repeat_byte(u8::try_from(idx + 1).unwrap());
                let data: Vec<u8> = (0..len)
                    .map(|pos| u8::try_from((pos + idx * 7) % 251).unwrap())
                    .collect();
                if idx.is_multiple_of(2) {
                    MulticallRequest::allow_failure(target, Bytes::from(data))
                } else {
                    MulticallRequest::revert_on_failure(target, Bytes::from(data))
                }
            })
            .collect();
        let suffix = [
            MulticallRequest::allow_failure(
                address!("cA11bde05977b3631167028862bE2a173976CA11"),
                Bytes::from_static(&[0x42, 0xcd, 0xbb, 0xf3]),
            ),
            MulticallRequest::revert_on_failure(
                address!("0000000000000000000000000000000000000064"),
                Bytes::new(),
            ),
        ];

        assert_eq!(
            encode_aggregate3_call(&calls).as_ref(),
            reference_encode(&calls, &[])
        );
        assert_eq!(
            encode_with_suffix(&calls, &suffix).as_ref(),
            reference_encode(&calls, &suffix)
        );
    }

    #[test]
    fn direct_decode_matches_sol_abi_returns_and_rejects_malformed_payloads() {
        let empty = aggregate3Call::abi_encode_returns(&Vec::new());
        assert_eq!(decode_aggregate3_output(&empty, 0).unwrap(), Vec::new());
        assert_eq!(
            decode_aggregate3_output_bytes(&Bytes::from(empty), 0).unwrap(),
            Vec::new()
        );

        let raw_results = vec![
            Result3 {
                success: true,
                returnData: vec![].into(),
            },
            Result3 {
                success: false,
                returnData: vec![0xde, 0xad, 0xbe, 0xef].into(),
            },
            Result3 {
                success: true,
                returnData: (0_u8..65).collect::<Vec<_>>().into(),
            },
        ];
        let encoded = aggregate3Call::abi_encode_returns(&raw_results);
        let expected = vec![
            MulticallResult {
                succeeded: true,
                return_data: Bytes::new(),
            },
            MulticallResult {
                succeeded: false,
                return_data: Bytes::from_static(&[0xde, 0xad, 0xbe, 0xef]),
            },
            MulticallResult {
                succeeded: true,
                return_data: Bytes::from((0_u8..65).collect::<Vec<_>>()),
            },
        ];
        assert_eq!(decode_aggregate3_output(&encoded, 3).unwrap(), expected);
        assert_eq!(
            decode_aggregate3_output_bytes(&Bytes::from(encoded.clone()), 3).unwrap(),
            expected
        );

        // Wrong expected count, truncated buffer, and non-canonical bool word all fail cleanly.
        assert!(decode_aggregate3_output(&encoded, 2).is_err());
        assert!(decode_aggregate3_output(encoded.get(..encoded.len() - 1).unwrap(), 3).is_err());

        let mut bad_bool = aggregate3Call::abi_encode_returns(&vec![Result3 {
            success: true,
            returnData: vec![0x01].into(),
        }]);
        // Corrupt the bool word of element 0 (starts at 32 outer offset + 32 len + 32 head = 96; last byte at 127).
        if let Some(byte) = bad_bool.get_mut(127) {
            *byte = 2;
        }
        assert!(decode_aggregate3_output(&bad_bool, 1).is_err());
    }
}
