//! Rollup fee oracle ABI and deterministic Fjord and Nitro compression sizing.

use alloy_primitives::{Address, U256, address};
use alloy_sol_types::{SolCall, sol};
use bytes::Bytes;

use crate::multicall::{MulticallRequest, MulticallResult};
use crate::types::{RollupDaModel, RpcError, SnapshotHeader};

pub(crate) const GAS_PRICE_ORACLE: Address = address!("420000000000000000000000000000000000000f");
const L1_BLOCK: Address = address!("4200000000000000000000000000000000000015");
const ARB_GAS_INFO: Address = address!("000000000000000000000000000000000000006c");
const ARB_OWNER_PUBLIC: Address = address!("000000000000000000000000000000000000006b");
const ARB_SYS: Address = address!("0000000000000000000000000000000000000064");

sol! {
    function l1BaseFee() external view returns (uint256);
    function blobBaseFee() external view returns (uint256);
    function baseFeeScalar() external view returns (uint32);
    function blobBaseFeeScalar() external view returns (uint32);
    function isFjord() external view returns (bool);
    function operatorFeeScalar() external view returns (uint32);
    function operatorFeeConstant() external view returns (uint64);
    function getL1Fee(bytes unsignedTxRlp) external view returns (uint256);

    function getL1BaseFeeEstimate() external view returns (uint256);
    function arbOSVersion() external view returns (uint256);
    function getBrotliCompressionLevel() external view returns (uint64);
    function getCollectTips() external view returns (bool);
    function getPricesInWei() external view returns (
        uint256 perL2Tx, uint256 perL1CalldataByte, uint256 perStorageAllocation,
        uint256 perArbGasBase, uint256 perArbGasCongestion, uint256 perArbGasTotal
    );
}

pub(crate) fn op_stack_requests() -> [MulticallRequest; 9] {
    [
        (GAS_PRICE_ORACLE, l1BaseFeeCall::SELECTOR),
        (GAS_PRICE_ORACLE, blobBaseFeeCall::SELECTOR),
        (GAS_PRICE_ORACLE, baseFeeScalarCall::SELECTOR),
        (GAS_PRICE_ORACLE, blobBaseFeeScalarCall::SELECTOR),
        (GAS_PRICE_ORACLE, isFjordCall::SELECTOR),
        (GAS_PRICE_ORACLE, operatorFeeScalarCall::SELECTOR),
        (GAS_PRICE_ORACLE, operatorFeeConstantCall::SELECTOR),
        // The upstream GasPriceOracle.getOperatorFee reads these fields from L1Block.
        (L1_BLOCK, operatorFeeScalarCall::SELECTOR),
        (L1_BLOCK, operatorFeeConstantCall::SELECTOR),
    ]
    .map(oracle_request)
}

pub(crate) fn arbitrum_requests() -> [MulticallRequest; 5] {
    [
        (ARB_GAS_INFO, getL1BaseFeeEstimateCall::SELECTOR),
        (ARB_GAS_INFO, getPricesInWeiCall::SELECTOR),
        (ARB_SYS, arbOSVersionCall::SELECTOR),
        (ARB_OWNER_PUBLIC, getBrotliCompressionLevelCall::SELECTOR),
        (ARB_OWNER_PUBLIC, getCollectTipsCall::SELECTOR),
    ]
    .map(oracle_request)
}

fn oracle_request((target, selector): (Address, [u8; 4])) -> MulticallRequest {
    MulticallRequest::allow_failure(target, Bytes::copy_from_slice(&selector))
}

pub(crate) fn decode_op_stack(
    header: &SnapshotHeader,
    results: &[MulticallResult],
) -> Result<RollupDaModel, RpcError> {
    let [
        l1_fee,
        blob_fee,
        base_scalar,
        blob_scalar,
        fjord,
        oracle_scalar,
        oracle_constant,
        l1_scalar,
        l1_constant,
    ] = results
    else {
        return Err(oracle_error(
            header,
            "unexpected OP Stack oracle result count",
        ));
    };
    Ok(RollupDaModel::OpStack {
        l1_base_fee_wei: narrow_fee(header, required_return::<l1BaseFeeCall>(header, l1_fee)?)?,
        blob_base_fee_wei: narrow_fee(
            header,
            required_return::<blobBaseFeeCall>(header, blob_fee)?,
        )?,
        base_fee_scalar: required_return::<baseFeeScalarCall>(header, base_scalar)?,
        blob_fee_scalar: required_return::<blobBaseFeeScalarCall>(header, blob_scalar)?,
        is_fjord: optional_return::<isFjordCall>(header, fjord)?.unwrap_or_default(),
        operator_fee_scalar: operator_param::<operatorFeeScalarCall>(
            header,
            oracle_scalar,
            l1_scalar,
        )?,
        operator_fee_constant: operator_param::<operatorFeeConstantCall>(
            header,
            oracle_constant,
            l1_constant,
        )?,
    })
}

pub(crate) fn decode_arbitrum(
    header: &SnapshotHeader,
    results: &[MulticallResult],
) -> Result<RollupDaModel, RpcError> {
    let [l1_estimate, prices, version, compression, tip_collection] = results else {
        return Err(oracle_error(header, "unexpected ArbGasInfo result count"));
    };
    let prices = required_return::<getPricesInWeiCall>(header, prices)?;
    // ArbSys reports 55 plus the protocol version used by Nitro internally.
    let version = required_return::<arbOSVersionCall>(header, version)?;
    let level = if version >= U256::from(75) {
        required_return::<getBrotliCompressionLevelCall>(header, compression)?
    } else {
        0
    };
    let brotli_level = u8::try_from(level)
        .ok()
        .filter(|&level| level <= 11)
        .ok_or_else(|| oracle_error(header, "invalid Nitro Brotli compression level"))?;
    // v9 collected tips. v60 and later use the chain's pinned setting.
    let collects_tips = if version >= U256::from(115) {
        required_return::<getCollectTipsCall>(header, tip_collection)?
    } else {
        version == U256::from(64)
    };
    Ok(RollupDaModel::ArbitrumNitro {
        l1_base_fee_estimate_wei: narrow_fee(
            header,
            required_return::<getL1BaseFeeEstimateCall>(header, l1_estimate)?,
        )?,
        per_l1_calldata_byte_wei: narrow_fee(header, prices.perL1CalldataByte)?,
        l2_base_fee_wei: narrow_fee(header, prices.perArbGasTotal)?,
        brotli_level,
        collects_tips,
    })
}

pub(crate) fn nitro_brotli_size(mut envelope: &[u8], quality: u8) -> usize {
    let params = brotli::enc::BrotliEncoderParams {
        quality: i32::from(quality),
        lgwin: 22,
        ..Default::default()
    };
    let uncompressed = envelope.len();
    brotli::BrotliCompress(&mut envelope, &mut std::io::sink(), &params).unwrap_or(uncompressed)
}

fn operator_param<C: SolCall>(
    header: &SnapshotHeader,
    oracle: &MulticallResult,
    l1_block: &MulticallResult,
) -> Result<C::Return, RpcError>
where
    C::Return: Default,
{
    match optional_return::<C>(header, oracle)? {
        Some(value) => Ok(value),
        None => Ok(optional_return::<C>(header, l1_block)?.unwrap_or_default()),
    }
}

fn optional_return<C: SolCall>(
    header: &SnapshotHeader,
    result: &MulticallResult,
) -> Result<Option<C::Return>, RpcError> {
    result
        .succeeded
        .then(|| decode_return::<C>(header, &result.return_data))
        .transpose()
}

fn required_return<C: SolCall>(
    header: &SnapshotHeader,
    result: &MulticallResult,
) -> Result<C::Return, RpcError> {
    optional_return::<C>(header, result)?.ok_or_else(|| {
        oracle_error(
            header,
            format!("required oracle view {} reverted", C::SIGNATURE),
        )
    })
}

pub(crate) fn decode_return<C: SolCall>(
    header: &SnapshotHeader,
    data: &[u8],
) -> Result<C::Return, RpcError> {
    C::abi_decode_returns_validate(data)
        .map_err(|err| oracle_error(header, format!("invalid {} return: {err}", C::SIGNATURE)))
}

pub(crate) fn narrow_fee(header: &SnapshotHeader, value: U256) -> Result<u128, RpcError> {
    u128::try_from(value).map_err(|_| oracle_error(header, "oracle fee does not fit u128"))
}

fn oracle_error(header: &SnapshotHeader, detail: impl Into<String>) -> RpcError {
    RpcError::RpcCallFailed {
        chain: header.chain,
        method: "eth_call",
        detail: detail.into(),
    }
}

/// Counts the literal and match bytes emitted by the Fjord `FastLZ` level-1 encoder.
/// The protocol's reference counter is `op-geth`'s `FlzCompressLen`.
pub(crate) fn fastlz_size(input: &[u8]) -> usize {
    const WINDOW: usize = 8192;
    // The reference scans with 13 bytes of lookahead and leaves four bytes outside matches.
    let scan_end = input.len().saturating_sub(14);
    let match_end = input.len().saturating_sub(4);
    let mut cursor = 2;
    if cursor >= scan_end {
        return literal_size(input.len());
    }

    let mut table = vec![0; WINDOW];
    let mut output = 0_usize;
    let mut literal_start = 0;
    while cursor < scan_end {
        let sequence = read_sequence(input, cursor);
        let previous = remember(&mut table, sequence, cursor);
        if cursor - previous >= WINDOW || read_sequence(input, previous) != sequence {
            cursor += 1;
            continue;
        }

        output = output.saturating_add(literal_size(cursor - literal_start));
        let tail = input.get(cursor + 3..match_end).unwrap_or_default();
        let earlier = input.get(previous + 3..).unwrap_or_default();
        // After the three matched bytes, count through the first differing byte if there is one.
        let extension = tail
            .iter()
            .zip(earlier)
            .position(|(a, b)| a != b)
            .map_or(tail.len(), |mismatch| mismatch + 1);
        let match_code = extension.saturating_sub(1);
        output = output
            .saturating_add(3 * (match_code / 262) + if match_code % 262 < 6 { 2 } else { 3 });

        cursor += extension;
        for _ in 0..2 {
            remember(&mut table, read_sequence(input, cursor), cursor);
            cursor += 1;
        }
        literal_start = cursor;
    }
    output.saturating_add(literal_size(input.len() - literal_start))
}

const fn literal_size(len: usize) -> usize {
    len.saturating_add(len.div_ceil(32))
}

fn read_sequence(input: &[u8], pos: usize) -> u32 {
    match input.get(pos..pos + 3) {
        Some(&[a, b, c]) => u32::from_le_bytes([a, b, c, 0]),
        _ => 0,
    }
}

fn remember(table: &mut [usize], sequence: u32, pos: usize) -> usize {
    let hash = (sequence.wrapping_mul(2_654_435_769) >> 19) & 0x1fff;
    let bucket = usize::try_from(hash).unwrap_or_default();
    table
        .get_mut(bucket)
        .map_or(0, |entry| core::mem::replace(entry, pos))
}

#[cfg(test)]
mod tests {
    use super::fastlz_size;
    use crate::RollupDaModel;

    #[derive(Clone, Copy)]
    enum Upgrade {
        Ecotone,
        Fjord,
    }

    fn op_stack(upgrade: Upgrade) -> RollupDaModel {
        RollupDaModel::OpStack {
            l1_base_fee_wei: 1_000_000_000,
            blob_base_fee_wei: 2_000_000_000,
            base_fee_scalar: 1_000_000,
            blob_fee_scalar: 500_000,
            is_fjord: matches!(upgrade, Upgrade::Fjord),
            operator_fee_scalar: 0,
            operator_fee_constant: 0,
        }
    }

    #[test]
    fn fjord_uses_fastlz_and_floors_only_after_pricing() {
        let literals: Vec<u8> = (0..=u8::MAX).collect();
        assert_eq!(fastlz_size(&[]), 0);
        assert_eq!(fastlz_size(b"FACADE"), 7);
        assert_eq!(fastlz_size(&[0; 1000]), 21);
        assert_eq!(fastlz_size(&[42; 1000]), 21);
        assert_eq!(fastlz_size(&literals), 264);
        let model = op_stack(Upgrade::Fjord);
        assert_eq!(model.estimate_l1_da_fee_wei(&literals), 3_030_256_800_000);
        assert_eq!(model.estimate_l1_da_fee_for_bytes(264), 3_030_256_800_000);
        assert_eq!(model.estimate_l1_da_fee_wei(&[0; 1000]), 1_700_000_000_000);
    }

    #[test]
    fn ecotone_weights_zero_bytes_and_nitro_uses_compressed_envelope_bytes() {
        let model = op_stack(Upgrade::Ecotone);
        assert_eq!(model.estimate_l1_da_fee_wei(&[0, 7, 1]), 38_250_000_000);
        assert_eq!(model.estimate_l1_da_fee_for_bytes(3), 51_000_000_000);
        let arbitrum = RollupDaModel::ArbitrumNitro {
            l1_base_fee_estimate_wei: 99,
            per_l1_calldata_byte_wei: 512,
            l2_base_fee_wei: 31,
            brotli_level: 1,
            collects_tips: false,
        };
        // Reference Brotli level 1, window 22: this envelope compresses to 20 bytes.
        assert_eq!(arbitrum.estimate_l1_da_fee_wei(&[0; 1024]), 20 * 512);
        assert_eq!(arbitrum.estimate_l1_da_fee_for_bytes(10), 5120);
        assert_eq!(RollupDaModel::None.estimate_l1_da_fee_wei(&[0, 7, 1]), 0);
    }

    #[test]
    fn fee_arithmetic_preserves_wide_intermediates_and_saturates_final_result() {
        let model = RollupDaModel::OpStack {
            l1_base_fee_wei: u128::MAX,
            blob_base_fee_wei: 0,
            base_fee_scalar: 1,
            blob_fee_scalar: 0,
            is_fjord: false,
            operator_fee_scalar: 0,
            operator_fee_constant: 0,
        };
        assert_eq!(model.estimate_l1_da_fee_for_bytes(1), u128::MAX / 62_500);
        assert_eq!(model.estimate_l1_da_fee_for_bytes(62_501), u128::MAX);
    }
}
