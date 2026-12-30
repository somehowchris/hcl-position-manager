//! Exact Solidity ABI encoders and event/view decoders (`alloy-sol-types`) matching
//! `contracts/manifest.toml` and `contracts/abis/bridges/*.json` 1:1.

use alloy_primitives::{Address, B256, U256, aliases::U48};
use alloy_sol_types::{SolCall, SolEvent, SolValue};
use bytes::Bytes;

use crate::adapters::BridgeProtocol;
use crate::error::BridgeError;

mod raw_sol {
    use alloy_sol_types::sol;

    sol! {
        // === ERC-20 Standard ===
        function approve(address spender, uint256 amount) external returns (bool);
        function transfer(address to, uint256 amount) external returns (bool);
        function transferFrom(address from, address to, uint256 amount) external returns (bool);
        function balanceOf(address account) external view returns (uint256);
        event Transfer(address indexed from, address indexed to, uint256 value);

        // === Across v3 SpokePool (contracts/abis/bridges/AcrossV3SpokePool.json) ===
        struct V3RelayExecutionEventInfo {
            address updatedRecipient;
            bytes updatedMessage;
            uint256 updatedOutputAmount;
            uint8 fillType;
        }

        struct RelayExecutionEventInfo {
            bytes32 updatedRecipient;
            bytes32 updatedMessageHash;
            uint256 updatedOutputAmount;
            uint8 fillType;
        }

        function depositV3(
            address depositor,
            address recipient,
            address inputToken,
            address outputToken,
            uint256 inputAmount,
            uint256 outputAmount,
            uint256 destinationChainId,
            address exclusiveRelayer,
            uint32 quoteTimestamp,
            uint32 fillDeadline,
            uint32 exclusivityParameter,
            bytes calldata message
        ) external payable;

        function pausedDeposits() external view returns (bool);
        function pausedFills() external view returns (bool);
        function fillStatuses(bytes32 relayHash) external view returns (uint256);

        event FilledV3Relay(
            address inputToken,
            address outputToken,
            uint256 inputAmount,
            uint256 outputAmount,
            uint256 repaymentChainId,
            uint256 indexed originChainId,
            uint32 indexed depositId,
            uint32 fillDeadline,
            uint32 exclusivityDeadline,
            address exclusiveRelayer,
            address indexed relayer,
            address depositor,
            address recipient,
            bytes message,
            V3RelayExecutionEventInfo relayExecutionInfo
        );

        event FilledRelay(
            bytes32 inputToken,
            bytes32 outputToken,
            uint256 inputAmount,
            uint256 outputAmount,
            uint256 repaymentChainId,
            uint256 indexed originChainId,
            uint256 indexed depositId,
            uint32 fillDeadline,
            uint32 exclusivityDeadline,
            bytes32 exclusiveRelayer,
            bytes32 indexed relayer,
            bytes32 depositor,
            bytes32 recipient,
            bytes32 messageHash,
            RelayExecutionEventInfo relayExecutionInfo
        );

        event ExecutedRelayerRefundRoot(
            uint256 amountToReturn,
            uint256 indexed chainId,
            uint256[] refundAmounts,
            uint32 indexed rootBundleId,
            uint32 indexed leafId,
            address l2TokenAddress,
            address[] refundAddresses,
            bool deferredRefunds,
            address caller
        );

        event ClaimedRelayerRefund(
            bytes32 indexed l2TokenAddress,
            bytes32 indexed refundAddress,
            uint256 amount,
            address indexed caller
        );

        // === Circle CCTP v2 (CCTPV2TokenMessenger.json & CCTPV2MessageTransmitter.json) ===
        function depositForBurn(
            uint256 amount,
            uint32 destinationDomain,
            bytes32 mintRecipient,
            address burnToken,
            bytes32 destinationCaller,
            uint256 maxFee,
            uint32 minFinalityThreshold
        ) external;

        function receiveMessage(
            bytes calldata message,
            bytes calldata attestation
        ) external returns (bool);

        function usedNonces(bytes32 sourceAndNonce) external view returns (uint256);

        event MessageReceived(
            address indexed caller,
            uint32 sourceDomain,
            bytes32 indexed nonce,
            bytes32 sender,
            uint32 indexed finalityThresholdExecuted,
            bytes messageBody
        );

        event MintAndWithdraw(
            address indexed mintRecipient,
            uint256 amount,
            address indexed mintToken,
            uint256 feeCollected
        );

        // === Stargate v2 Pool / LayerZero v2 OFT (StargateV2Pool.json) ===
        struct SendParam {
            uint32 dstEid;
            bytes32 to;
            uint256 amountLD;
            uint256 minAmountLD;
            bytes extraOptions;
            bytes composeMsg;
            bytes oftCmd;
        }

        struct MessagingFee {
            uint256 nativeFee;
            uint256 lzTokenFee;
        }

        function send(
            SendParam calldata _sendParam,
            MessagingFee calldata _fee,
            address _refundAddress
        ) external payable;

        function quoteSend(
            SendParam calldata _sendParam,
            bool _payInLzToken
        ) external view returns (MessagingFee memory);

        function poolBalance() external view returns (uint256);

        event OFTReceived(
            bytes32 indexed guid,
            uint32 srcEid,
            address indexed toAddress,
            uint256 amountReceivedLD
        );

        // === Chainlink CCIP v1.5 (CCIPRouter.json + OffRamp) ===
        struct EVMTokenAmount {
            address token;
            uint256 amount;
        }

        struct EVM2AnyMessage {
            bytes receiver;
            bytes data;
            EVMTokenAmount[] tokenAmounts;
            address feeToken;
            bytes extraArgs;
        }

        function ccipSend(
            uint64 destinationChainSelector,
            EVM2AnyMessage calldata message
        ) external payable returns (bytes32);

        function getFee(
            uint64 destinationChainSelector,
            EVM2AnyMessage calldata message
        ) external view returns (uint256);

        function isChainSupported(uint64 chainSelector) external view returns (bool);

        event ExecutionStateChanged(
            uint64 indexed sequenceNumber,
            bytes32 indexed messageId,
            uint8 state,
            bytes returnData
        );

        event MessageExecuted(
            bytes32 messageId,
            uint64 sourceChainSelector,
            address offRamp,
            bytes32 calldataHash
        );

        // === Everclear Spoke (EverclearSpoke.json) ===
        struct EverclearIntent {
            bytes32 initiator;
            bytes32 receiver;
            bytes32 inputAsset;
            bytes32 outputAsset;
            uint32 origin;
            uint64 nonce;
            uint48 timestamp;
            uint48 ttl;
            uint256 amount;
            uint256 amountOutMin;
            uint32[] destinations;
            bytes data;
        }

        function newIntent(
            uint32[] calldata _destinations,
            bytes32 _receiver,
            address _inputAsset,
            bytes32 _outputAsset,
            uint256 _amount,
            uint256 _amountOutMin,
            uint48 _ttl,
            bytes calldata _data
        ) external returns (bytes32);

        function status(bytes32 _intentId) external view returns (uint8);

        event IntentFilled(
            bytes32 indexed _intentId,
            address indexed _solver,
            bytes32 indexed _receiver,
            uint256 _amountOut,
            uint256 _queueIdx,
            EverclearIntent _intent
        );

        event Settled(
            bytes32 indexed _intentId,
            address _account,
            address _asset,
            uint256 _amount
        );

        // === Relay Router v2 (RelayRouter.json) ===
        struct RelayCall {
            address target;
            bool allowFailure;
            uint256 value;
            bytes callData;
        }

        function multicall(
            RelayCall[] calldata calls,
            address refundTo,
            address nftRecipient
        ) external payable;

        event SolverNativeTransfer(address to, uint256 amount);
        event SolverCallExecuted(address to, bytes data, uint256 amount);

        // === Hyperlane Warp Route + Mailbox ===
        function transferRemote(
            uint32 _destination,
            bytes32 _recipient,
            uint256 _amountOrId
        ) external payable returns (bytes32);

        function quoteGasPayment(uint32 _destinationDomain) external view returns (uint256);
        function delivered(bytes32 _id) external view returns (bool);

        event ReceivedTransferRemote(
            uint32 indexed origin,
            bytes32 indexed recipient,
            uint256 amount
        );

        event ProcessId(bytes32 indexed messageId);

        // === SuperchainERC20 (ERC-7802) + OP Stack StandardBridge (L1StandardBridge.json) ===
        function sendERC20(
            address _token,
            address _to,
            uint256 _amount,
            uint256 _chainId
        ) external returns (bytes32);

        event RelayERC20(
            address indexed token,
            address indexed from,
            address indexed to,
            uint256 amount,
            uint256 source
        );

        event RelayedMessage(bytes32 indexed msgHash);
        function successfulMessages(bytes32 msgHash) external view returns (bool);

        function bridgeERC20To(
            address _localToken,
            address _remoteToken,
            address _to,
            uint256 _amount,
            uint32 _minGasLimit,
            bytes calldata _extraData
        ) external;

        function bridgeETHTo(
            address _to,
            uint32 _minGasLimit,
            bytes calldata _extraData
        ) external payable;

        event ERC20BridgeFinalized(
            address indexed localToken,
            address indexed remoteToken,
            address indexed from,
            address to,
            uint256 amount,
            bytes extraData
        );

        event ETHBridgeFinalized(
            address indexed from,
            address indexed to,
            uint256 amount,
            bytes extraData
        );
    }
}

/// Chainlink CCIP `OffRamp` v1.6+ `ExecutionStateChanged` event (`M7`).
mod ccip_v16_sol {
    alloy_sol_types::sol! {
        event ExecutionStateChanged(
            uint64 indexed sourceChainSelector,
            uint64 indexed sequenceNumber,
            bytes32 indexed messageId,
            bytes32 messageHash,
            uint8 state,
            bytes returnData,
            uint256 gasUsed
        );
    }
}

/// Optimism `L2ToL2CrossDomainMessenger.sol` canonical `RelayedMessage` event (`M6`).
mod l2_to_l2_sol {
    alloy_sol_types::sol! {
        event RelayedMessage(
            uint256 indexed source,
            uint256 indexed nonce,
            bytes32 indexed messageHash,
            bytes32 returnDataHash
        );
    }
}

/// Relay Router v3 `SolverCallExecuted(address, bytes32, uint256)` event (`R2-M2`).
mod relay_v3_sol {
    alloy_sol_types::sol! {
        event SolverCallExecuted(
            address to,
            bytes32 dataHash,
            uint256 amount
        );
    }
}

/// Canonical source-chain bridge initiation events for `R2-B3` receipt-derived correlation IDs.
mod source_sol {
    alloy_sol_types::sol! {
        // Across V3 SpokePool (`AcrossV3SpokePool.json`)
        event FundsDeposited(
            bytes32 inputToken,
            bytes32 outputToken,
            uint256 inputAmount,
            uint256 outputAmount,
            uint256 indexed destinationChainId,
            uint256 indexed depositId,
            uint32 quoteTimestamp,
            uint32 fillDeadline,
            uint32 exclusivityDeadline,
            bytes32 indexed depositor,
            bytes32 recipient,
            bytes32 exclusiveRelayer,
            bytes message
        );

        event V3FundsDeposited(
            address inputToken,
            address outputToken,
            uint256 inputAmount,
            uint256 outputAmount,
            uint256 indexed destinationChainId,
            uint32 indexed depositId,
            uint32 quoteTimestamp,
            uint32 fillDeadline,
            uint32 exclusivityDeadline,
            address indexed depositor,
            address recipient,
            address exclusiveRelayer,
            bytes message
        );

        // Circle CCTP v2 (`CCTPV2MessageTransmitter.json` + `CCTPV2TokenMessenger.json`)
        event MessageSent(bytes message);

        event DepositForBurn(
            address indexed burnToken,
            uint256 amount,
            address indexed depositor,
            bytes32 mintRecipient,
            uint32 destinationDomain,
            bytes32 destinationTokenMessenger,
            bytes32 destinationCaller,
            uint256 maxFee,
            uint32 indexed minFinalityThreshold,
            bytes hookData
        );

        // Stargate v2 / LayerZero OFT (`StargateV2Pool.json`)
        event OFTSent(
            bytes32 indexed guid,
            uint32 dstEid,
            address indexed fromAddress,
            uint256 amountSentLD,
            uint256 amountReceivedLD
        );

        // Chainlink CCIP OnRamp v1.5 / v1.6+ source message structs
        struct CcipTokenAmt {
            address token;
            uint256 amount;
        }

        struct CcipV15Evm2EvmMessage {
            uint64 sourceChainSelector;
            address sender;
            address receiver;
            uint64 sequenceNumber;
            uint256 gasLimit;
            bool strict;
            uint64 nonce;
            address feeToken;
            uint256 feeTokenAmount;
            bytes data;
            CcipTokenAmt[] tokenAmounts;
            bytes[] sourceTokenData;
            bytes32 messageId;
        }

        event CCIPSendRequested(CcipV15Evm2EvmMessage message);

        struct CcipV16RampMessageHeader {
            bytes32 messageId;
            uint64 sourceChainSelector;
            uint64 destChainSelector;
            uint64 sequenceNumber;
            uint64 nonce;
        }

        struct CcipV16TokenAmt {
            address sourcePoolAddress;
            address destTokenAddress;
            bytes extraData;
            uint256 amount;
            bytes destExecData;
        }

        struct CcipV16Evm2AnyRampMessage {
            CcipV16RampMessageHeader header;
            address sender;
            bytes data;
            bytes receiver;
            bytes extraArgs;
            address feeToken;
            uint256 feeTokenAmount;
            uint256 feeValueJuels;
            CcipV16TokenAmt[] tokenAmounts;
        }

        event CCIPMessageSent(
            uint64 indexed destChainSelector,
            uint64 indexed sequenceNumber,
            CcipV16Evm2AnyRampMessage message
        );

        // Everclear Spoke (`EverclearSpoke.json`)
        struct EverclearSourceIntent {
            bytes32 initiator;
            bytes32 receiver;
            bytes32 inputAsset;
            bytes32 outputAsset;
            uint32 origin;
            uint64 nonce;
            uint48 timestamp;
            uint48 ttl;
            uint256 amount;
            uint256 amountOutMin;
            uint32[] destinations;
            bytes data;
        }

        event IntentAdded(
            bytes32 indexed _intentId,
            uint256 _queueIdx,
            EverclearSourceIntent _intent
        );

        // Hyperlane Mailbox + Warp Route
        event DispatchId(bytes32 indexed messageId);

        event SentTransferRemote(
            uint32 indexed destination,
            bytes32 indexed recipient,
            uint256 amount
        );

        // SuperchainERC20
        event SendERC20(
            address indexed token,
            address indexed from,
            address indexed to,
            uint256 amount,
            uint256 destination
        );

        // Native OP Stack CrossDomainMessenger
        event SentMessage(
            address indexed target,
            address sender,
            bytes message,
            uint256 messageNonce,
            uint256 gasLimit
        );

        event SentMessageExtension1(address indexed sender, uint256 value);

        function relayMessage(
            uint256 _nonce,
            address _sender,
            address _target,
            uint256 _value,
            uint256 _minGasLimit,
            bytes calldata _message
        ) external payable;
    }
}

/// Separate inner module so `L2ToL2CrossDomainMessenger.SentMessage` keeps exact Solidity event
/// name `SentMessage` for canonical `SIGNATURE_HASH` parity!
mod l2_to_l2_sent_sol {
    alloy_sol_types::sol! {
        event SentMessage(
            uint256 indexed destination,
            address indexed target,
            uint256 indexed messageNonce,
            address sender,
            bytes message
        );
    }
}

/// Converts an EVM [`Address`] into left-zero-padded 32-byte `bytes32` ABI representation.
#[must_use]
pub fn address_to_b256(addr: Address) -> B256 {
    addr.into_word()
}

/// Extracts an EVM [`Address`] from a left-zero-padded `bytes32` word, failing closed if the top
/// 12 bytes are non-zero.
#[must_use]
pub fn b256_to_address_strict(word: B256) -> Option<Address> {
    const ZERO_12: [u8; 12] = [0u8; 12];
    if word.0.get(..12) != Some(ZERO_12.as_slice()) {
        return None;
    }
    Some(Address::from_word(word))
}

// ============================================================================
// Zero-allocation canonical ABI slice readers (with fallback to alloy-sol-types)
// ============================================================================

enum FastDecode<T> {
    Decoded(Option<T>),
    Fallback,
}

#[inline]
fn abi_word(data: &[u8], offset: usize) -> Option<&[u8; 32]> {
    let end = offset.checked_add(32)?;
    data.get(offset..end)?.try_into().ok()
}

#[inline]
fn abi_u256(data: &[u8], offset: usize) -> Option<U256> {
    Some(U256::from_be_bytes(*abi_word(data, offset)?))
}

#[inline]
fn abi_b256(data: &[u8], offset: usize) -> Option<B256> {
    Some(B256::from(*abi_word(data, offset)?))
}

#[inline]
fn abi_address(data: &[u8], offset: usize) -> Option<Address> {
    b256_to_address_strict(abi_b256(data, offset)?)
}

#[inline]
fn abi_u64_from_word(word: &[u8; 32]) -> Option<u64> {
    const ZERO_24: [u8; 24] = [0u8; 24];
    if word.get(..24) != Some(ZERO_24.as_slice()) {
        return None;
    }
    let tail: [u8; 8] = word.get(24..32)?.try_into().ok()?;
    Some(u64::from_be_bytes(tail))
}

#[inline]
fn abi_u64(data: &[u8], offset: usize) -> Option<u64> {
    abi_u64_from_word(abi_word(data, offset)?)
}

#[inline]
fn abi_usize(data: &[u8], offset: usize) -> Option<usize> {
    usize::try_from(abi_u64(data, offset)?).ok()
}

#[inline]
fn abi_u32_from_word(word: &[u8; 32]) -> Option<u32> {
    const ZERO_28: [u8; 28] = [0u8; 28];
    if word.get(..28) != Some(ZERO_28.as_slice()) {
        return None;
    }
    let tail: [u8; 4] = word.get(28..32)?.try_into().ok()?;
    Some(u32::from_be_bytes(tail))
}

#[inline]
fn abi_u32(data: &[u8], offset: usize) -> Option<u32> {
    abi_u32_from_word(abi_word(data, offset)?)
}

#[inline]
fn abi_u8(data: &[u8], offset: usize) -> Option<u8> {
    const ZERO_31: [u8; 31] = [0u8; 31];
    let word = abi_word(data, offset)?;
    if word.get(..31) != Some(ZERO_31.as_slice()) {
        return None;
    }
    word.get(31).copied()
}

#[inline]
fn abi_bool(data: &[u8], offset: usize) -> Option<bool> {
    match abi_u8(data, offset)? {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}

#[inline]
fn abi_bytes_slice(data: &[u8], base: usize, head_offset: usize) -> Option<&[u8]> {
    let rel = abi_usize(data, head_offset)?;
    let pos = base.checked_add(rel)?;
    let len = abi_usize(data, pos)?;
    let start = pos.checked_add(32)?;
    let end = start.checked_add(len)?;
    let padded_len = len.checked_add(31)? & !31usize;
    let padded_end = start.checked_add(padded_len)?;
    if padded_end > data.len() {
        return None;
    }
    data.get(start..end)
}

#[inline]
fn abi_static_array_bounds(
    data: &[u8],
    base: usize,
    head_offset: usize,
    elem_bytes: usize,
) -> Option<(usize, usize)> {
    let rel = abi_usize(data, head_offset)?;
    let pos = base.checked_add(rel)?;
    let len = abi_usize(data, pos)?;
    let elems_start = pos.checked_add(32)?;
    let total_bytes = len.checked_mul(elem_bytes)?;
    let end = elems_start.checked_add(total_bytes)?;
    if end > data.len() {
        return None;
    }
    Some((elems_start, len))
}

#[inline]
fn abi_u48(data: &[u8], offset: usize) -> Option<u64> {
    const ZERO_26: [u8; 26] = [0u8; 26];
    let word = abi_word(data, offset)?;
    if word.get(..26) != Some(ZERO_26.as_slice()) {
        return None;
    }
    let tail: [u8; 8] = word.get(24..32)?.try_into().ok()?;
    Some(u64::from_be_bytes(tail))
}

#[inline]
fn keccak_abi_bytes_tail(hasher: &mut alloy_primitives::Keccak256, bytes: &[u8]) {
    const ZERO_PAD: [u8; 32] = [0u8; 32];
    hasher.update(U256::from(bytes.len()).to_be_bytes::<32>());
    hasher.update(bytes);
    let rem = bytes.len() & 31;
    if rem != 0 {
        let pad = 32usize.saturating_sub(rem);
        if let Some(zeros) = ZERO_PAD.get(..pad) {
            hasher.update(zeros);
        }
    }
}

#[inline]
const fn abi_padded_len(len: usize) -> usize {
    len.saturating_add(31) & !31usize
}

#[inline]
fn push_abi_u256(out: &mut Vec<u8>, v: U256) {
    out.extend_from_slice(&v.to_be_bytes::<32>());
}

#[inline]
fn push_abi_b256(out: &mut Vec<u8>, v: B256) {
    out.extend_from_slice(v.as_slice());
}

#[inline]
fn push_abi_address(out: &mut Vec<u8>, addr: Address) {
    out.extend_from_slice(&[0u8; 12]);
    out.extend_from_slice(addr.as_slice());
}

#[inline]
fn push_abi_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&[0u8; 24]);
    out.extend_from_slice(&v.to_be_bytes());
}

#[inline]
fn push_abi_usize(out: &mut Vec<u8>, v: usize) {
    push_abi_u64(out, u64::try_from(v).unwrap_or(u64::MAX));
}

#[inline]
fn push_abi_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&[0u8; 28]);
    out.extend_from_slice(&v.to_be_bytes());
}

#[inline]
fn push_abi_zero_word(out: &mut Vec<u8>) {
    out.extend_from_slice(&[0u8; 32]);
}

#[inline]
fn push_abi_bytes_tail(out: &mut Vec<u8>, bytes: &[u8]) {
    push_abi_usize(out, bytes.len());
    out.extend_from_slice(bytes);
    let rem = bytes.len() & 31;
    if rem != 0
        && let Some(zeros) = [0u8; 32].get(..32usize.saturating_sub(rem))
    {
        out.extend_from_slice(zeros);
    }
}

fn try_decode_filled_relay_fast(
    topics: &[B256],
    data: &[u8],
) -> Result<Option<DecodedAcrossFill>, BridgeError> {
    let [sig, origin_topic, deposit_topic, _relayer_topic] = topics else {
        return Ok(None);
    };
    if *sig != raw_sol::FilledRelay::SIGNATURE_HASH {
        return Ok(None);
    }
    if abi_word(data, 0).is_none()
        || abi_word(data, 64).is_none()
        || abi_word(data, 128).is_none()
        || abi_u32(data, 160).is_none()
        || abi_u32(data, 192).is_none()
        || abi_word(data, 224).is_none()
        || abi_word(data, 256).is_none()
        || abi_word(data, 320).is_none()
        || abi_word(data, 384).is_none()
        || abi_u8(data, 448).is_none()
    {
        return Ok(None);
    }
    let Some(output_token_word) = abi_b256(data, 32) else {
        return Ok(None);
    };
    let Some(output_amount) = abi_u256(data, 96) else {
        return Ok(None);
    };
    let Some(base_recipient_word) = abi_b256(data, 288) else {
        return Ok(None);
    };
    let Some(updated_recipient_word) = abi_b256(data, 352) else {
        return Ok(None);
    };
    let Some(updated_output_amount) = abi_u256(data, 416) else {
        return Ok(None);
    };
    let origin_chain_id =
        abi_u64_from_word(&origin_topic.0).ok_or_else(|| BridgeError::AbiDecode {
            protocol: BridgeProtocol::AcrossV3,
            detail: "originChainId exceeds u64".into(),
        })?;
    let output_token =
        b256_to_address_strict(output_token_word).ok_or_else(|| BridgeError::AbiDecode {
            protocol: BridgeProtocol::AcrossV3,
            detail: "FilledRelay outputToken is not a valid 20-byte EVM address".into(),
        })?;
    let raw_recipient = if updated_recipient_word.is_zero() {
        base_recipient_word
    } else {
        updated_recipient_word
    };
    let recipient =
        b256_to_address_strict(raw_recipient).ok_or_else(|| BridgeError::AbiDecode {
            protocol: BridgeProtocol::AcrossV3,
            detail: "FilledRelay recipient is not a valid 20-byte EVM address".into(),
        })?;
    let delivered_amount = if updated_output_amount.is_zero() {
        output_amount
    } else {
        updated_output_amount
    };
    Ok(Some(DecodedAcrossFill {
        origin_chain_id,
        deposit_id: U256::from_be_bytes(deposit_topic.0),
        output_token,
        recipient,
        delivered_amount,
    }))
}

fn try_decode_filled_v3_relay_fast(topics: &[B256], data: &[u8]) -> Option<DecodedAcrossFill> {
    let [sig, origin_topic, deposit_topic, _relayer_topic] = topics else {
        return None;
    };
    if *sig != raw_sol::FilledV3Relay::SIGNATURE_HASH {
        return None;
    }
    let origin_chain_id = abi_u64_from_word(&origin_topic.0)?;
    let deposit_id = abi_u32_from_word(&deposit_topic.0)?;
    // Validate static head words + dynamic field bounds without copying `message` or `updatedMessage`.
    let _input_token = abi_address(data, 0)?;
    let output_token = abi_address(data, 32)?;
    let _input_amount = abi_word(data, 64)?;
    let output_amount = abi_u256(data, 96)?;
    let _repayment_chain_id = abi_word(data, 128)?;
    let _fill_deadline = abi_u32(data, 160)?;
    let _exclusivity_deadline = abi_u32(data, 192)?;
    let _exclusive_relayer = abi_address(data, 224)?;
    let _depositor = abi_address(data, 256)?;
    let base_recipient = abi_address(data, 288)?;
    let _message = abi_bytes_slice(data, 0, 320)?;

    let info_base = abi_usize(data, 352)?;
    let updated_recipient = abi_address(data, info_base)?;
    let _updated_message = abi_bytes_slice(data, info_base, info_base.checked_add(32)?)?;
    let updated_output_amount = abi_u256(data, info_base.checked_add(64)?)?;
    let _fill_type = abi_u8(data, info_base.checked_add(96)?)?;

    let recipient = if updated_recipient.is_zero() {
        base_recipient
    } else {
        updated_recipient
    };
    let delivered_amount = if updated_output_amount.is_zero() {
        output_amount
    } else {
        updated_output_amount
    };
    Some(DecodedAcrossFill {
        origin_chain_id,
        deposit_id: U256::from(deposit_id),
        output_token,
        recipient,
        delivered_amount,
    })
}

fn try_decode_executed_relayer_refund_fast(
    topics: &[B256],
    data: &[u8],
    expected_token: Address,
    expected_refund_recipient: Address,
) -> FastDecode<U256> {
    let [sig, _chain_id, _root_bundle_id, _leaf_id] = topics else {
        return FastDecode::Fallback;
    };
    if *sig != raw_sol::ExecutedRelayerRefundRoot::SIGNATURE_HASH {
        return FastDecode::Fallback;
    }
    let Some(_) = abi_word(data, 0) else {
        return FastDecode::Fallback;
    };
    let Some((amts_start, amts_len)) = abi_static_array_bounds(data, 0, 32, 32) else {
        return FastDecode::Fallback;
    };
    let Some(l2_token_address) = abi_address(data, 64) else {
        return FastDecode::Fallback;
    };
    let Some((addrs_start, addrs_len)) = abi_static_array_bounds(data, 0, 96, 32) else {
        return FastDecode::Fallback;
    };
    let Some(deferred_refunds) = abi_bool(data, 128) else {
        return FastDecode::Fallback;
    };
    if abi_address(data, 160).is_none() {
        return FastDecode::Fallback;
    }

    if deferred_refunds || l2_token_address != expected_token {
        return FastDecode::Decoded(None);
    }
    let expected_word = address_to_b256(expected_refund_recipient).0;
    let count = addrs_len.min(amts_len);
    for idx in 0..count {
        let Some(byte_off) = idx.checked_mul(32) else {
            return FastDecode::Fallback;
        };
        let Some(addr_off) = addrs_start.checked_add(byte_off) else {
            return FastDecode::Fallback;
        };
        let Some(addr_word) = abi_word(data, addr_off) else {
            return FastDecode::Fallback;
        };
        if *addr_word == expected_word {
            let Some(amt_off) = amts_start.checked_add(byte_off) else {
                return FastDecode::Fallback;
            };
            let Some(amt) = abi_u256(data, amt_off) else {
                return FastDecode::Fallback;
            };
            return FastDecode::Decoded(Some(amt));
        }
        // Check address word is canonical; if non-canonical, fall back to alloy-sol-types.
        if addr_word.get(..12) != Some([0u8; 12].as_slice()) {
            return FastDecode::Fallback;
        }
    }
    FastDecode::Decoded(None)
}

/// Encodes ERC-20 `approve(spender, amount)`.
#[must_use]
pub fn encode_erc20_approve(spender: Address, amount: U256) -> Bytes {
    let mut out = Vec::with_capacity(68);
    out.extend_from_slice(&raw_sol::approveCall::SELECTOR);
    push_abi_address(&mut out, spender);
    push_abi_u256(&mut out, amount);
    Bytes::from(out)
}

/// Encodes ERC-20 `transfer(to, amount)`.
#[must_use]
pub fn encode_erc20_transfer(to: Address, amount: U256) -> Bytes {
    let mut out = Vec::with_capacity(68);
    out.extend_from_slice(&raw_sol::transferCall::SELECTOR);
    push_abi_address(&mut out, to);
    push_abi_u256(&mut out, amount);
    Bytes::from(out)
}

/// Encodes ERC-20 `transferFrom(from, to, amount)`.
#[must_use]
pub fn encode_erc20_transfer_from(from: Address, to: Address, amount: U256) -> Bytes {
    let mut out = Vec::with_capacity(100);
    out.extend_from_slice(&raw_sol::transferFromCall::SELECTOR);
    push_abi_address(&mut out, from);
    push_abi_address(&mut out, to);
    push_abi_u256(&mut out, amount);
    Bytes::from(out)
}

/// Encodes ERC-20 `balanceOf(account)`.
#[must_use]
pub fn encode_erc20_balance_of(account: Address) -> Bytes {
    let mut out = Vec::with_capacity(36);
    out.extend_from_slice(&raw_sol::balanceOfCall::SELECTOR);
    push_abi_address(&mut out, account);
    Bytes::from(out)
}

#[inline]
fn ensure_event_topic0(
    topics: &[B256],
    expected: B256,
    protocol: BridgeProtocol,
    missing_detail: &'static str,
    mismatch_detail: &'static str,
) -> Result<(), BridgeError> {
    match topics.first() {
        Some(sig) if *sig == expected => Ok(()),
        Some(_) => Err(BridgeError::AbiDecode {
            protocol,
            detail: mismatch_detail.into(),
        }),
        None => Err(BridgeError::AbiDecode {
            protocol,
            detail: missing_detail.into(),
        }),
    }
}

/// Decodes an ABI-encoded `uint256` return value.
///
/// # Errors
///
/// Returns [`BridgeError::AbiDecode`] if `raw` is not a valid 32-byte `uint256`.
pub fn decode_u256_return(protocol: BridgeProtocol, raw: &[u8]) -> Result<U256, BridgeError> {
    if let Ok(word) = <&[u8; 32]>::try_from(raw) {
        return Ok(U256::from_be_bytes(*word));
    }
    U256::abi_decode(raw).map_err(|e| BridgeError::AbiDecode {
        protocol,
        detail: e.to_string().into(),
    })
}

/// Decodes an ABI-encoded `bool` return value.
///
/// # Errors
///
/// Returns [`BridgeError::AbiDecode`] if `raw` is not a valid ABI `bool`.
pub fn decode_bool_return(protocol: BridgeProtocol, raw: &[u8]) -> Result<bool, BridgeError> {
    if raw.len() == 32
        && let Some(val) = abi_bool(raw, 0)
    {
        return Ok(val);
    }
    bool::abi_decode(raw).map_err(|e| BridgeError::AbiDecode {
        protocol,
        detail: e.to_string().into(),
    })
}

// ============================================================================
// Across v3 Calldata & Events
// ============================================================================

/// Parameters for encoding `AcrossV3SpokePool.depositV3(...)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcrossV3DepositParams {
    /// Depositor address on source chain.
    pub depositor: Address,
    /// Recipient address on destination chain.
    pub recipient: Address,
    /// Input token address on source chain (WETH for native deposits).
    pub input_token: Address,
    /// Output token address on destination chain (`Address::ZERO` for automatic mapping).
    pub output_token: Address,
    /// Input amount in smallest units.
    pub input_amount: U256,
    /// Minimum output amount enforced onchain by relayers.
    pub output_amount: U256,
    /// Destination EVM chain ID.
    pub destination_chain_id: u64,
    /// Exclusive relayer address (`Address::ZERO` for open competition).
    pub exclusive_relayer: Address,
    /// Quote timestamp (Unix seconds).
    pub quote_timestamp: u32,
    /// Hard fill deadline (Unix seconds).
    pub fill_deadline: u32,
    /// Exclusivity window parameter.
    pub exclusivity_parameter: u32,
    /// Optional destination call message (empty for standard token bridge).
    pub message: Bytes,
}

/// Encodes `AcrossV3SpokePool.depositV3(...)`.
#[must_use]
pub fn encode_across_deposit_v3(p: &AcrossV3DepositParams) -> Bytes {
    let total = 4usize
        .saturating_add(384)
        .saturating_add(32)
        .saturating_add(abi_padded_len(p.message.len()));
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&raw_sol::depositV3Call::SELECTOR);
    push_abi_address(&mut out, p.depositor);
    push_abi_address(&mut out, p.recipient);
    push_abi_address(&mut out, p.input_token);
    push_abi_address(&mut out, p.output_token);
    push_abi_u256(&mut out, p.input_amount);
    push_abi_u256(&mut out, p.output_amount);
    push_abi_u64(&mut out, p.destination_chain_id);
    push_abi_address(&mut out, p.exclusive_relayer);
    push_abi_u32(&mut out, p.quote_timestamp);
    push_abi_u32(&mut out, p.fill_deadline);
    push_abi_u32(&mut out, p.exclusivity_parameter);
    push_abi_usize(&mut out, 384);
    push_abi_bytes_tail(&mut out, p.message.as_ref());
    Bytes::from(out)
}

/// Decoded Across v3 fill event (unifying `FilledV3Relay` and `FilledRelay`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedAcrossFill {
    /// Origin chain ID.
    pub origin_chain_id: u64,
    /// Origin deposit ID.
    pub deposit_id: U256,
    /// Delivered output token address on destination chain.
    pub output_token: Address,
    /// Effective delivered recipient address on destination chain.
    pub recipient: Address,
    /// Effective delivered output amount (`updatedOutputAmount` if non-zero, else `outputAmount`).
    pub delivered_amount: U256,
}

/// Returns the canonical topic0 hashes for Across `FilledV3Relay` and `FilledRelay`.
#[must_use]
pub const fn across_fill_event_topics() -> [B256; 2] {
    [
        raw_sol::FilledV3Relay::SIGNATURE_HASH,
        raw_sol::FilledRelay::SIGNATURE_HASH,
    ]
}

/// Returns the canonical topic0 hashes for Across source refund events (`ExecutedRelayerRefundRoot`
/// and `ClaimedRelayerRefund`).
#[must_use]
pub const fn across_refund_event_topics() -> [B256; 2] {
    [
        raw_sol::ExecutedRelayerRefundRoot::SIGNATURE_HASH,
        raw_sol::ClaimedRelayerRefund::SIGNATURE_HASH,
    ]
}

/// Returns the canonical topic0 hash for Across v3 `ClaimedRelayerRefund`.
#[must_use]
pub(crate) const fn across_claimed_relayer_refund_topic() -> B256 {
    raw_sol::ClaimedRelayerRefund::SIGNATURE_HASH
}

/// Returns the canonical topic0 hash for Across v3 `ExecutedRelayerRefundRoot`.
#[must_use]
pub(crate) const fn across_executed_relayer_refund_root_topic() -> B256 {
    raw_sol::ExecutedRelayerRefundRoot::SIGNATURE_HASH
}

/// Decodes either `FilledV3Relay` or `FilledRelay` from an RPC log.
///
/// # Errors
///
/// Returns [`BridgeError::AbiDecode`] if the log does not match either Across fill event or
/// contains non-EVM 32-byte addresses.
pub fn decode_across_fill_log(
    topics: &[B256],
    data: &[u8],
) -> Result<DecodedAcrossFill, BridgeError> {
    let sig_topic = topics
        .first()
        .copied()
        .ok_or_else(|| BridgeError::AbiDecode {
            protocol: BridgeProtocol::AcrossV3,
            detail: "Across fill log missing topic0".into(),
        })?;
    if sig_topic == raw_sol::FilledV3Relay::SIGNATURE_HASH {
        if let Some(decoded) = try_decode_filled_v3_relay_fast(topics, data) {
            return Ok(decoded);
        }
        let ev =
            raw_sol::FilledV3Relay::decode_raw_log(topics.iter().copied(), data).map_err(|e| {
                BridgeError::AbiDecode {
                    protocol: BridgeProtocol::AcrossV3,
                    detail: e.to_string().into(),
                }
            })?;
        let origin_chain_id =
            u64::try_from(ev.originChainId).map_err(|_| BridgeError::AbiDecode {
                protocol: BridgeProtocol::AcrossV3,
                detail: "originChainId exceeds u64".into(),
            })?;
        let recipient = if ev.relayExecutionInfo.updatedRecipient.is_zero() {
            ev.recipient
        } else {
            ev.relayExecutionInfo.updatedRecipient
        };
        let delivered_amount = if ev.relayExecutionInfo.updatedOutputAmount.is_zero() {
            ev.outputAmount
        } else {
            ev.relayExecutionInfo.updatedOutputAmount
        };
        return Ok(DecodedAcrossFill {
            origin_chain_id,
            deposit_id: U256::from(ev.depositId),
            output_token: ev.outputToken,
            recipient,
            delivered_amount,
        });
    }
    if sig_topic == raw_sol::FilledRelay::SIGNATURE_HASH {
        if let Some(decoded) = try_decode_filled_relay_fast(topics, data)? {
            return Ok(decoded);
        }
        let ev =
            raw_sol::FilledRelay::decode_raw_log(topics.iter().copied(), data).map_err(|e| {
                BridgeError::AbiDecode {
                    protocol: BridgeProtocol::AcrossV3,
                    detail: e.to_string().into(),
                }
            })?;
        let origin_chain_id =
            u64::try_from(ev.originChainId).map_err(|_| BridgeError::AbiDecode {
                protocol: BridgeProtocol::AcrossV3,
                detail: "originChainId exceeds u64".into(),
            })?;
        let output_token =
            b256_to_address_strict(ev.outputToken).ok_or_else(|| BridgeError::AbiDecode {
                protocol: BridgeProtocol::AcrossV3,
                detail: "FilledRelay outputToken is not a valid 20-byte EVM address".into(),
            })?;
        let raw_recipient = if ev.relayExecutionInfo.updatedRecipient.is_zero() {
            ev.recipient
        } else {
            ev.relayExecutionInfo.updatedRecipient
        };
        let recipient =
            b256_to_address_strict(raw_recipient).ok_or_else(|| BridgeError::AbiDecode {
                protocol: BridgeProtocol::AcrossV3,
                detail: "FilledRelay recipient is not a valid 20-byte EVM address".into(),
            })?;
        let delivered_amount = if ev.relayExecutionInfo.updatedOutputAmount.is_zero() {
            ev.outputAmount
        } else {
            ev.relayExecutionInfo.updatedOutputAmount
        };
        return Ok(DecodedAcrossFill {
            origin_chain_id,
            deposit_id: ev.depositId,
            output_token,
            recipient,
            delivered_amount,
        });
    }
    Err(BridgeError::AbiDecode {
        protocol: BridgeProtocol::AcrossV3,
        detail: "unexpected topic0 for Across fill event".into(),
    })
}

/// Decodes Across source refund amount credited to `expected_refund_recipient` for
/// `expected_token` from `ExecutedRelayerRefundRoot` or `ClaimedRelayerRefund`.
///
/// # Errors
///
/// Returns [`BridgeError::AbiDecode`] if log decoding fails.
pub fn decode_across_refund_for_recipient(
    topics: &[B256],
    data: &[u8],
    expected_token: Address,
    expected_refund_recipient: Address,
) -> Result<Option<U256>, BridgeError> {
    let sig_topic = topics
        .first()
        .copied()
        .ok_or_else(|| BridgeError::AbiDecode {
            protocol: BridgeProtocol::AcrossV3,
            detail: "Across refund log missing topic0".into(),
        })?;
    if sig_topic == raw_sol::ClaimedRelayerRefund::SIGNATURE_HASH {
        if let [_, l2_token_topic, refund_addr_topic, caller_topic] = topics
            && b256_to_address_strict(*caller_topic).is_some()
            && let Some(amount) = abi_u256(data, 0)
        {
            if *l2_token_topic == address_to_b256(expected_token)
                && *refund_addr_topic == address_to_b256(expected_refund_recipient)
            {
                return Ok(Some(amount));
            }
            return Ok(None);
        }
        let ev = raw_sol::ClaimedRelayerRefund::decode_raw_log(topics.iter().copied(), data)
            .map_err(|e| BridgeError::AbiDecode {
                protocol: BridgeProtocol::AcrossV3,
                detail: e.to_string().into(),
            })?;
        if ev.l2TokenAddress == address_to_b256(expected_token)
            && ev.refundAddress == address_to_b256(expected_refund_recipient)
        {
            return Ok(Some(ev.amount));
        }
        return Ok(None);
    }
    if sig_topic == raw_sol::ExecutedRelayerRefundRoot::SIGNATURE_HASH {
        if let FastDecode::Decoded(found) = try_decode_executed_relayer_refund_fast(
            topics,
            data,
            expected_token,
            expected_refund_recipient,
        ) {
            return Ok(found);
        }
        let ev = raw_sol::ExecutedRelayerRefundRoot::decode_raw_log(topics.iter().copied(), data)
            .map_err(|e| BridgeError::AbiDecode {
            protocol: BridgeProtocol::AcrossV3,
            detail: e.to_string().into(),
        })?;
        // Deferred refunds have NOT yet transferred funds to `refundAddresses`; they require a
        // subsequent `ClaimedRelayerRefund` claim before funds are actually credited!
        if ev.deferredRefunds || ev.l2TokenAddress != expected_token {
            return Ok(None);
        }
        for (&addr, &amt) in ev.refundAddresses.iter().zip(ev.refundAmounts.iter()) {
            if addr == expected_refund_recipient {
                return Ok(Some(amt));
            }
        }
        return Ok(None);
    }
    Ok(None)
}

// ============================================================================
// Circle CCTP v2 Calldata, Storage Probes & Events
// ============================================================================

/// Parameters for `CCTPV2TokenMessenger.depositForBurn(...)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CctpV2BurnParams {
    /// USDC burn amount in smallest units (6 decimals).
    pub amount: U256,
    /// Circle CCTP destination domain ID (ETH=0, OP=2, Arb=3, Base=6).
    pub destination_domain: u32,
    /// Destination mint recipient EVM address.
    pub mint_recipient: Address,
    /// Source-chain native USDC token address.
    pub burn_token: Address,
    /// Optional destination caller restriction (`Address::ZERO` = any relayer).
    pub destination_caller: Address,
    /// Maximum Circle fast-transfer fee in USDC smallest units.
    pub max_fee: U256,
    /// Finality threshold (`1000` = Fast Transfer, `2000` = Standard Finalized).
    pub min_finality_threshold: u32,
}

/// Encodes `CCTPV2TokenMessenger.depositForBurn(...)`.
#[must_use]
pub fn encode_cctp_v2_deposit_for_burn(p: &CctpV2BurnParams) -> Bytes {
    let mut out = Vec::with_capacity(228);
    out.extend_from_slice(&raw_sol::depositForBurnCall::SELECTOR);
    push_abi_u256(&mut out, p.amount);
    push_abi_u32(&mut out, p.destination_domain);
    push_abi_address(&mut out, p.mint_recipient);
    push_abi_address(&mut out, p.burn_token);
    push_abi_address(&mut out, p.destination_caller);
    push_abi_u256(&mut out, p.max_fee);
    push_abi_u32(&mut out, p.min_finality_threshold);
    Bytes::from(out)
}

/// Pure calldata encoder for `CCTPV2MessageTransmitter.receiveMessage(message, attestation)`
/// (used ONLY in explicit opt-in self-relay mode; makes ZERO outbound HTTP calls).
#[expect(
    clippy::needless_pass_by_value,
    reason = "preserves public by-value API while encoding directly in one allocation"
)]
#[must_use]
pub fn encode_cctp_v2_receive_message(message: Bytes, attestation: Bytes) -> Bytes {
    let msg_padded = abi_padded_len(message.len());
    let att_padded = abi_padded_len(attestation.len());
    let off_att = 64usize.saturating_add(32).saturating_add(msg_padded);
    let total = 4usize
        .saturating_add(off_att)
        .saturating_add(32)
        .saturating_add(att_padded);
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&raw_sol::receiveMessageCall::SELECTOR);
    push_abi_usize(&mut out, 64);
    push_abi_usize(&mut out, off_att);
    push_abi_bytes_tail(&mut out, message.as_ref());
    push_abi_bytes_tail(&mut out, attestation.as_ref());
    Bytes::from(out)
}

/// Encodes `CCTPV2MessageTransmitter.usedNonces(sourceAndNonce)` view probe.
#[must_use]
pub fn encode_cctp_v2_used_nonces(source_and_nonce: B256) -> Bytes {
    let mut out = Vec::with_capacity(36);
    out.extend_from_slice(&raw_sol::usedNoncesCall::SELECTOR);
    push_abi_b256(&mut out, source_and_nonce);
    Bytes::from(out)
}

/// Canonical topic0 hash of CCTP v2 `MessageReceived`.
#[must_use]
pub const fn cctp_message_received_topic() -> B256 {
    raw_sol::MessageReceived::SIGNATURE_HASH
}

/// Canonical topic0 hash of CCTP v2 `MintAndWithdraw`.
#[must_use]
pub const fn cctp_mint_and_withdraw_topic() -> B256 {
    raw_sol::MintAndWithdraw::SIGNATURE_HASH
}

/// Minimum byte length (`228`) of a Circle CCTP v2 `BurnMessageV2` body without `hookData`.
///
/// Layout: `version(4) | burnToken(32) | mintRecipient(32) | amount(32) | messageSender(32) |
/// maxFee(32) | feeExecuted(32) | expirationBlock(32)`.
pub const CCTP_V2_BURN_MESSAGE_MIN_LEN: usize = 228;
const CCTP_V2_BURN_IMMUTABLE_PREFIX_END: usize = 164;

/// Computes the canonical digest over the immutable fields of a Circle CCTP v2 `BurnMessageV2`.
///
/// Covers `version`, `burnToken`, `mintRecipient`, `amount`, `messageSender`, `maxFee`, and
/// optional trailing `hookData`, explicitly excluding the attestation-mutable `feeExecuted`
/// (`[164..196]`) and `expirationBlock` (`[196..228]`) fields populated off-chain by Circle Iris.
///
/// Returns `None` if `body.len() < CCTP_V2_BURN_MESSAGE_MIN_LEN` (`228` bytes).
#[must_use]
pub fn hash_cctp_v2_immutable_burn_body(body: &[u8]) -> Option<B256> {
    let prefix = body.get(..CCTP_V2_BURN_IMMUTABLE_PREFIX_END)?;
    let hook_data = body.get(CCTP_V2_BURN_MESSAGE_MIN_LEN..)?;
    let mut w = hpm_domain::CanonicalWriter::new("hpm.dev/v1/cctp-v2-immutable-burn-body");
    w.write_bytes(prefix).write_bytes(hook_data);
    Some(w.finalize())
}

/// Computes the legacy pre-upgrade Keccak-256 digest of a Circle CCTP v2 `BurnMessageV2` body.
///
/// Zeroes the attestation-mutable `feeExecuted` (`[164..196]`) and `expirationBlock` (`[196..228]`)
/// fields so the digest matches `keccak256(source_message_body)` byte-for-byte even after Circle
/// Iris populates those fields on destination `MessageReceived`.
#[must_use]
pub fn hash_cctp_v2_legacy_source_burn_body(body: &[u8]) -> Option<B256> {
    let prefix = body.get(..CCTP_V2_BURN_IMMUTABLE_PREFIX_END)?;
    let hook_data = body.get(CCTP_V2_BURN_MESSAGE_MIN_LEN..)?;
    let mut hasher = alloy_primitives::Keccak256::new();
    hasher.update(prefix);
    hasher.update([0u8; 64]);
    hasher.update(hook_data);
    Some(hasher.finalize())
}

fn decode_cctp_v2_burn_mint_recipient(body: &[u8]) -> Option<Address> {
    if body.len() < CCTP_V2_BURN_MESSAGE_MIN_LEN {
        return None;
    }
    let word = B256::from_slice(body.get(36..68)?);
    b256_to_address_strict(word)
}

fn decode_cctp_v2_burn_amount(body: &[u8]) -> Option<U256> {
    if body.len() < CCTP_V2_BURN_MESSAGE_MIN_LEN {
        return None;
    }
    let bytes: [u8; 32] = body.get(68..100)?.try_into().ok()?;
    Some(U256::from_be_bytes(bytes))
}

/// Decoded CCTP v2 `MessageReceived` event fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedCctpMessageReceived {
    /// Source Circle CCTP domain ID.
    pub source_domain: u32,
    /// Canonical CCTP v2 32-byte nonce (populated off-chain by Circle Iris).
    pub nonce: B256,
    /// Executed finality threshold (`1000` fast / `2000` standard).
    pub finality_threshold_executed: u32,
    /// Raw Keccak-256 digest of `ev.messageBody`.
    pub message_body_hash: B256,
    /// Legacy pre-upgrade Keccak-256 digest of `ev.messageBody` with Iris-populated `feeExecuted`
    /// and `expirationBlock` zeroed (matching pre-upgrade `keccak256(src_body)` in-flight sagas).
    pub legacy_source_burn_body_hash: Option<B256>,
    /// Immutable `BurnMessageV2` body digest excluding Iris-populated `feeExecuted` and
    /// `expirationBlock`, or `None` if `ev.messageBody` is shorter than 228 bytes.
    pub immutable_burn_body_hash: Option<B256>,
    /// Strict 20-byte `mintRecipient` decoded from `BurnMessageV2[36..68]`, if present.
    pub burn_mint_recipient: Option<Address>,
}

/// Computes the canonical deterministic correlation digest for live Circle CCTP v2 burns whose
/// source `MessageSent` carries `EMPTY_NONCE = bytes32(0)` before Circle Iris assigns a nonce.
///
/// `immutable_burn_body_hash` MUST come from [`hash_cctp_v2_immutable_burn_body`] so Iris-populated
/// `feeExecuted` and `expirationBlock` attestation fields never break source-to-destination linking.
#[must_use]
pub fn compute_cctp_v2_body_correlation(
    source_domain: u32,
    destination_domain: u32,
    immutable_burn_body_hash: B256,
) -> B256 {
    let mut w = hpm_domain::CanonicalWriter::new("hpm.dev/v1/cctp-v2-body-correlation");
    w.write_u32(source_domain)
        .write_u32(destination_domain)
        .write_b256(immutable_burn_body_hash);
    w.finalize()
}

/// Zero-hash decoded CCTP v2 `MessageReceived` header + raw `messageBody` payload.
pub(crate) struct DecodedCctpMessageReceivedRaw<'a> {
    pub(crate) source_domain: u32,
    pub(crate) nonce: B256,
    pub(crate) finality_threshold_executed: u32,
    pub(crate) body: std::borrow::Cow<'a, [u8]>,
}

/// Decodes CCTP v2 `MessageReceived` log with identical ABI validation to
/// [`decode_cctp_message_received`] without eagerly hashing `messageBody`.
pub(crate) fn decode_cctp_message_received_raw<'a>(
    topics: &[B256],
    data: &'a [u8],
) -> Result<DecodedCctpMessageReceivedRaw<'a>, BridgeError> {
    ensure_event_topic0(
        topics,
        raw_sol::MessageReceived::SIGNATURE_HASH,
        BridgeProtocol::CctpV2,
        "CCTP MessageReceived log missing topic0",
        "unexpected CCTP MessageReceived topic0",
    )?;
    if let [_, _caller, nonce, finality_topic] = topics
        && let Some(source_domain) = abi_u32(data, 0)
        && let Some(_sender) = abi_word(data, 32)
        && let Some(finality_threshold_executed) = abi_u32_from_word(&finality_topic.0)
        && let Some(body) = abi_bytes_slice(data, 0, 64)
    {
        return Ok(DecodedCctpMessageReceivedRaw {
            source_domain,
            nonce: *nonce,
            finality_threshold_executed,
            body: std::borrow::Cow::Borrowed(body),
        });
    }
    let ev =
        raw_sol::MessageReceived::decode_raw_log(topics.iter().copied(), data).map_err(|e| {
            BridgeError::AbiDecode {
                protocol: BridgeProtocol::CctpV2,
                detail: e.to_string().into(),
            }
        })?;
    Ok(DecodedCctpMessageReceivedRaw {
        source_domain: ev.sourceDomain,
        nonce: ev.nonce,
        finality_threshold_executed: ev.finalityThresholdExecuted,
        body: std::borrow::Cow::Owned(ev.messageBody.into()),
    })
}

/// Evaluates whether a decoded CCTP v2 `MessageReceived` `body` matches `expected_nonce` under
/// either canonical immutable BLAKE3 correlation or legacy Keccak-256 fallback correlation,
/// computing Keccak-256 hashes lazily only when the immutable check does not match.
#[must_use]
pub(crate) fn cctp_message_received_body_matches_correlation(
    source_domain: u32,
    expected_dst_domain: u32,
    expected_recipient: Address,
    expected_nonce: B256,
    body: &[u8],
) -> bool {
    const ZERO_64: [u8; 64] = [0u8; 64];
    let burn_mint_recipient = decode_cctp_v2_burn_mint_recipient(body);
    if burn_mint_recipient == Some(expected_recipient)
        && hash_cctp_v2_immutable_burn_body(body).is_some_and(|body_hash| {
            compute_cctp_v2_body_correlation(source_domain, expected_dst_domain, body_hash)
                == expected_nonce
        })
    {
        return true;
    }
    if burn_mint_recipient.is_some_and(|rcpt| rcpt != expected_recipient) {
        return false;
    }
    let message_body_hash = alloy_primitives::keccak256(body);
    if !message_body_hash.is_zero()
        && compute_cctp_v2_body_correlation(source_domain, expected_dst_domain, message_body_hash)
            == expected_nonce
    {
        return true;
    }
    if body.len() >= CCTP_V2_BURN_MESSAGE_MIN_LEN
        && body.get(CCTP_V2_BURN_IMMUTABLE_PREFIX_END..CCTP_V2_BURN_MESSAGE_MIN_LEN)
            != Some(ZERO_64.as_slice())
        && let Some(legacy_hash) = hash_cctp_v2_legacy_source_burn_body(body)
    {
        return compute_cctp_v2_body_correlation(source_domain, expected_dst_domain, legacy_hash)
            == expected_nonce;
    }
    false
}

/// Decodes CCTP v2 `MessageReceived` log.
///
/// # Errors
///
/// Returns [`BridgeError::AbiDecode`] on decode failure.
pub fn decode_cctp_message_received(
    topics: &[B256],
    data: &[u8],
) -> Result<DecodedCctpMessageReceived, BridgeError> {
    let raw = decode_cctp_message_received_raw(topics, data)?;
    Ok(build_decoded_cctp_message_received(
        raw.source_domain,
        raw.nonce,
        raw.finality_threshold_executed,
        raw.body.as_ref(),
    ))
}

fn build_decoded_cctp_message_received(
    source_domain: u32,
    nonce: B256,
    finality_threshold_executed: u32,
    body: &[u8],
) -> DecodedCctpMessageReceived {
    const ZERO_64: [u8; 64] = [0u8; 64];
    let message_body_hash = alloy_primitives::keccak256(body);
    let legacy_source_burn_body_hash = if body.len() >= CCTP_V2_BURN_MESSAGE_MIN_LEN {
        if body.get(CCTP_V2_BURN_IMMUTABLE_PREFIX_END..CCTP_V2_BURN_MESSAGE_MIN_LEN)
            == Some(ZERO_64.as_slice())
        {
            Some(message_body_hash)
        } else {
            hash_cctp_v2_legacy_source_burn_body(body)
        }
    } else {
        None
    };
    DecodedCctpMessageReceived {
        source_domain,
        nonce,
        finality_threshold_executed,
        message_body_hash,
        legacy_source_burn_body_hash,
        immutable_burn_body_hash: hash_cctp_v2_immutable_burn_body(body),
        burn_mint_recipient: decode_cctp_v2_burn_mint_recipient(body),
    }
}

/// Decoded CCTP v2 `MintAndWithdraw` event fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedCctpMintAndWithdraw {
    /// Destination USDC mint recipient.
    pub mint_recipient: Address,
    /// Net minted USDC amount credited to `mint_recipient`.
    pub amount: U256,
    /// Destination USDC token address.
    pub mint_token: Address,
    /// Fast-burn protocol fee collected by Circle.
    pub fee_collected: U256,
}

/// Decodes CCTP v2 `MintAndWithdraw` log.
///
/// # Errors
///
/// Returns [`BridgeError::AbiDecode`] on decode failure.
pub fn decode_cctp_mint_and_withdraw(
    topics: &[B256],
    data: &[u8],
) -> Result<DecodedCctpMintAndWithdraw, BridgeError> {
    ensure_event_topic0(
        topics,
        raw_sol::MintAndWithdraw::SIGNATURE_HASH,
        BridgeProtocol::CctpV2,
        "CCTP MintAndWithdraw log missing topic0",
        "unexpected CCTP MintAndWithdraw topic0",
    )?;
    if let [_, recip_topic, token_topic] = topics
        && let Some(mint_recipient) = b256_to_address_strict(*recip_topic)
        && let Some(mint_token) = b256_to_address_strict(*token_topic)
        && let Some(amount) = abi_u256(data, 0)
        && let Some(fee_collected) = abi_u256(data, 32)
    {
        return Ok(DecodedCctpMintAndWithdraw {
            mint_recipient,
            amount,
            mint_token,
            fee_collected,
        });
    }
    let ev =
        raw_sol::MintAndWithdraw::decode_raw_log(topics.iter().copied(), data).map_err(|e| {
            BridgeError::AbiDecode {
                protocol: BridgeProtocol::CctpV2,
                detail: e.to_string().into(),
            }
        })?;
    Ok(DecodedCctpMintAndWithdraw {
        mint_recipient: ev.mintRecipient,
        amount: ev.amount,
        mint_token: ev.mintToken,
        fee_collected: ev.feeCollected,
    })
}

// ============================================================================
// Stargate v2 Calldata, Quoting & Events
// ============================================================================

/// Parameters for `StargateV2Pool.send(...)` and `quoteSend(...)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StargateV2SendParams {
    /// `LayerZero` v2 destination Endpoint ID (`dstEid`).
    pub dst_eid: u32,
    /// Destination recipient address.
    pub recipient: Address,
    /// Local-decimal input amount.
    pub amount_ld: U256,
    /// Minimum delivered local-decimal amount.
    pub min_amount_ld: U256,
    /// Optional `LayerZero` `extraOptions` bytes.
    pub extra_options: Bytes,
    /// Optional `LayerZero` `composeMsg` bytes.
    pub compose_msg: Bytes,
    /// Stargate command bytes (`""` for Taxi fast mode, `0x01` for Bus batched mode).
    pub oft_cmd: Bytes,
    /// Native `LayerZero` messaging fee in wei.
    pub native_fee_wei: U256,
    /// Refund address for excess native gas fee on source chain.
    pub refund_address: Address,
}

const fn stargate_send_param_encoded_len(p: &StargateV2SendParams) -> usize {
    224usize
        .saturating_add(32)
        .saturating_add(abi_padded_len(p.extra_options.len()))
        .saturating_add(32)
        .saturating_add(abi_padded_len(p.compose_msg.len()))
        .saturating_add(32)
        .saturating_add(abi_padded_len(p.oft_cmd.len()))
}

fn push_stargate_send_param(out: &mut Vec<u8>, p: &StargateV2SendParams) {
    let off_extra = 224usize;
    let off_compose = off_extra
        .saturating_add(32)
        .saturating_add(abi_padded_len(p.extra_options.len()));
    let off_oft = off_compose
        .saturating_add(32)
        .saturating_add(abi_padded_len(p.compose_msg.len()));
    push_abi_u32(out, p.dst_eid);
    push_abi_address(out, p.recipient);
    push_abi_u256(out, p.amount_ld);
    push_abi_u256(out, p.min_amount_ld);
    push_abi_usize(out, off_extra);
    push_abi_usize(out, off_compose);
    push_abi_usize(out, off_oft);
    push_abi_bytes_tail(out, p.extra_options.as_ref());
    push_abi_bytes_tail(out, p.compose_msg.as_ref());
    push_abi_bytes_tail(out, p.oft_cmd.as_ref());
}

/// Encodes `StargateV2Pool.send(SendParam, MessagingFee, refundAddress)`.
#[must_use]
pub fn encode_stargate_v2_send(p: &StargateV2SendParams) -> Bytes {
    let total = 4usize
        .saturating_add(128)
        .saturating_add(stargate_send_param_encoded_len(p));
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&raw_sol::sendCall::SELECTOR);
    push_abi_usize(&mut out, 128);
    push_abi_u256(&mut out, p.native_fee_wei);
    push_abi_u256(&mut out, U256::ZERO);
    push_abi_address(&mut out, p.refund_address);
    push_stargate_send_param(&mut out, p);
    Bytes::from(out)
}

/// Encodes `StargateV2Pool.quoteSend(SendParam, false)` for pure-RPC fee quoting.
#[must_use]
pub fn encode_stargate_v2_quote_send(p: &StargateV2SendParams) -> Bytes {
    let total = 4usize
        .saturating_add(64)
        .saturating_add(stargate_send_param_encoded_len(p));
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&raw_sol::quoteSendCall::SELECTOR);
    push_abi_usize(&mut out, 64);
    push_abi_zero_word(&mut out);
    push_stargate_send_param(&mut out, p);
    Bytes::from(out)
}

/// Canonical topic0 hash of Stargate v2 `OFTReceived`.
#[must_use]
pub const fn stargate_oft_received_topic() -> B256 {
    raw_sol::OFTReceived::SIGNATURE_HASH
}

/// Decoded Stargate v2 `OFTReceived` event fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedOftReceived {
    /// `LayerZero` message GUID.
    pub guid: B256,
    /// `LayerZero` source Endpoint ID.
    pub src_eid: u32,
    /// Destination recipient address.
    pub to_address: Address,
    /// Delivered amount in local decimals.
    pub amount_received_ld: U256,
}

/// Decodes Stargate v2 `OFTReceived` log.
///
/// # Errors
///
/// Returns [`BridgeError::AbiDecode`] on decode failure.
pub fn decode_stargate_oft_received(
    topics: &[B256],
    data: &[u8],
) -> Result<DecodedOftReceived, BridgeError> {
    ensure_event_topic0(
        topics,
        raw_sol::OFTReceived::SIGNATURE_HASH,
        BridgeProtocol::StargateV2,
        "Stargate OFTReceived log missing topic0",
        "unexpected Stargate OFTReceived topic0",
    )?;
    if let [_, guid_topic, to_topic] = topics
        && let Some(to_address) = b256_to_address_strict(*to_topic)
        && let Some(src_eid) = abi_u32(data, 0)
        && let Some(amount_received_ld) = abi_u256(data, 32)
    {
        return Ok(DecodedOftReceived {
            guid: *guid_topic,
            src_eid,
            to_address,
            amount_received_ld,
        });
    }
    let ev = raw_sol::OFTReceived::decode_raw_log(topics.iter().copied(), data).map_err(|e| {
        BridgeError::AbiDecode {
            protocol: BridgeProtocol::StargateV2,
            detail: e.to_string().into(),
        }
    })?;
    Ok(DecodedOftReceived {
        guid: ev.guid,
        src_eid: ev.srcEid,
        to_address: ev.toAddress,
        amount_received_ld: ev.amountReceivedLD,
    })
}

// ============================================================================
// Chainlink CCIP v1.5 Calldata, Quoting & Events
// ============================================================================

/// Parameters for `CCIPRouter.ccipSend(...)` and `getFee(...)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CcipSendParams {
    /// Chainlink CCIP destination chain selector.
    pub destination_chain_selector: u64,
    /// Destination receiver EVM address (ABI-encoded as `abi.encode(address)`).
    pub receiver: Address,
    /// Token address being transferred on source chain.
    pub token: Address,
    /// Transfer amount in smallest units.
    pub amount: U256,
    /// Fee token (`Address::ZERO` = native ETH).
    pub fee_token: Address,
    /// Optional CCIP `extraArgs` (e.g. `EVMExtraArgsV1` gasLimit encoding).
    pub extra_args: Bytes,
}

fn encode_ccip_message_call(selector: [u8; 4], p: &CcipSendParams) -> Bytes {
    let extra_padded = abi_padded_len(p.extra_args.len());
    // 4B selector + 64B outer head + 160B message head + 64B receiver + 32B empty data
    // + 96B single tokenAmount + 32B extraArgs len + padded extraArgs.
    let total = 452usize.saturating_add(extra_padded);
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&selector);
    // Outer head: (uint64 destinationChainSelector, EVM2AnyMessage message)
    push_abi_u64(&mut out, p.destination_chain_selector);
    push_abi_usize(&mut out, 64);
    // EVM2AnyMessage head (5 words = 160B)
    push_abi_usize(&mut out, 160); // receiver
    push_abi_usize(&mut out, 224); // data (160 + 64)
    push_abi_usize(&mut out, 256); // tokenAmounts (224 + 32)
    push_abi_address(&mut out, p.fee_token);
    push_abi_usize(&mut out, 352); // extraArgs (256 + 96)
    // receiver = abi.encode(p.receiver) (32B)
    push_abi_usize(&mut out, 32);
    push_abi_address(&mut out, p.receiver);
    // data = empty bytes
    push_abi_usize(&mut out, 0);
    // tokenAmounts = [EVMTokenAmount { token, amount }]
    push_abi_usize(&mut out, 1);
    push_abi_address(&mut out, p.token);
    push_abi_u256(&mut out, p.amount);
    // extraArgs
    push_abi_bytes_tail(&mut out, p.extra_args.as_ref());
    Bytes::from(out)
}

/// Encodes `CCIPRouter.ccipSend(destinationChainSelector, EVM2AnyMessage)`.
#[must_use]
pub fn encode_ccip_send(p: &CcipSendParams) -> Bytes {
    encode_ccip_message_call(raw_sol::ccipSendCall::SELECTOR, p)
}

/// Encodes `CCIPRouter.getFee(destinationChainSelector, EVM2AnyMessage)` for pure-RPC quoting.
#[must_use]
pub fn encode_ccip_get_fee(p: &CcipSendParams) -> Bytes {
    encode_ccip_message_call(raw_sol::getFeeCall::SELECTOR, p)
}

/// Canonical topic0 hash of legacy CCIP v1.5 `OffRamp` `ExecutionStateChanged`.
#[must_use]
pub const fn ccip_execution_state_changed_topic() -> B256 {
    raw_sol::ExecutionStateChanged::SIGNATURE_HASH
}

/// Canonical topic0 hash of CCIP v1.6+ `OffRamp.ExecutionStateChanged` (with indexed
/// `sourceChainSelector`, `M7`).
#[must_use]
pub const fn ccip_v16_execution_state_changed_topic() -> B256 {
    ccip_v16_sol::ExecutionStateChanged::SIGNATURE_HASH
}

/// Both canonical Chainlink CCIP `OffRamp` `ExecutionStateChanged` topic0 hashes (v1.5 and v1.6+).
#[must_use]
pub const fn ccip_execution_state_changed_topics() -> [B256; 2] {
    [
        raw_sol::ExecutionStateChanged::SIGNATURE_HASH,
        ccip_v16_sol::ExecutionStateChanged::SIGNATURE_HASH,
    ]
}

/// Decoded Chainlink CCIP `OffRamp` `ExecutionStateChanged` event fields (v1.5 and v1.6+).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedCcipExecutionState {
    /// Indexed `sourceChainSelector` (populated for CCIP v1.6+ `OffRamp` logs; `None` for v1.5).
    pub source_chain_selector: Option<u64>,
    /// CCIP message sequence number.
    pub sequence_number: u64,
    /// Canonical CCIP `messageId`.
    pub message_id: B256,
    /// `OffRamp` execution state (`2` = `SUCCESS`, `3` = `FAILURE`).
    pub state: u8,
}

/// Decodes Chainlink CCIP `ExecutionStateChanged` log (both v1.5 and v1.6+ signatures, `M7`).
///
/// # Errors
///
/// Returns [`BridgeError::AbiDecode`] on decode failure or missing topic0.
pub fn decode_ccip_execution_state(
    topics: &[B256],
    data: &[u8],
) -> Result<DecodedCcipExecutionState, BridgeError> {
    let sig_topic = topics
        .first()
        .copied()
        .ok_or_else(|| BridgeError::AbiDecode {
            protocol: BridgeProtocol::ChainlinkCcip,
            detail: "CCIP ExecutionStateChanged log missing topic0".into(),
        })?;
    if sig_topic == ccip_v16_sol::ExecutionStateChanged::SIGNATURE_HASH {
        if let [_, src_topic, seq_topic, msg_id_topic] = topics
            && let Some(source_chain_selector) = abi_u64_from_word(&src_topic.0)
            && let Some(sequence_number) = abi_u64_from_word(&seq_topic.0)
            && abi_word(data, 0).is_some()
            && let Some(state) = abi_u8(data, 32)
            && abi_bytes_slice(data, 0, 64).is_some()
            && abi_word(data, 96).is_some()
        {
            return Ok(DecodedCcipExecutionState {
                source_chain_selector: Some(source_chain_selector),
                sequence_number,
                message_id: *msg_id_topic,
                state,
            });
        }
        let ev = ccip_v16_sol::ExecutionStateChanged::decode_raw_log(topics.iter().copied(), data)
            .map_err(|e| BridgeError::AbiDecode {
                protocol: BridgeProtocol::ChainlinkCcip,
                detail: e.to_string().into(),
            })?;
        return Ok(DecodedCcipExecutionState {
            source_chain_selector: Some(ev.sourceChainSelector),
            sequence_number: ev.sequenceNumber,
            message_id: ev.messageId,
            state: ev.state,
        });
    }
    if sig_topic == raw_sol::ExecutionStateChanged::SIGNATURE_HASH {
        if let [_, seq_topic, msg_id_topic] = topics
            && let Some(sequence_number) = abi_u64_from_word(&seq_topic.0)
            && let Some(state) = abi_u8(data, 0)
            && abi_bytes_slice(data, 0, 32).is_some()
        {
            return Ok(DecodedCcipExecutionState {
                source_chain_selector: None,
                sequence_number,
                message_id: *msg_id_topic,
                state,
            });
        }
        let ev = raw_sol::ExecutionStateChanged::decode_raw_log(topics.iter().copied(), data)
            .map_err(|e| BridgeError::AbiDecode {
                protocol: BridgeProtocol::ChainlinkCcip,
                detail: e.to_string().into(),
            })?;
        return Ok(DecodedCcipExecutionState {
            source_chain_selector: None,
            sequence_number: ev.sequenceNumber,
            message_id: ev.messageId,
            state: ev.state,
        });
    }
    Err(BridgeError::AbiDecode {
        protocol: BridgeProtocol::ChainlinkCcip,
        detail: "unexpected CCIP ExecutionStateChanged topic0".into(),
    })
}

// ============================================================================
// Everclear Calldata & Events
// ============================================================================

/// Parameters for `EverclearSpoke.newIntent(...)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EverclearIntentParams {
    /// Destination domain IDs (EVM chain IDs).
    pub destinations: Vec<u32>,
    /// Destination recipient address.
    pub receiver: Address,
    /// Source-chain input token address.
    pub input_asset: Address,
    /// Destination-chain output token address.
    pub output_asset: Address,
    /// Input amount.
    pub amount: U256,
    /// Minimum output amount (`amountOutMin`).
    pub amount_out_min: U256,
    /// Intent TTL in seconds (`uint48`).
    pub ttl_secs: u64,
    /// Optional destination call payload.
    pub data: Bytes,
}

/// Encodes `EverclearSpoke.newIntent(...)`.
///
/// # Errors
///
/// Returns [`BridgeError::InvalidQuoteRequest`] if `ttl_secs` exceeds `uint48::MAX`.
pub fn encode_everclear_new_intent(p: &EverclearIntentParams) -> Result<Bytes, BridgeError> {
    let _ttl = U48::try_from(p.ttl_secs)
        .map_err(|_| BridgeError::InvalidQuoteRequest("Everclear ttl exceeds uint48".into()))?;
    let dest_bytes = p.destinations.len().saturating_mul(32);
    let data_offset = 256usize.saturating_add(32).saturating_add(dest_bytes);
    let total = 4usize
        .saturating_add(data_offset)
        .saturating_add(32)
        .saturating_add(abi_padded_len(p.data.len()));
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&raw_sol::newIntentCall::SELECTOR);
    push_abi_usize(&mut out, 256);
    push_abi_address(&mut out, p.receiver);
    push_abi_address(&mut out, p.input_asset);
    push_abi_address(&mut out, p.output_asset);
    push_abi_u256(&mut out, p.amount);
    push_abi_u256(&mut out, p.amount_out_min);
    push_abi_u64(&mut out, p.ttl_secs);
    push_abi_usize(&mut out, data_offset);
    push_abi_usize(&mut out, p.destinations.len());
    for &dest in &p.destinations {
        push_abi_u32(&mut out, dest);
    }
    push_abi_bytes_tail(&mut out, p.data.as_ref());
    Ok(Bytes::from(out))
}

/// Canonical topic0 hashes of Everclear `IntentFilled` and `Settled`.
#[must_use]
pub const fn everclear_fill_event_topics() -> [B256; 2] {
    [
        raw_sol::IntentFilled::SIGNATURE_HASH,
        raw_sol::Settled::SIGNATURE_HASH,
    ]
}

/// Decoded Everclear destination fill or settlement event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedEverclearEvent {
    /// Canonical Everclear `intentId`.
    pub intent_id: B256,
    /// Recipient EVM address.
    pub recipient: Address,
    /// Asset address (present on `Settled`, extracted from `Intent` on `IntentFilled`).
    pub asset: Address,
    /// Delivered / settled amount.
    pub amount: U256,
}

/// Decodes Everclear `IntentFilled` or `Settled` log.
///
/// # Errors
///
/// Returns [`BridgeError::AbiDecode`] on decode failure or invalid address word.
pub fn decode_everclear_event(
    topics: &[B256],
    data: &[u8],
) -> Result<DecodedEverclearEvent, BridgeError> {
    let sig_topic = topics
        .first()
        .copied()
        .ok_or_else(|| BridgeError::AbiDecode {
            protocol: BridgeProtocol::Everclear,
            detail: "Everclear log missing topic0".into(),
        })?;
    if sig_topic == raw_sol::Settled::SIGNATURE_HASH {
        if let [_, intent_id] = topics
            && let Some(recipient) = abi_address(data, 0)
            && let Some(asset) = abi_address(data, 32)
            && let Some(amount) = abi_u256(data, 64)
        {
            return Ok(DecodedEverclearEvent {
                intent_id: *intent_id,
                recipient,
                asset,
                amount,
            });
        }
        let ev = raw_sol::Settled::decode_raw_log(topics.iter().copied(), data).map_err(|e| {
            BridgeError::AbiDecode {
                protocol: BridgeProtocol::Everclear,
                detail: e.to_string().into(),
            }
        })?;
        return Ok(DecodedEverclearEvent {
            intent_id: ev._intentId,
            recipient: ev._account,
            asset: ev._asset,
            amount: ev._amount,
        });
    }
    if sig_topic == raw_sol::IntentFilled::SIGNATURE_HASH {
        if let Some(decoded) = try_decode_everclear_intent_filled_fast(topics, data)? {
            return Ok(decoded);
        }
        let ev =
            raw_sol::IntentFilled::decode_raw_log(topics.iter().copied(), data).map_err(|e| {
                BridgeError::AbiDecode {
                    protocol: BridgeProtocol::Everclear,
                    detail: e.to_string().into(),
                }
            })?;
        let recipient =
            b256_to_address_strict(ev._receiver).ok_or_else(|| BridgeError::AbiDecode {
                protocol: BridgeProtocol::Everclear,
                detail: "IntentFilled _receiver is not a valid EVM address".into(),
            })?;
        let asset = b256_to_address_strict(ev._intent.outputAsset).ok_or_else(|| {
            BridgeError::AbiDecode {
                protocol: BridgeProtocol::Everclear,
                detail: "IntentFilled outputAsset is not a valid EVM address".into(),
            }
        })?;
        return Ok(DecodedEverclearEvent {
            intent_id: ev._intentId,
            recipient,
            asset,
            amount: ev._amountOut,
        });
    }
    Err(BridgeError::AbiDecode {
        protocol: BridgeProtocol::Everclear,
        detail: "unexpected Everclear topic0".into(),
    })
}

fn try_decode_everclear_intent_filled_fast(
    topics: &[B256],
    data: &[u8],
) -> Result<Option<DecodedEverclearEvent>, BridgeError> {
    let [sig, intent_id, _solver, receiver_word] = topics else {
        return Ok(None);
    };
    if *sig != raw_sol::IntentFilled::SIGNATURE_HASH {
        return Ok(None);
    }
    let Some(amount_out) = abi_u256(data, 0) else {
        return Ok(None);
    };
    if abi_word(data, 32).is_none() {
        return Ok(None);
    }
    let Some(base) = abi_usize(data, 64) else {
        return Ok(None);
    };
    // Validate every EverclearIntent field in-place without allocating `destinations` or `data`.
    if abi_word(data, base).is_none()
        || abi_word(data, base.saturating_add(32)).is_none()
        || abi_word(data, base.saturating_add(64)).is_none()
    {
        return Ok(None);
    }
    let Some(output_asset_word) = abi_b256(data, base.saturating_add(96)) else {
        return Ok(None);
    };
    if abi_u32(data, base.saturating_add(128)).is_none()
        || abi_u64(data, base.saturating_add(160)).is_none()
        || abi_u48(data, base.saturating_add(192)).is_none()
        || abi_u48(data, base.saturating_add(224)).is_none()
        || abi_word(data, base.saturating_add(256)).is_none()
        || abi_word(data, base.saturating_add(288)).is_none()
        || abi_static_array_bounds(data, base, base.saturating_add(320), 32).is_none()
        || abi_bytes_slice(data, base, base.saturating_add(352)).is_none()
    {
        return Ok(None);
    }
    let recipient =
        b256_to_address_strict(*receiver_word).ok_or_else(|| BridgeError::AbiDecode {
            protocol: BridgeProtocol::Everclear,
            detail: "IntentFilled _receiver is not a valid EVM address".into(),
        })?;
    let asset =
        b256_to_address_strict(output_asset_word).ok_or_else(|| BridgeError::AbiDecode {
            protocol: BridgeProtocol::Everclear,
            detail: "IntentFilled outputAsset is not a valid EVM address".into(),
        })?;
    Ok(Some(DecodedEverclearEvent {
        intent_id: *intent_id,
        recipient,
        asset,
        amount: amount_out,
    }))
}

// ============================================================================
// Relay v2 Calldata & Events
// ============================================================================

/// Canonical topic0 hash of Everclear `Settled` (source-chain refund/settlement event only).
#[must_use]
pub const fn everclear_settled_topic() -> B256 {
    raw_sol::Settled::SIGNATURE_HASH
}

/// Encodes `RelayRouter.multicall(calls, refundTo, nftRecipient)`.
///
/// ERC-20 deposits encode `transferFrom(refundTo, depository, amount) || intent_tag`; native ETH
/// deposits forward `value = amount` with `callData = intent_tag`.
#[must_use]
pub fn encode_relay_multicall(
    depository: Address,
    src_token: Option<Address>,
    amount: U256,
    refund_to: Address,
    intent_tag: B256,
) -> Bytes {
    // 4B selector + 96B head + 64B calls[1] header + 128B RelayCall head + 32B callData len + padded callData.
    let (target, value, call_data_padded) = src_token
        .map_or((depository, amount, 32usize), |token| {
            (token, U256::ZERO, 160usize)
        });
    let mut out = Vec::with_capacity(324usize.saturating_add(call_data_padded));
    out.extend_from_slice(&raw_sol::multicallCall::SELECTOR);
    // Outer head: (RelayCall[] calls, address refundTo, address nftRecipient)
    push_abi_usize(&mut out, 96);
    push_abi_address(&mut out, refund_to);
    push_abi_address(&mut out, refund_to);
    // calls array: len=1, elem[0] offset=32
    push_abi_usize(&mut out, 1);
    push_abi_usize(&mut out, 32);
    // RelayCall { target, allowFailure=false, value, callData_offset=128 }
    push_abi_address(&mut out, target);
    push_abi_zero_word(&mut out);
    push_abi_u256(&mut out, value);
    push_abi_usize(&mut out, 128);
    if src_token.is_some() {
        // 132B = transferFrom(refund_to, depository, amount) || intent_tag, padded to 160B (+28 zero bytes).
        push_abi_usize(&mut out, 132);
        out.extend_from_slice(&ERC20_TRANSFER_FROM_SELECTOR_BYTES);
        push_abi_address(&mut out, refund_to);
        push_abi_address(&mut out, depository);
        push_abi_u256(&mut out, amount);
        push_abi_b256(&mut out, intent_tag);
        out.extend_from_slice(&[0u8; 28]);
    } else {
        push_abi_usize(&mut out, 32);
        push_abi_b256(&mut out, intent_tag);
    }
    Bytes::from(out)
}

/// Canonical topic0 hash of ERC-20 `Transfer`.
#[must_use]
pub const fn erc20_transfer_topic() -> B256 {
    raw_sol::Transfer::SIGNATURE_HASH
}

/// Canonical topic0 hash of Relay `SolverNativeTransfer`.
#[must_use]
pub const fn relay_solver_native_transfer_topic() -> B256 {
    raw_sol::SolverNativeTransfer::SIGNATURE_HASH
}

/// Canonical topic0 hashes of Relay `SolverCallExecuted` (v2 `bytes data` + v3 `bytes32 dataHash`).
#[must_use]
pub const fn relay_solver_call_executed_topics() -> [B256; 2] {
    [
        raw_sol::SolverCallExecuted::SIGNATURE_HASH,
        relay_v3_sol::SolverCallExecuted::SIGNATURE_HASH,
    ]
}

/// Strictly decoded Relay Router v2 ERC-20 `SolverCallExecuted` fulfillment (`R2-M2`).
///
/// Binds `(token, recipient, amount, request_id)` strictly from the canonical 100-byte
/// `ERC20.transfer(address,uint256) || request_id` payload (NO arbitrary substring match!).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedRelayErc20Fulfillment {
    /// Destination ERC-20 token contract targeted by `SolverCallExecuted.to`.
    pub token: Address,
    /// Exact ABI-encoded recipient in `transfer(recipient, amount)`.
    pub recipient: Address,
    /// Exact ABI-encoded transfer amount in `transfer(recipient, amount)`.
    pub amount: U256,
    /// Exact trailing 32-byte Relay source-intent `request_id` (`bytes[68..100]`).
    pub request_id: B256,
}

const ERC20_TRANSFER_SELECTOR_BYTES: [u8; 4] = [0xa9, 0x05, 0x9c, 0xbb];
const ERC20_TRANSFER_FROM_SELECTOR_BYTES: [u8; 4] = [0x23, 0xb8, 0x72, 0xdd];

fn try_decode_relay_solver_call_v2_fields<'a>(
    topics: &[B256],
    data: &'a [u8],
) -> Option<(Address, &'a [u8], U256)> {
    let [sig] = topics else {
        return None;
    };
    if *sig != raw_sol::SolverCallExecuted::SIGNATURE_HASH {
        return None;
    }
    let to = abi_address(data, 0)?;
    let call = abi_bytes_slice(data, 0, 32)?;
    let amount = abi_u256(data, 64)?;
    Some((to, call, amount))
}

fn parse_relay_erc20_transfer_call(
    token: Address,
    call: &[u8],
) -> Option<DecodedRelayErc20Fulfillment> {
    if call.len() != 100 || call.get(..4) != Some(ERC20_TRANSFER_SELECTOR_BYTES.as_slice()) {
        return None;
    }
    let recipient_word = B256::from_slice(call.get(4..36)?);
    let recipient = b256_to_address_strict(recipient_word)?;
    let amount = U256::from_be_slice(call.get(36..68)?);
    let request_id = B256::from_slice(call.get(68..100)?);
    if request_id.is_zero() || amount.is_zero() {
        return None;
    }
    Some(DecodedRelayErc20Fulfillment {
        token,
        recipient,
        amount,
        request_id,
    })
}

/// Strictly decodes a Relay Router v2 `SolverCallExecuted(address, bytes, uint256)` event whose
/// calldata is the exact 100-byte Relay-tagged ERC-20 `transfer(recipient, amount) || request_id`
/// payload (`R2-M2`).
#[must_use]
pub fn decode_relay_erc20_solver_call_v2(
    topics: &[B256],
    data: &[u8],
) -> Option<DecodedRelayErc20Fulfillment> {
    if let Some((to, call, _amount)) = try_decode_relay_solver_call_v2_fields(topics, data) {
        return parse_relay_erc20_transfer_call(to, call);
    }
    if topics.first() != Some(&raw_sol::SolverCallExecuted::SIGNATURE_HASH) {
        return None;
    }
    let ev = raw_sol::SolverCallExecuted::decode_raw_log(topics.iter().copied(), data).ok()?;
    parse_relay_erc20_transfer_call(ev.to, ev.data.as_ref())
}

/// Computes the canonical Keccak-256 `dataHash` for Relay Router v3 ERC-20 fulfillment (`R2-M2`).
///
/// Matches `SolverCallExecuted(address to, bytes32 dataHash, uint256 amount)` over the exact
/// 100-byte `transfer(recipient, amount) || request_id` payload.
#[must_use]
pub fn compute_relay_erc20_v3_data_hash(
    recipient: Address,
    amount: U256,
    request_id: B256,
) -> B256 {
    let mut payload = [0u8; 100];
    if let Some(sel) = payload.get_mut(0..4) {
        sel.copy_from_slice(&ERC20_TRANSFER_SELECTOR_BYTES);
    }
    if let Some(recip) = payload.get_mut(16..36) {
        recip.copy_from_slice(recipient.as_slice());
    }
    if let Some(amt) = payload.get_mut(36..68) {
        amt.copy_from_slice(&amount.to_be_bytes::<32>());
    }
    if let Some(req) = payload.get_mut(68..100) {
        req.copy_from_slice(request_id.as_slice());
    }
    alloy_primitives::keccak256(payload)
}

/// Strictly verifies a Relay Router v3 ERC-20 `SolverCallExecuted` event (`R2-M2`).
///
/// Binds `(expected_token, expected_recipient, expected_amount, expected_request_id)` via
/// exact Keccak-256 `dataHash == keccak256(transfer(recipient, amount) || request_id)`.
#[must_use]
pub fn verify_relay_erc20_solver_call_v3(
    topics: &[B256],
    data: &[u8],
    expected_token: Address,
    expected_recipient: Address,
    expected_amount: U256,
    expected_request_id: B256,
) -> bool {
    if expected_request_id.is_zero() || expected_amount.is_zero() {
        return false;
    }
    if let [sig] = topics
        && *sig == relay_v3_sol::SolverCallExecuted::SIGNATURE_HASH
        && let Some(to) = abi_address(data, 0)
        && let Some(data_hash) = abi_b256(data, 32)
        && abi_word(data, 64).is_some()
    {
        return to == expected_token
            && data_hash
                == compute_relay_erc20_v3_data_hash(
                    expected_recipient,
                    expected_amount,
                    expected_request_id,
                );
    }
    if topics.first() != Some(&relay_v3_sol::SolverCallExecuted::SIGNATURE_HASH) {
        return false;
    }
    relay_v3_sol::SolverCallExecuted::decode_raw_log(topics.iter().copied(), data).is_ok_and(|ev| {
        ev.to == expected_token
            && ev.dataHash
                == compute_relay_erc20_v3_data_hash(
                    expected_recipient,
                    expected_amount,
                    expected_request_id,
                )
    })
}

/// Strictly decodes a Relay native ETH `SolverCallExecuted` event (`R2-M2`).
///
/// Accepts v2 (`bytes data == request_id`) or v3 (`bytes32 dataHash == keccak256(request_id)`),
/// returning `(recipient, delivered_eth_wei)` bound strictly to `expected_request_id`.
#[must_use]
pub fn decode_relay_native_solver_call(
    topics: &[B256],
    data: &[u8],
    expected_request_id: B256,
) -> Option<(Address, U256)> {
    if expected_request_id.is_zero() {
        return None;
    }
    let sig_topic = *topics.first()?;
    if sig_topic == raw_sol::SolverCallExecuted::SIGNATURE_HASH {
        if let Some((to, call, amount)) = try_decode_relay_solver_call_v2_fields(topics, data) {
            if amount.is_zero() || call != expected_request_id.as_slice() {
                return None;
            }
            return Some((to, amount));
        }
        let ev = raw_sol::SolverCallExecuted::decode_raw_log(topics.iter().copied(), data).ok()?;
        if ev.amount.is_zero() || ev.data.as_ref() != expected_request_id.as_slice() {
            return None;
        }
        return Some((ev.to, ev.amount));
    }
    if sig_topic == relay_v3_sol::SolverCallExecuted::SIGNATURE_HASH {
        if let [_] = topics
            && let Some(to) = abi_address(data, 0)
            && let Some(data_hash) = abi_b256(data, 32)
            && let Some(amount) = abi_u256(data, 64)
        {
            if amount.is_zero() {
                return None;
            }
            let expected_hash = alloy_primitives::keccak256(expected_request_id.as_slice());
            return (data_hash == expected_hash).then_some((to, amount));
        }
        let ev =
            relay_v3_sol::SolverCallExecuted::decode_raw_log(topics.iter().copied(), data).ok()?;
        let expected_hash = alloy_primitives::keccak256(expected_request_id.as_slice());
        if ev.amount.is_zero() || ev.dataHash != expected_hash {
            return None;
        }
        return Some((ev.to, ev.amount));
    }
    None
}

/// Decodes Relay `SolverCallExecuted` for a native ETH transfer using loop-hoisted
/// `expected_recipient` and `expected_v3_hash = keccak256(expected_request_id)`, rejecting
/// non-matching recipients in 20 bytes without per-log hashing or ABI decoding.
#[must_use]
pub(crate) fn match_relay_native_solver_call_prehashed(
    topics: &[B256],
    data: &[u8],
    expected_recipient: Address,
    expected_request_id: B256,
    expected_v3_hash: B256,
) -> Option<U256> {
    if expected_request_id.is_zero() {
        return None;
    }
    let sig_topic = *topics.first()?;
    if sig_topic == raw_sol::SolverCallExecuted::SIGNATURE_HASH {
        if topics.len() == 1 && data.get(12..32) != Some(expected_recipient.as_slice()) {
            return None;
        }
        if let Some((to, call, amount)) = try_decode_relay_solver_call_v2_fields(topics, data) {
            if to != expected_recipient
                || amount.is_zero()
                || call != expected_request_id.as_slice()
            {
                return None;
            }
            return Some(amount);
        }
        let ev = raw_sol::SolverCallExecuted::decode_raw_log(topics.iter().copied(), data).ok()?;
        if ev.to != expected_recipient
            || ev.amount.is_zero()
            || ev.data.as_ref() != expected_request_id.as_slice()
        {
            return None;
        }
        return Some(ev.amount);
    }
    if sig_topic == relay_v3_sol::SolverCallExecuted::SIGNATURE_HASH {
        if topics.len() == 1 && data.get(12..32) != Some(expected_recipient.as_slice()) {
            return None;
        }
        if let [_] = topics
            && let Some(to) = abi_address(data, 0)
            && let Some(data_hash) = abi_b256(data, 32)
            && let Some(amount) = abi_u256(data, 64)
        {
            if to != expected_recipient || amount.is_zero() || data_hash != expected_v3_hash {
                return None;
            }
            return Some(amount);
        }
        let ev =
            relay_v3_sol::SolverCallExecuted::decode_raw_log(topics.iter().copied(), data).ok()?;
        if ev.to != expected_recipient || ev.amount.is_zero() || ev.dataHash != expected_v3_hash {
            return None;
        }
        return Some(ev.amount);
    }
    None
}

/// Strictly extracts a Relay source `request_id` from a source-chain `SolverCallExecuted` log (`R2-B3`).
///
/// Accepts exact 132-byte ERC-20 `transferFrom(sender, depository, amount) || request_id`,
/// legacy 100-byte ERC-20 `transfer(depository, amount) || request_id`, or exact 32-byte native
/// `data == request_id` emitted during `RelayRouter.multicall`.
#[must_use]
pub fn decode_relay_source_request_id(topics: &[B256], data: &[u8]) -> Option<B256> {
    if let Some((to, call, amount)) = try_decode_relay_solver_call_v2_fields(topics, data) {
        return parse_relay_source_request_id_fields(to, call, amount);
    }
    if topics.first() != Some(&raw_sol::SolverCallExecuted::SIGNATURE_HASH) {
        return None;
    }
    let ev = raw_sol::SolverCallExecuted::decode_raw_log(topics.iter().copied(), data).ok()?;
    parse_relay_source_request_id_fields(ev.to, ev.data.as_ref(), ev.amount)
}

fn parse_relay_source_request_id_fields(to: Address, call: &[u8], amount: U256) -> Option<B256> {
    if let Some(erc20) = parse_relay_erc20_transfer_call(to, call) {
        return Some(erc20.request_id);
    }
    if call.len() == 132 && call.get(..4) == Some(ERC20_TRANSFER_FROM_SELECTOR_BYTES.as_slice()) {
        let _from = b256_to_address_strict(B256::from_slice(call.get(4..36)?))?;
        let _to = b256_to_address_strict(B256::from_slice(call.get(36..68)?))?;
        let transfer_amount = U256::from_be_slice(call.get(68..100)?);
        let req_id = B256::from_slice(call.get(100..132)?);
        if !transfer_amount.is_zero() && !req_id.is_zero() {
            return Some(req_id);
        }
        return None;
    }
    if call.len() == 32 && !amount.is_zero() {
        let req_id = B256::from_slice(call);
        if !req_id.is_zero() {
            return Some(req_id);
        }
    }
    None
}

/// Decoded Across V3 source deposit (`FundsDeposited` or `V3FundsDeposited`, `R2-B3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedAcrossSourceDeposit {
    /// Destination chain ID.
    pub destination_chain_id: u64,
    /// Canonical origin deposit ID.
    pub deposit_id: U256,
    /// Destination output token (WETH9 for native ETH).
    pub output_token: Address,
    /// Destination recipient.
    pub recipient: Address,
    /// Expected destination output amount.
    pub output_amount: U256,
}

/// Decodes Across V3 source `FundsDeposited` or `V3FundsDeposited` (`R2-B3`).
#[must_use]
pub fn decode_across_source_deposit(
    topics: &[B256],
    data: &[u8],
) -> Option<DecodedAcrossSourceDeposit> {
    let sig = *topics.first()?;
    if sig == source_sol::FundsDeposited::SIGNATURE_HASH {
        if let [_, dst_topic, dep_topic, _depositor] = topics
            && abi_word(data, 0).is_some()
            && let Some(output_token_word) = abi_b256(data, 32)
            && abi_word(data, 64).is_some()
            && let Some(output_amount) = abi_u256(data, 96)
            && abi_u32(data, 128).is_some()
            && abi_u32(data, 160).is_some()
            && abi_u32(data, 192).is_some()
            && let Some(recipient_word) = abi_b256(data, 224)
            && abi_word(data, 256).is_some()
            && abi_bytes_slice(data, 0, 288).is_some()
        {
            return Some(DecodedAcrossSourceDeposit {
                destination_chain_id: abi_u64_from_word(&dst_topic.0)?,
                deposit_id: U256::from_be_bytes(dep_topic.0),
                output_token: b256_to_address_strict(output_token_word)?,
                recipient: b256_to_address_strict(recipient_word)?,
                output_amount,
            });
        }
        let ev = source_sol::FundsDeposited::decode_raw_log(topics.iter().copied(), data).ok()?;
        return Some(DecodedAcrossSourceDeposit {
            destination_chain_id: u64::try_from(ev.destinationChainId).ok()?,
            deposit_id: ev.depositId,
            output_token: b256_to_address_strict(ev.outputToken)?,
            recipient: b256_to_address_strict(ev.recipient)?,
            output_amount: ev.outputAmount,
        });
    }
    if sig == source_sol::V3FundsDeposited::SIGNATURE_HASH {
        if let [_, dst_topic, dep_topic, _depositor] = topics
            && abi_address(data, 0).is_some()
            && let Some(output_token) = abi_address(data, 32)
            && abi_word(data, 64).is_some()
            && let Some(output_amount) = abi_u256(data, 96)
            && abi_u32(data, 128).is_some()
            && abi_u32(data, 160).is_some()
            && abi_u32(data, 192).is_some()
            && let Some(recipient) = abi_address(data, 224)
            && abi_address(data, 256).is_some()
            && abi_bytes_slice(data, 0, 288).is_some()
            && let Some(deposit_id) = abi_u32_from_word(&dep_topic.0)
        {
            return Some(DecodedAcrossSourceDeposit {
                destination_chain_id: abi_u64_from_word(&dst_topic.0)?,
                deposit_id: U256::from(deposit_id),
                output_token,
                recipient,
                output_amount,
            });
        }
        let ev = source_sol::V3FundsDeposited::decode_raw_log(topics.iter().copied(), data).ok()?;
        return Some(DecodedAcrossSourceDeposit {
            destination_chain_id: u64::try_from(ev.destinationChainId).ok()?,
            deposit_id: U256::from(ev.depositId),
            output_token: ev.outputToken,
            recipient: ev.recipient,
            output_amount: ev.outputAmount,
        });
    }
    None
}

/// Decoded Circle CCTP v2 source `MessageSent(bytes)` binary header (`R2-B3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedCctpSourceMessage {
    /// CCTP source domain ID (`bytes[4..8]`).
    pub source_domain: u32,
    /// CCTP destination domain ID (`bytes[8..12]`).
    pub destination_domain: u32,
    /// Raw canonical 32-byte CCTP v2 message nonce (`bytes[12..44]`).
    ///
    /// Live Circle `MessageTransmitterV2.sendMessage()` always emits `EMPTY_NONCE = bytes32(0)`
    /// on the source chain (Circle Iris populates the non-zero nonce off-chain for destination
    /// `receiveMessage`).
    pub nonce: B256,
    /// Canonical digest over the immutable `BurnMessageV2` fields (`bytes[148..]`, excluding
    /// Iris-mutable `feeExecuted` and `expirationBlock`) for valid `BurnMessageV2` bodies (`>= 228` B).
    pub message_body_hash: Option<B256>,
    /// Legacy pre-upgrade raw Keccak-256 digest over the full `messageBody` (`bytes[148..]`),
    /// retained for in-flight CCTP v2 upgrade reconciliation compatibility.
    pub legacy_full_body_hash: Option<B256>,
    /// Strict 20-byte `mintRecipient` decoded from `BurnMessageV2[36..68]`, if present.
    pub burn_mint_recipient: Option<Address>,
    /// Decoded `amount` (`uint256`) from `BurnMessageV2[68..100]`, if present.
    pub burn_amount: Option<U256>,
}

/// Decodes Circle CCTP v2 `MessageSent(bytes message)` header (`R2-B3`).
///
/// Accepts `nonce == bytes32(0)` matching live Circle `MessageTransmitterV2.sendMessage()`.
#[must_use]
pub fn decode_cctp_source_message_sent(
    topics: &[B256],
    data: &[u8],
) -> Option<DecodedCctpSourceMessage> {
    if let [sig] = topics
        && *sig == source_sol::MessageSent::SIGNATURE_HASH
        && let Some(msg) = abi_bytes_slice(data, 0, 0)
    {
        return parse_cctp_source_message_bytes(msg);
    }
    if topics.first() != Some(&source_sol::MessageSent::SIGNATURE_HASH) {
        return None;
    }
    let ev = source_sol::MessageSent::decode_raw_log(topics.iter().copied(), data).ok()?;
    parse_cctp_source_message_bytes(ev.message.as_ref())
}

fn parse_cctp_source_message_bytes(msg: &[u8]) -> Option<DecodedCctpSourceMessage> {
    let src_bytes: [u8; 4] = msg.get(4..8)?.try_into().ok()?;
    let dst_bytes: [u8; 4] = msg.get(8..12)?.try_into().ok()?;
    let nonce = B256::from_slice(msg.get(12..44)?);
    let body = msg.get(148..);
    let message_body_hash = body.and_then(hash_cctp_v2_immutable_burn_body);
    let legacy_full_body_hash = body
        .filter(|slice| !slice.is_empty())
        .map(alloy_primitives::keccak256);
    let burn_mint_recipient = body.and_then(decode_cctp_v2_burn_mint_recipient);
    let burn_amount = body.and_then(decode_cctp_v2_burn_amount);
    Some(DecodedCctpSourceMessage {
        source_domain: u32::from_be_bytes(src_bytes),
        destination_domain: u32::from_be_bytes(dst_bytes),
        nonce,
        message_body_hash,
        legacy_full_body_hash,
        burn_mint_recipient,
        burn_amount,
    })
}

fn try_decode_cctp_source_deposit_for_burn_fast(
    topics: &[B256],
    data: &[u8],
) -> FastDecode<(u32, Address, U256)> {
    let parse = || -> Option<Option<(u32, Address, U256)>> {
        let [sig, burn_tok_topic, depositor_topic, finality_topic] = topics else {
            return None;
        };
        if *sig != source_sol::DepositForBurn::SIGNATURE_HASH {
            return None;
        }
        b256_to_address_strict(*burn_tok_topic)?;
        b256_to_address_strict(*depositor_topic)?;
        abi_u32_from_word(&finality_topic.0)?;
        let amount = abi_u256(data, 0)?;
        let mint_recipient_word = abi_b256(data, 32)?;
        let dest_domain = abi_u32(data, 64)?;
        abi_word(data, 96)?;
        abi_word(data, 128)?;
        abi_word(data, 160)?;
        // Validate dynamic `hookData` bounds without allocating or copying its payload.
        abi_bytes_slice(data, 0, 192)?;
        Some(b256_to_address_strict(mint_recipient_word).map(|r| (dest_domain, r, amount)))
    };
    parse().map_or(FastDecode::Fallback, FastDecode::Decoded)
}

/// Decodes Circle CCTP v2 `DepositForBurn` returning `(destination_domain, mint_recipient, amount)`.
#[must_use]
pub fn decode_cctp_source_deposit_for_burn(
    topics: &[B256],
    data: &[u8],
) -> Option<(u32, Address, U256)> {
    if let FastDecode::Decoded(res) = try_decode_cctp_source_deposit_for_burn_fast(topics, data) {
        return res;
    }
    if topics.first() != Some(&source_sol::DepositForBurn::SIGNATURE_HASH) {
        return None;
    }
    let ev = source_sol::DepositForBurn::decode_raw_log(topics.iter().copied(), data).ok()?;
    let recipient = b256_to_address_strict(ev.mintRecipient)?;
    Some((ev.destinationDomain, recipient, ev.amount))
}

/// Decodes Stargate v2 `OFTSent`, returning `(guid, dst_eid, amount_received_ld)` (`R2-B3`).
#[must_use]
pub fn decode_stargate_oft_sent(topics: &[B256], data: &[u8]) -> Option<(B256, u32, U256)> {
    if let [sig, guid_topic, from_topic] = topics
        && *sig == source_sol::OFTSent::SIGNATURE_HASH
        && b256_to_address_strict(*from_topic).is_some()
        && let Some(dst_eid) = abi_u32(data, 0)
        && abi_word(data, 32).is_some()
        && let Some(amount_received_ld) = abi_u256(data, 64)
    {
        return (!guid_topic.is_zero()).then_some((*guid_topic, dst_eid, amount_received_ld));
    }
    if topics.first() != Some(&source_sol::OFTSent::SIGNATURE_HASH) {
        return None;
    }
    let ev = source_sol::OFTSent::decode_raw_log(topics.iter().copied(), data).ok()?;
    if ev.guid.is_zero() {
        return None;
    }
    Some((ev.guid, ev.dstEid, ev.amountReceivedLD))
}

/// Decoded Chainlink CCIP source `OnRamp` event (`CCIPSendRequested` v1.5 or `CCIPMessageSent` v1.6+).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedCcipSourceSend {
    /// Canonical CCIP `messageId`.
    pub message_id: B256,
    /// Destination chain selector when emitted (v1.6+ `CCIPMessageSent`).
    pub dest_chain_selector: Option<u64>,
    /// Source chain selector.
    pub source_chain_selector: u64,
    /// Decoded canonical 20-byte EVM destination recipient address (`R4-B2`).
    pub receiver: Address,
}

fn decode_ccip_v16_evm_receiver(raw: &[u8]) -> Option<Address> {
    // CCIP v1.6+ encodes EVM receivers as canonical 32-byte ABI-encoded `address`
    // (12 leading zero bytes followed by 20-byte non-zero EVM address).
    let word: [u8; 32] = raw.try_into().ok()?;
    let addr = b256_to_address_strict(B256::from(word))?;
    (!addr.is_zero()).then_some(addr)
}

fn try_decode_ccip_v16_source_send_fast(
    topics: &[B256],
    data: &[u8],
) -> FastDecode<DecodedCcipSourceSend> {
    let parse = || -> Option<Option<DecodedCcipSourceSend>> {
        let [sig, dest_topic, _seq_topic] = topics else {
            return None;
        };
        if *sig != source_sol::CCIPMessageSent::SIGNATURE_HASH {
            return None;
        }
        let dest_chain_selector = abi_u64_from_word(&dest_topic.0)?;
        let m = abi_usize(data, 0)?;
        // CcipV16Evm2AnyRampMessage head (13 words): 5-word header + 8 fields.
        let msg_id = abi_b256(data, m)?;
        let source_chain_selector = abi_u64(data, m.checked_add(32)?)?;
        let _hdr_dest = abi_u64(data, m.checked_add(64)?)?;
        let _hdr_seq = abi_u64(data, m.checked_add(96)?)?;
        let _hdr_nonce = abi_u64(data, m.checked_add(128)?)?;
        let _sender = abi_address(data, m.checked_add(160)?)?;
        let _msg_data = abi_bytes_slice(data, m, m.checked_add(192)?)?;
        let receiver_raw = abi_bytes_slice(data, m, m.checked_add(224)?)?;
        let _extra_args = abi_bytes_slice(data, m, m.checked_add(256)?)?;
        let _fee_token = abi_address(data, m.checked_add(288)?)?;
        let _fee_token_amt = abi_word(data, m.checked_add(320)?)?;
        let _fee_value_juels = abi_word(data, m.checked_add(352)?)?;
        // Validate dynamic `CcipV16TokenAmt[] tokenAmounts` structure with zero heap allocation.
        let ta_rel = abi_usize(data, m.checked_add(384)?)?;
        let ta_pos = m.checked_add(ta_rel)?;
        let ta_len = abi_usize(data, ta_pos)?;
        let ta_elems = ta_pos.checked_add(32)?;
        let ta_head_end = ta_elems.checked_add(ta_len.checked_mul(32)?)?;
        if ta_head_end > data.len() {
            return None;
        }
        for i in 0..ta_len {
            let elem_rel = abi_usize(data, ta_elems.checked_add(i.checked_mul(32)?)?)?;
            let elem = ta_elems.checked_add(elem_rel)?;
            let _pool = abi_address(data, elem)?;
            let _dest_tok = abi_address(data, elem.checked_add(32)?)?;
            let _extra = abi_bytes_slice(data, elem, elem.checked_add(64)?)?;
            let _amt = abi_word(data, elem.checked_add(96)?)?;
            let _dest_exec = abi_bytes_slice(data, elem, elem.checked_add(128)?)?;
        }
        if msg_id.is_zero() {
            return Some(None);
        }
        let Some(receiver) = decode_ccip_v16_evm_receiver(receiver_raw) else {
            return Some(None);
        };
        Some(Some(DecodedCcipSourceSend {
            message_id: msg_id,
            dest_chain_selector: Some(dest_chain_selector),
            source_chain_selector,
            receiver,
        }))
    };
    parse().map_or(FastDecode::Fallback, FastDecode::Decoded)
}

fn try_decode_ccip_v15_source_send_fast(
    topics: &[B256],
    data: &[u8],
) -> FastDecode<DecodedCcipSourceSend> {
    let parse = || -> Option<Option<DecodedCcipSourceSend>> {
        let [sig] = topics else {
            return None;
        };
        if *sig != source_sol::CCIPSendRequested::SIGNATURE_HASH {
            return None;
        }
        let m = abi_usize(data, 0)?;
        let source_chain_selector = abi_u64(data, m)?;
        let _sender = abi_address(data, m.checked_add(32)?)?;
        let receiver = abi_address(data, m.checked_add(64)?)?;
        let _seq = abi_u64(data, m.checked_add(96)?)?;
        let _gas_limit = abi_word(data, m.checked_add(128)?)?;
        let _strict = abi_bool(data, m.checked_add(160)?)?;
        let _nonce = abi_u64(data, m.checked_add(192)?)?;
        let _fee_token = abi_address(data, m.checked_add(224)?)?;
        let _fee_token_amt = abi_word(data, m.checked_add(256)?)?;
        let _msg_data = abi_bytes_slice(data, m, m.checked_add(288)?)?;
        let _token_amts = abi_static_array_bounds(data, m, m.checked_add(320)?, 64)?;
        let std_rel = abi_usize(data, m.checked_add(352)?)?;
        let std_pos = m.checked_add(std_rel)?;
        let std_len = abi_usize(data, std_pos)?;
        let std_elems = std_pos.checked_add(32)?;
        let std_head_end = std_elems.checked_add(std_len.checked_mul(32)?)?;
        if std_head_end > data.len() {
            return None;
        }
        for i in 0..std_len {
            let _entry =
                abi_bytes_slice(data, std_elems, std_elems.checked_add(i.checked_mul(32)?)?)?;
        }
        let msg_id = abi_b256(data, m.checked_add(384)?)?;
        if msg_id.is_zero() || receiver.is_zero() {
            return Some(None);
        }
        Some(Some(DecodedCcipSourceSend {
            message_id: msg_id,
            dest_chain_selector: None,
            source_chain_selector,
            receiver,
        }))
    };
    parse().map_or(FastDecode::Fallback, FastDecode::Decoded)
}

/// Decodes Chainlink CCIP source `CCIPSendRequested` (v1.5) or `CCIPMessageSent` (v1.6+, `R2-B3`, `R4-B2`).
#[must_use]
pub fn decode_ccip_source_send(topics: &[B256], data: &[u8]) -> Option<DecodedCcipSourceSend> {
    let sig = *topics.first()?;
    if sig == source_sol::CCIPMessageSent::SIGNATURE_HASH {
        if let FastDecode::Decoded(res) = try_decode_ccip_v16_source_send_fast(topics, data) {
            return res;
        }
        let ev = source_sol::CCIPMessageSent::decode_raw_log(topics.iter().copied(), data).ok()?;
        let msg_id = ev.message.header.messageId;
        if msg_id.is_zero() {
            return None;
        }
        let receiver = decode_ccip_v16_evm_receiver(ev.message.receiver.as_ref())?;
        return Some(DecodedCcipSourceSend {
            message_id: msg_id,
            dest_chain_selector: Some(ev.destChainSelector),
            source_chain_selector: ev.message.header.sourceChainSelector,
            receiver,
        });
    }
    if sig == source_sol::CCIPSendRequested::SIGNATURE_HASH {
        if let FastDecode::Decoded(res) = try_decode_ccip_v15_source_send_fast(topics, data) {
            return res;
        }
        let ev =
            source_sol::CCIPSendRequested::decode_raw_log(topics.iter().copied(), data).ok()?;
        if ev.message.messageId.is_zero() || ev.message.receiver.is_zero() {
            return None;
        }
        return Some(DecodedCcipSourceSend {
            message_id: ev.message.messageId,
            dest_chain_selector: None,
            source_chain_selector: ev.message.sourceChainSelector,
            receiver: ev.message.receiver,
        });
    }
    None
}

/// Decoded Everclear source `IntentAdded` event (`R2-B3`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedEverclearSourceIntent {
    /// Canonical `intentId`.
    pub intent_id: B256,
    /// Destination recipient.
    pub receiver: Address,
    /// Destination output asset (if non-zero EVM address).
    pub output_asset: Option<Address>,
    /// Allowed destination domain / chain IDs.
    pub destinations: Vec<u32>,
}

fn try_decode_everclear_source_intent_fast(
    topics: &[B256],
    data: &[u8],
) -> FastDecode<DecodedEverclearSourceIntent> {
    let parse = || -> Option<Option<DecodedEverclearSourceIntent>> {
        let [sig, intent_id] = topics else {
            return None;
        };
        if *sig != source_sol::IntentAdded::SIGNATURE_HASH {
            return None;
        }
        abi_word(data, 0)?;
        let base = abi_usize(data, 32)?;
        abi_word(data, base)?;
        let receiver_word = abi_b256(data, base.checked_add(32)?)?;
        abi_word(data, base.checked_add(64)?)?;
        let output_asset_word = abi_b256(data, base.checked_add(96)?)?;
        abi_u32(data, base.checked_add(128)?)?;
        abi_u64(data, base.checked_add(160)?)?;
        abi_u48(data, base.checked_add(192)?)?;
        abi_u48(data, base.checked_add(224)?)?;
        abi_word(data, base.checked_add(256)?)?;
        abi_word(data, base.checked_add(288)?)?;
        let (dest_start, dest_len) =
            abi_static_array_bounds(data, base, base.checked_add(320)?, 32)?;
        // Validate dynamic `data` bounds without allocating or copying its payload.
        abi_bytes_slice(data, base, base.checked_add(352)?)?;

        let mut destinations = Vec::with_capacity(dest_len);
        for i in 0..dest_len {
            let off = dest_start.checked_add(i.checked_mul(32)?)?;
            destinations.push(abi_u32(data, off)?);
        }
        if intent_id.is_zero() {
            return Some(None);
        }
        let Some(receiver) = b256_to_address_strict(receiver_word) else {
            return Some(None);
        };
        let output_asset = if output_asset_word.is_zero() {
            None
        } else {
            b256_to_address_strict(output_asset_word)
        };
        Some(Some(DecodedEverclearSourceIntent {
            intent_id: *intent_id,
            receiver,
            output_asset,
            destinations,
        }))
    };
    parse().map_or(FastDecode::Fallback, FastDecode::Decoded)
}

/// Decodes Everclear `IntentAdded` (`R2-B3`).
#[must_use]
pub fn decode_everclear_source_intent(
    topics: &[B256],
    data: &[u8],
) -> Option<DecodedEverclearSourceIntent> {
    if let FastDecode::Decoded(res) = try_decode_everclear_source_intent_fast(topics, data) {
        return res;
    }
    if topics.first() != Some(&source_sol::IntentAdded::SIGNATURE_HASH) {
        return None;
    }
    let ev = source_sol::IntentAdded::decode_raw_log(topics.iter().copied(), data).ok()?;
    if ev._intentId.is_zero() {
        return None;
    }
    let receiver = b256_to_address_strict(ev._intent.receiver)?;
    let output_asset = if ev._intent.outputAsset.is_zero() {
        None
    } else {
        b256_to_address_strict(ev._intent.outputAsset)
    };
    Some(DecodedEverclearSourceIntent {
        intent_id: ev._intentId,
        receiver,
        output_asset,
        destinations: ev._intent.destinations,
    })
}

/// Decodes Hyperlane source `Mailbox.DispatchId(bytes32 indexed messageId)` (`R2-B3`).
#[must_use]
pub fn decode_hyperlane_dispatch_id(topics: &[B256], data: &[u8]) -> Option<B256> {
    if let [sig, msg_id] = topics
        && *sig == source_sol::DispatchId::SIGNATURE_HASH
    {
        return (!msg_id.is_zero()).then_some(*msg_id);
    }
    if topics.first() != Some(&source_sol::DispatchId::SIGNATURE_HASH) {
        return None;
    }
    let ev = source_sol::DispatchId::decode_raw_log(topics.iter().copied(), data).ok()?;
    (!ev.messageId.is_zero()).then_some(ev.messageId)
}

/// Decodes Hyperlane source `SentTransferRemote(destination, recipient, amount)` (`R2-B3`).
#[must_use]
pub fn decode_hyperlane_sent_transfer(
    topics: &[B256],
    data: &[u8],
) -> Option<(u32, Address, U256)> {
    if let [sig, dest_topic, recip_topic] = topics
        && *sig == source_sol::SentTransferRemote::SIGNATURE_HASH
        && let Some(destination) = abi_u32_from_word(&dest_topic.0)
        && let Some(amount) = abi_u256(data, 0)
    {
        let recipient = b256_to_address_strict(*recip_topic)?;
        return Some((destination, recipient, amount));
    }
    if topics.first() != Some(&source_sol::SentTransferRemote::SIGNATURE_HASH) {
        return None;
    }
    let ev = source_sol::SentTransferRemote::decode_raw_log(topics.iter().copied(), data).ok()?;
    let recipient = b256_to_address_strict(ev.recipient)?;
    Some((ev.destination, recipient, ev.amount))
}

/// Decoded Superchain `L2ToL2CrossDomainMessenger.SentMessage` (`R2-B3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedSuperchainSentMessage {
    /// Destination chain ID.
    pub destination_chain_id: u64,
    /// Cross-domain message nonce.
    pub nonce: U256,
    /// Canonical `L2ToL2CrossDomainMessenger` message hash (`keccak256(abi.encode(...))`).
    pub message_hash: B256,
}

fn hash_superchain_sent_message_streaming(
    destination: U256,
    source_chain_id: u64,
    nonce: U256,
    sender: Address,
    target: Address,
    message: &[u8],
) -> B256 {
    // Matches `SolValue::abi_encode` on dynamic 6-tuple `(U256, U256, U256, Address, Address, Bytes)`:
    // leading 0x20 tuple offset + 6 head words (offset to `message` = 0xc0 = 192) + length + padded bytes.
    let mut head = [0u8; 224];
    if let Some(s) = head.get_mut(0..32) {
        s.copy_from_slice(&U256::from(32u64).to_be_bytes::<32>());
    }
    if let Some(s) = head.get_mut(32..64) {
        s.copy_from_slice(&destination.to_be_bytes::<32>());
    }
    if let Some(s) = head.get_mut(64..96) {
        s.copy_from_slice(&U256::from(source_chain_id).to_be_bytes::<32>());
    }
    if let Some(s) = head.get_mut(96..128) {
        s.copy_from_slice(&nonce.to_be_bytes::<32>());
    }
    if let Some(s) = head.get_mut(140..160) {
        s.copy_from_slice(sender.as_slice());
    }
    if let Some(s) = head.get_mut(172..192) {
        s.copy_from_slice(target.as_slice());
    }
    if let Some(s) = head.get_mut(192..224) {
        s.copy_from_slice(&U256::from(192u64).to_be_bytes::<32>());
    }
    let mut hasher = alloy_primitives::Keccak256::new();
    hasher.update(head);
    keccak_abi_bytes_tail(&mut hasher, message);
    hasher.finalize()
}

/// Decodes `L2ToL2CrossDomainMessenger.SentMessage` and computes canonical `messageHash` (`R2-B3`).
#[must_use]
pub fn decode_superchain_sent_message(
    source_chain_id: u64,
    topics: &[B256],
    data: &[u8],
) -> Option<DecodedSuperchainSentMessage> {
    if let [sig, dst_topic, target_topic, nonce_topic] = topics
        && *sig == l2_to_l2_sent_sol::SentMessage::SIGNATURE_HASH
        && let Some(target) = b256_to_address_strict(*target_topic)
        && let Some(sender) = abi_address(data, 0)
        && let Some(message) = abi_bytes_slice(data, 0, 32)
    {
        let destination_chain_id = abi_u64_from_word(&dst_topic.0)?;
        let destination = U256::from(destination_chain_id);
        let nonce = U256::from_be_bytes(nonce_topic.0);
        let message_hash = hash_superchain_sent_message_streaming(
            destination,
            source_chain_id,
            nonce,
            sender,
            target,
            message,
        );
        return Some(DecodedSuperchainSentMessage {
            destination_chain_id,
            nonce,
            message_hash,
        });
    }
    if topics.first() != Some(&l2_to_l2_sent_sol::SentMessage::SIGNATURE_HASH) {
        return None;
    }
    let ev = l2_to_l2_sent_sol::SentMessage::decode_raw_log(topics.iter().copied(), data).ok()?;
    let destination_chain_id = u64::try_from(ev.destination).ok()?;
    let message_hash = hash_superchain_sent_message_streaming(
        ev.destination,
        source_chain_id,
        ev.messageNonce,
        ev.sender,
        ev.target,
        ev.message.as_ref(),
    );
    Some(DecodedSuperchainSentMessage {
        destination_chain_id,
        nonce: ev.messageNonce,
        message_hash,
    })
}

/// Decodes `SuperchainTokenBridge.SendERC20(token, from, to, amount, destination)` (`R2-B3`).
#[must_use]
pub fn decode_superchain_send_erc20(
    topics: &[B256],
    data: &[u8],
) -> Option<(Address, Address, U256, u64)> {
    if let [sig, token_topic, from_topic, to_topic] = topics
        && *sig == source_sol::SendERC20::SIGNATURE_HASH
        && let Some(token) = b256_to_address_strict(*token_topic)
        && b256_to_address_strict(*from_topic).is_some()
        && let Some(to) = b256_to_address_strict(*to_topic)
        && let Some(amount) = abi_u256(data, 0)
        && let Some(dest) = abi_u64(data, 32)
    {
        return Some((token, to, amount, dest));
    }
    if topics.first() != Some(&source_sol::SendERC20::SIGNATURE_HASH) {
        return None;
    }
    let ev = source_sol::SendERC20::decode_raw_log(topics.iter().copied(), data).ok()?;
    let dest = u64::try_from(ev.destination).ok()?;
    Some((ev.token, ev.to, ev.amount, dest))
}

fn hash_op_relay_message_streaming(
    nonce: U256,
    sender: Address,
    target: Address,
    value: U256,
    min_gas_limit: U256,
    message: &[u8],
) -> B256 {
    let mut head = [0u8; 196];
    if let Some(s) = head.get_mut(0..4) {
        s.copy_from_slice(&source_sol::relayMessageCall::SELECTOR);
    }
    if let Some(s) = head.get_mut(4..36) {
        s.copy_from_slice(&nonce.to_be_bytes::<32>());
    }
    if let Some(s) = head.get_mut(48..68) {
        s.copy_from_slice(sender.as_slice());
    }
    if let Some(s) = head.get_mut(80..100) {
        s.copy_from_slice(target.as_slice());
    }
    if let Some(s) = head.get_mut(100..132) {
        s.copy_from_slice(&value.to_be_bytes::<32>());
    }
    if let Some(s) = head.get_mut(132..164) {
        s.copy_from_slice(&min_gas_limit.to_be_bytes::<32>());
    }
    if let Some(s) = head.get_mut(164..196) {
        s.copy_from_slice(&U256::from(192u64).to_be_bytes::<32>());
    }
    let mut hasher = alloy_primitives::Keccak256::new();
    hasher.update(head);
    keccak_abi_bytes_tail(&mut hasher, message);
    hasher.finalize()
}

/// Decodes OP Stack `CrossDomainMessenger.SentMessage` (+ optional `value` from
/// `SentMessageExtension1`) and computes canonical V1 `msgHash` (`Hashing.hashCrossDomainMessageV1`,
/// `R2-B3`).
#[must_use]
pub fn decode_op_sent_message_hash(
    topics: &[B256],
    data: &[u8],
    extension_value: U256,
) -> Option<B256> {
    if let [sig, target_topic] = topics
        && *sig == source_sol::SentMessage::SIGNATURE_HASH
        && let Some(target) = b256_to_address_strict(*target_topic)
        && let Some(sender) = abi_address(data, 0)
        && let Some(message) = abi_bytes_slice(data, 0, 32)
        && let Some(nonce) = abi_u256(data, 64)
        && let Some(gas_limit) = abi_u256(data, 96)
    {
        return Some(hash_op_relay_message_streaming(
            nonce,
            sender,
            target,
            extension_value,
            gas_limit,
            message,
        ));
    }
    if topics.first() != Some(&source_sol::SentMessage::SIGNATURE_HASH) {
        return None;
    }
    let ev = source_sol::SentMessage::decode_raw_log(topics.iter().copied(), data).ok()?;
    Some(hash_op_relay_message_streaming(
        ev.messageNonce,
        ev.sender,
        ev.target,
        extension_value,
        ev.gasLimit,
        ev.message.as_ref(),
    ))
}

/// Decodes OP Stack `SentMessageExtension1(sender, value)`, returning `value` (`R2-B3`).
#[must_use]
pub fn decode_op_sent_message_extension(topics: &[B256], data: &[u8]) -> Option<U256> {
    if let [sig, sender_topic] = topics
        && *sig == source_sol::SentMessageExtension1::SIGNATURE_HASH
        && b256_to_address_strict(*sender_topic).is_some()
        && let Some(value) = abi_u256(data, 0)
    {
        return Some(value);
    }
    if topics.first() != Some(&source_sol::SentMessageExtension1::SIGNATURE_HASH) {
        return None;
    }
    let ev =
        source_sol::SentMessageExtension1::decode_raw_log(topics.iter().copied(), data).ok()?;
    Some(ev.value)
}

/// Decodes ERC-20 `Transfer(from, to, value)`.
///
/// # Errors
///
/// Returns [`BridgeError::AbiDecode`] on decode failure.
pub fn decode_erc20_transfer(
    protocol: BridgeProtocol,
    topics: &[B256],
    data: &[u8],
) -> Result<(Address, Address, U256), BridgeError> {
    ensure_event_topic0(
        topics,
        raw_sol::Transfer::SIGNATURE_HASH,
        protocol,
        "ERC-20 Transfer log missing topic0",
        "unexpected ERC-20 Transfer topic0",
    )?;
    if let [_, from_topic, to_topic] = topics
        && let Some(from) = b256_to_address_strict(*from_topic)
        && let Some(to) = b256_to_address_strict(*to_topic)
        && let Some(value) = abi_u256(data, 0)
    {
        return Ok((from, to, value));
    }
    let ev = raw_sol::Transfer::decode_raw_log(topics.iter().copied(), data).map_err(|e| {
        BridgeError::AbiDecode {
            protocol,
            detail: e.to_string().into(),
        }
    })?;
    Ok((ev.from, ev.to, ev.value))
}

/// Decodes Relay `SolverNativeTransfer(to, amount)`.
///
/// # Errors
///
/// Returns [`BridgeError::AbiDecode`] on decode failure.
pub fn decode_relay_native_transfer(
    topics: &[B256],
    data: &[u8],
) -> Result<(Address, U256), BridgeError> {
    ensure_event_topic0(
        topics,
        raw_sol::SolverNativeTransfer::SIGNATURE_HASH,
        BridgeProtocol::Relay,
        "Relay SolverNativeTransfer log missing topic0",
        "unexpected Relay SolverNativeTransfer topic0",
    )?;
    if let [_] = topics
        && let Some(to) = abi_address(data, 0)
        && let Some(amount) = abi_u256(data, 32)
    {
        return Ok((to, amount));
    }
    let ev = raw_sol::SolverNativeTransfer::decode_raw_log(topics.iter().copied(), data).map_err(
        |e| BridgeError::AbiDecode {
            protocol: BridgeProtocol::Relay,
            detail: e.to_string().into(),
        },
    )?;
    Ok((ev.to, ev.amount))
}

// ============================================================================
// Hyperlane Warp Route + Mailbox Calldata, Probes & Events
// ============================================================================

/// Encodes `HypERC20.transferRemote(destinationDomain, recipient, amount)`.
#[must_use]
pub fn encode_hyperlane_transfer_remote(
    destination_domain: u32,
    recipient: Address,
    amount: U256,
) -> Bytes {
    let mut out = Vec::with_capacity(100);
    out.extend_from_slice(&raw_sol::transferRemoteCall::SELECTOR);
    push_abi_u32(&mut out, destination_domain);
    push_abi_address(&mut out, recipient);
    push_abi_u256(&mut out, amount);
    Bytes::from(out)
}

/// Encodes `HypERC20.quoteGasPayment(destinationDomain)`.
#[must_use]
pub fn encode_hyperlane_quote_gas(destination_domain: u32) -> Bytes {
    let mut out = Vec::with_capacity(36);
    out.extend_from_slice(&raw_sol::quoteGasPaymentCall::SELECTOR);
    push_abi_u32(&mut out, destination_domain);
    Bytes::from(out)
}

/// Encodes Hyperlane `Mailbox.delivered(messageId)` view probe.
#[must_use]
pub fn encode_hyperlane_delivered(message_id: B256) -> Bytes {
    let mut out = Vec::with_capacity(36);
    out.extend_from_slice(&raw_sol::deliveredCall::SELECTOR);
    push_abi_b256(&mut out, message_id);
    Bytes::from(out)
}

/// Canonical topic0 hash of Hyperlane `Mailbox.ProcessId(bytes32 indexed messageId)`.
#[must_use]
pub const fn hyperlane_process_id_topic() -> B256 {
    raw_sol::ProcessId::SIGNATURE_HASH
}

/// Decodes Hyperlane `Mailbox.ProcessId(messageId)`.
///
/// # Errors
///
/// Returns [`BridgeError::AbiDecode`] on malformed log topics/data.
pub fn decode_hyperlane_process_id(topics: &[B256], data: &[u8]) -> Result<B256, BridgeError> {
    ensure_event_topic0(
        topics,
        raw_sol::ProcessId::SIGNATURE_HASH,
        BridgeProtocol::Hyperlane,
        "Hyperlane ProcessId log missing topic0",
        "unexpected Hyperlane ProcessId topic0",
    )?;
    if let [_, msg_id] = topics {
        return Ok(*msg_id);
    }
    let ev = raw_sol::ProcessId::decode_raw_log(topics.iter().copied(), data).map_err(|e| {
        BridgeError::AbiDecode {
            protocol: BridgeProtocol::Hyperlane,
            detail: e.to_string().into(),
        }
    })?;
    Ok(ev.messageId)
}

/// Canonical topic0 hash of Hyperlane `ReceivedTransferRemote`.
#[must_use]
pub const fn hyperlane_received_transfer_topic() -> B256 {
    raw_sol::ReceivedTransferRemote::SIGNATURE_HASH
}

/// Decodes Hyperlane `ReceivedTransferRemote(origin, recipient, amount)`.
///
/// # Errors
///
/// Returns [`BridgeError::AbiDecode`] on decode failure or invalid recipient word.
pub fn decode_hyperlane_received_transfer(
    topics: &[B256],
    data: &[u8],
) -> Result<(u32, Address, U256), BridgeError> {
    ensure_event_topic0(
        topics,
        raw_sol::ReceivedTransferRemote::SIGNATURE_HASH,
        BridgeProtocol::Hyperlane,
        "Hyperlane ReceivedTransferRemote log missing topic0",
        "unexpected Hyperlane ReceivedTransferRemote topic0",
    )?;
    if let [_, origin_topic, recip_topic] = topics
        && let Some(origin) = abi_u32_from_word(&origin_topic.0)
        && let Some(amount) = abi_u256(data, 0)
    {
        let recipient =
            b256_to_address_strict(*recip_topic).ok_or_else(|| BridgeError::AbiDecode {
                protocol: BridgeProtocol::Hyperlane,
                detail: "ReceivedTransferRemote recipient is not a valid EVM address".into(),
            })?;
        return Ok((origin, recipient, amount));
    }
    let ev = raw_sol::ReceivedTransferRemote::decode_raw_log(topics.iter().copied(), data)
        .map_err(|e| BridgeError::AbiDecode {
            protocol: BridgeProtocol::Hyperlane,
            detail: e.to_string().into(),
        })?;
    let recipient = b256_to_address_strict(ev.recipient).ok_or_else(|| BridgeError::AbiDecode {
        protocol: BridgeProtocol::Hyperlane,
        detail: "ReceivedTransferRemote recipient is not a valid EVM address".into(),
    })?;
    Ok((ev.origin, recipient, ev.amount))
}

// ============================================================================
// SuperchainERC20 & Native OP Stack StandardBridge Calldata, Probes & Events
// ============================================================================

/// Encodes `SuperchainTokenBridge.sendERC20(token, to, amount, chainId)`.
#[must_use]
pub fn encode_superchain_send_erc20(
    token: Address,
    to: Address,
    amount: U256,
    dst_chain_id: u64,
) -> Bytes {
    let mut out = Vec::with_capacity(132);
    out.extend_from_slice(&raw_sol::sendERC20Call::SELECTOR);
    push_abi_address(&mut out, token);
    push_abi_address(&mut out, to);
    push_abi_u256(&mut out, amount);
    push_abi_u64(&mut out, dst_chain_id);
    Bytes::from(out)
}

/// Encodes `L1StandardBridge/L2StandardBridge.bridgeERC20To(...)`.
#[expect(
    clippy::needless_pass_by_value,
    reason = "preserves public by-value API while encoding directly in one allocation"
)]
#[must_use]
pub fn encode_op_stack_bridge_erc20_to(
    local_token: Address,
    remote_token: Address,
    to: Address,
    amount: U256,
    min_gas_limit: u32,
    extra_data: Bytes,
) -> Bytes {
    let total = 4usize
        .saturating_add(192)
        .saturating_add(32)
        .saturating_add(abi_padded_len(extra_data.len()));
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&raw_sol::bridgeERC20ToCall::SELECTOR);
    push_abi_address(&mut out, local_token);
    push_abi_address(&mut out, remote_token);
    push_abi_address(&mut out, to);
    push_abi_u256(&mut out, amount);
    push_abi_u32(&mut out, min_gas_limit);
    push_abi_usize(&mut out, 192);
    push_abi_bytes_tail(&mut out, extra_data.as_ref());
    Bytes::from(out)
}

/// Encodes `L1StandardBridge/L2StandardBridge.bridgeETHTo(...)`.
#[expect(
    clippy::needless_pass_by_value,
    reason = "preserves public by-value API while encoding directly in one allocation"
)]
#[must_use]
pub fn encode_op_stack_bridge_eth_to(to: Address, min_gas_limit: u32, extra_data: Bytes) -> Bytes {
    let total = 4usize
        .saturating_add(96)
        .saturating_add(32)
        .saturating_add(abi_padded_len(extra_data.len()));
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&raw_sol::bridgeETHToCall::SELECTOR);
    push_abi_address(&mut out, to);
    push_abi_u32(&mut out, min_gas_limit);
    push_abi_usize(&mut out, 96);
    push_abi_bytes_tail(&mut out, extra_data.as_ref());
    Bytes::from(out)
}

/// Encodes `CrossDomainMessenger.successfulMessages(msgHash)` view probe.
#[must_use]
pub fn encode_op_successful_messages(msg_hash: B256) -> Bytes {
    let mut out = Vec::with_capacity(36);
    out.extend_from_slice(&raw_sol::successfulMessagesCall::SELECTOR);
    push_abi_b256(&mut out, msg_hash);
    Bytes::from(out)
}

/// Canonical topic0 hash of `SuperchainTokenBridge.RelayERC20`.
#[must_use]
pub const fn superchain_relay_erc20_topic() -> B256 {
    raw_sol::RelayERC20::SIGNATURE_HASH
}

/// Canonical topic0 hash of OP Stack L1/L2 `CrossDomainMessenger.RelayedMessage(bytes32)`.
#[must_use]
pub const fn op_relayed_message_topic() -> B256 {
    raw_sol::RelayedMessage::SIGNATURE_HASH
}

/// Canonical topic0 hash of Optimism `L2ToL2CrossDomainMessenger.RelayedMessage`
/// (`RelayedMessage(uint256 indexed source, uint256 indexed nonce, bytes32 indexed messageHash, bytes32 returnDataHash)`, `M6`).
#[must_use]
pub const fn superchain_relayed_message_topic() -> B256 {
    l2_to_l2_sol::RelayedMessage::SIGNATURE_HASH
}

/// Decoded Optimism `L2ToL2CrossDomainMessenger.RelayedMessage` fields (`M6`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedSuperchainRelayedMessage {
    /// Indexed source chain ID (`topic1`).
    pub source_chain_id: u64,
    /// Indexed cross-L2 message nonce (`topic2`).
    pub nonce: U256,
    /// Indexed cross-L2 message hash (`topic3`).
    pub message_hash: B256,
    /// Hash of returned execution data (`data`).
    pub return_data_hash: B256,
}

/// Decodes `L2ToL2CrossDomainMessenger.RelayedMessage(source, nonce, messageHash, returnDataHash)`
/// (`M6`).
///
/// # Errors
///
/// Returns [`BridgeError::AbiDecode`] on decode failure or `source` overflow.
pub fn decode_superchain_relayed_message(
    topics: &[B256],
    data: &[u8],
) -> Result<DecodedSuperchainRelayedMessage, BridgeError> {
    ensure_event_topic0(
        topics,
        l2_to_l2_sol::RelayedMessage::SIGNATURE_HASH,
        BridgeProtocol::SuperchainErc20,
        "Superchain RelayedMessage log missing topic0",
        "unexpected Superchain RelayedMessage topic0",
    )?;
    if let [_, source_topic, nonce_topic, msg_hash_topic] = topics
        && let Some(return_data_hash) = abi_b256(data, 0)
    {
        let source_chain_id =
            abi_u64_from_word(&source_topic.0).ok_or_else(|| BridgeError::AbiDecode {
                protocol: BridgeProtocol::SuperchainErc20,
                detail: "L2ToL2CrossDomainMessenger RelayedMessage source exceeds u64".into(),
            })?;
        return Ok(DecodedSuperchainRelayedMessage {
            source_chain_id,
            nonce: U256::from_be_bytes(nonce_topic.0),
            message_hash: *msg_hash_topic,
            return_data_hash,
        });
    }
    let ev = l2_to_l2_sol::RelayedMessage::decode_raw_log(topics.iter().copied(), data).map_err(
        |e| BridgeError::AbiDecode {
            protocol: BridgeProtocol::SuperchainErc20,
            detail: e.to_string().into(),
        },
    )?;
    let source_chain_id = u64::try_from(ev.source).map_err(|_| BridgeError::AbiDecode {
        protocol: BridgeProtocol::SuperchainErc20,
        detail: "L2ToL2CrossDomainMessenger RelayedMessage source exceeds u64".into(),
    })?;
    Ok(DecodedSuperchainRelayedMessage {
        source_chain_id,
        nonce: ev.nonce,
        message_hash: ev.messageHash,
        return_data_hash: ev.returnDataHash,
    })
}

/// Canonical topic0 hashes of OP Stack `ERC20BridgeFinalized` and `ETHBridgeFinalized`.
#[must_use]
pub const fn op_bridge_finalized_topics() -> [B256; 2] {
    [
        raw_sol::ERC20BridgeFinalized::SIGNATURE_HASH,
        raw_sol::ETHBridgeFinalized::SIGNATURE_HASH,
    ]
}

/// Decodes `SuperchainTokenBridge.RelayERC20(token, from, to, amount, source)`.
///
/// # Errors
///
/// Returns [`BridgeError::AbiDecode`] on decode failure.
pub fn decode_superchain_relay_erc20(
    topics: &[B256],
    data: &[u8],
) -> Result<(Address, Address, U256, u64), BridgeError> {
    ensure_event_topic0(
        topics,
        raw_sol::RelayERC20::SIGNATURE_HASH,
        BridgeProtocol::SuperchainErc20,
        "Superchain RelayERC20 log missing topic0",
        "unexpected Superchain RelayERC20 topic0",
    )?;
    if let [_, token_topic, from_topic, to_topic] = topics
        && let Some(token) = b256_to_address_strict(*token_topic)
        && b256_to_address_strict(*from_topic).is_some()
        && let Some(to) = b256_to_address_strict(*to_topic)
        && let Some(amount) = abi_u256(data, 0)
        && let Some(source_word) = abi_word(data, 32)
    {
        let source = abi_u64_from_word(source_word).ok_or_else(|| BridgeError::AbiDecode {
            protocol: BridgeProtocol::SuperchainErc20,
            detail: "RelayERC20 source chain exceeds u64".into(),
        })?;
        return Ok((token, to, amount, source));
    }
    let ev = raw_sol::RelayERC20::decode_raw_log(topics.iter().copied(), data).map_err(|e| {
        BridgeError::AbiDecode {
            protocol: BridgeProtocol::SuperchainErc20,
            detail: e.to_string().into(),
        }
    })?;
    let source = u64::try_from(ev.source).map_err(|_| BridgeError::AbiDecode {
        protocol: BridgeProtocol::SuperchainErc20,
        detail: "RelayERC20 source chain exceeds u64".into(),
    })?;
    Ok((ev.token, ev.to, ev.amount, source))
}

/// Decodes OP Stack `RelayedMessage(msgHash)`.
///
/// # Errors
///
/// Returns [`BridgeError::AbiDecode`] on decode failure.
pub fn decode_op_relayed_message(
    protocol: BridgeProtocol,
    topics: &[B256],
    data: &[u8],
) -> Result<B256, BridgeError> {
    ensure_event_topic0(
        topics,
        raw_sol::RelayedMessage::SIGNATURE_HASH,
        protocol,
        "OP Stack RelayedMessage log missing topic0",
        "unexpected OP Stack RelayedMessage topic0",
    )?;
    if let [_, msg_hash] = topics {
        return Ok(*msg_hash);
    }
    let ev =
        raw_sol::RelayedMessage::decode_raw_log(topics.iter().copied(), data).map_err(|e| {
            BridgeError::AbiDecode {
                protocol,
                detail: e.to_string().into(),
            }
        })?;
    Ok(ev.msgHash)
}

/// Decoded OP Stack `ERC20BridgeFinalized` or `ETHBridgeFinalized` event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedOpBridgeFinalized {
    /// Local token on the destination chain (`None` for native ETH).
    pub local_token: Option<Address>,
    /// Destination recipient.
    pub to: Address,
    /// Finalized delivered amount.
    pub amount: U256,
}

/// Decodes OP Stack `ERC20BridgeFinalized` or `ETHBridgeFinalized` log.
///
/// # Errors
///
/// Returns [`BridgeError::AbiDecode`] on decode failure.
pub fn decode_op_bridge_finalized(
    topics: &[B256],
    data: &[u8],
) -> Result<DecodedOpBridgeFinalized, BridgeError> {
    let sig_topic = topics
        .first()
        .copied()
        .ok_or_else(|| BridgeError::AbiDecode {
            protocol: BridgeProtocol::NativeOpStack,
            detail: "OP Stack finalized log missing topic0".into(),
        })?;
    if sig_topic == raw_sol::ERC20BridgeFinalized::SIGNATURE_HASH {
        if let [_, local_tok_topic, _remote_tok_topic, _from_topic] = topics
            && let Some(local_token) = b256_to_address_strict(*local_tok_topic)
            && let Some(to) = abi_address(data, 0)
            && let Some(amount) = abi_u256(data, 32)
            && abi_bytes_slice(data, 0, 64).is_some()
        {
            return Ok(DecodedOpBridgeFinalized {
                local_token: Some(local_token),
                to,
                amount,
            });
        }
        let ev = raw_sol::ERC20BridgeFinalized::decode_raw_log(topics.iter().copied(), data)
            .map_err(|e| BridgeError::AbiDecode {
                protocol: BridgeProtocol::NativeOpStack,
                detail: e.to_string().into(),
            })?;
        return Ok(DecodedOpBridgeFinalized {
            local_token: Some(ev.localToken),
            to: ev.to,
            amount: ev.amount,
        });
    }
    if sig_topic == raw_sol::ETHBridgeFinalized::SIGNATURE_HASH {
        if let [_, _from_topic, to_topic] = topics
            && let Some(to) = b256_to_address_strict(*to_topic)
            && let Some(amount) = abi_u256(data, 0)
            && abi_bytes_slice(data, 0, 32).is_some()
        {
            return Ok(DecodedOpBridgeFinalized {
                local_token: None,
                to,
                amount,
            });
        }
        let ev = raw_sol::ETHBridgeFinalized::decode_raw_log(topics.iter().copied(), data)
            .map_err(|e| BridgeError::AbiDecode {
                protocol: BridgeProtocol::NativeOpStack,
                detail: e.to_string().into(),
            })?;
        return Ok(DecodedOpBridgeFinalized {
            local_token: None,
            to: ev.to,
            amount: ev.amount,
        });
    }
    Err(BridgeError::AbiDecode {
        protocol: BridgeProtocol::NativeOpStack,
        detail: "unexpected OP Stack finalized topic0".into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{Bytes as AlloyBytes, address, b256};

    const TOK_A: Address = address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    const TOK_B: Address = address!("0x4200000000000000000000000000000000000006");
    const RECIP: Address = address!("0x1111111111111111111111111111111111111111");
    const SENDER: Address = address!("0x2222222222222222222222222222222222222222");
    const REQ_ID: B256 =
        b256!("0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef");

    fn copy_into(buf: &mut [u8], start: usize, src: &[u8]) {
        let end = start.checked_add(src.len()).expect("range overflow");
        buf.get_mut(start..end)
            .expect("slice in bounds")
            .copy_from_slice(src);
    }

    fn set_byte(buf: &mut [u8], idx: usize, val: u8) {
        *buf.get_mut(idx).expect("byte index in bounds") = val;
    }

    fn prefix(buf: &[u8], len: usize) -> &[u8] {
        buf.get(..len).expect("prefix in bounds")
    }

    #[test]
    fn across_fill_v3_fast_path_and_fallback_parity() {
        for (upd_recip, upd_amt, msg_len) in [
            (Address::ZERO, U256::ZERO, 0usize),
            (SENDER, U256::from(777u64), 31usize),
            (Address::ZERO, U256::from(999u64), 33usize),
        ] {
            let ev = raw_sol::FilledV3Relay {
                inputToken: TOK_B,
                outputToken: TOK_A,
                inputAmount: U256::from(10_000u64),
                outputAmount: U256::from(9_900u64),
                repaymentChainId: U256::from(1u64),
                originChainId: U256::from(1u64),
                depositId: 42,
                fillDeadline: 1_800_000_000,
                exclusivityDeadline: 0,
                exclusiveRelayer: Address::ZERO,
                relayer: SENDER,
                depositor: SENDER,
                recipient: RECIP,
                message: AlloyBytes::from(vec![0x55; msg_len]),
                relayExecutionInfo: raw_sol::V3RelayExecutionEventInfo {
                    updatedRecipient: upd_recip,
                    updatedMessage: AlloyBytes::from(vec![0x66; msg_len]),
                    updatedOutputAmount: upd_amt,
                    fillType: 1,
                },
            };
            let log = ev.encode_log_data();
            let fast = try_decode_filled_v3_relay_fast(log.topics(), log.data.as_ref())
                .expect("canonical FilledV3Relay must hit fast path");
            let full = decode_across_fill_log(log.topics(), log.data.as_ref()).expect("decode");
            assert_eq!(fast, full);
            assert_eq!(
                full.recipient,
                if upd_recip.is_zero() {
                    RECIP
                } else {
                    upd_recip
                }
            );
            assert_eq!(
                full.delivered_amount,
                if upd_amt.is_zero() {
                    U256::from(9_900u64)
                } else {
                    upd_amt
                }
            );

            // Dirty upper byte of `inputToken` (word 0, byte 0): fast path returns None, fallback matches alloy.
            let mut dirty = log.data.to_vec();
            set_byte(&mut dirty, 0, 0xff);
            assert!(try_decode_filled_v3_relay_fast(log.topics(), &dirty).is_none());
            let ref_res =
                raw_sol::FilledV3Relay::decode_raw_log(log.topics().iter().copied(), &dirty);
            let got_res = decode_across_fill_log(log.topics(), &dirty);
            assert_eq!(got_res.is_ok(), ref_res.is_ok());
            if let Ok(got) = got_res {
                assert_eq!(got, full);
            }

            // Truncated data fails closed identically.
            assert!(decode_across_fill_log(log.topics(), prefix(log.data.as_ref(), 16)).is_err());
        }
    }

    #[test]
    fn across_refund_fast_path_wrong_token_deferred_and_fallback_parity() {
        let refund_ev = raw_sol::ExecutedRelayerRefundRoot {
            amountToReturn: U256::from(500u64),
            chainId: U256::from(8453u64),
            refundAmounts: vec![U256::from(100u64), U256::from(250u64)],
            rootBundleId: 7,
            leafId: 3,
            l2TokenAddress: TOK_A,
            refundAddresses: vec![SENDER, RECIP],
            deferredRefunds: false,
            caller: SENDER,
        };
        let log = refund_ev.encode_log_data();
        assert!(matches!(
            try_decode_executed_relayer_refund_fast(log.topics(), log.data.as_ref(), TOK_A, RECIP),
            FastDecode::Decoded(Some(v)) if v == U256::from(250u64)
        ));
        assert_eq!(
            decode_across_refund_for_recipient(log.topics(), log.data.as_ref(), TOK_A, RECIP)
                .expect("refund match"),
            Some(U256::from(250u64))
        );
        assert_eq!(
            decode_across_refund_for_recipient(log.topics(), log.data.as_ref(), TOK_B, RECIP)
                .expect("wrong token early reject"),
            None
        );

        let mut deferred_ev = refund_ev;
        deferred_ev.deferredRefunds = true;
        let def_log = deferred_ev.encode_log_data();
        assert_eq!(
            decode_across_refund_for_recipient(
                def_log.topics(),
                def_log.data.as_ref(),
                TOK_A,
                RECIP
            )
            .expect("deferred reject"),
            None
        );

        // Dirty upper byte on refundAddresses[0] triggers Fallback and still matches RECIP at [1].
        let mut dirty_refund = log.data.to_vec();
        // Head is 6 words (192B); refundAmounts at 192 (32B len + 64B = 96B); refundAddresses at 288 (32B len -> elems at 320).
        set_byte(&mut dirty_refund, 320, 0x01);
        assert!(matches!(
            try_decode_executed_relayer_refund_fast(log.topics(), &dirty_refund, TOK_A, RECIP),
            FastDecode::Fallback
        ));
        assert_eq!(
            decode_across_refund_for_recipient(log.topics(), &dirty_refund, TOK_A, RECIP)
                .expect("dirty fallback decode"),
            Some(U256::from(250u64))
        );
        assert!(
            decode_across_refund_for_recipient(
                log.topics(),
                prefix(log.data.as_ref(), 32),
                TOK_A,
                RECIP
            )
            .is_err()
        );
    }

    #[test]
    fn across_source_deposit_differential_parity() {
        let fd = source_sol::FundsDeposited {
            inputToken: TOK_B.into_word(),
            outputToken: TOK_A.into_word(),
            inputAmount: U256::from(5_000u64),
            outputAmount: U256::from(4_990u64),
            destinationChainId: U256::from(8453u64),
            depositId: U256::from(99u64),
            quoteTimestamp: 100,
            fillDeadline: 200,
            exclusivityDeadline: 0,
            depositor: SENDER.into_word(),
            recipient: RECIP.into_word(),
            exclusiveRelayer: B256::ZERO,
            message: AlloyBytes::from(vec![0xaa; 37]),
        };
        let fd_log = fd.encode_log_data();
        let dec_fd =
            decode_across_source_deposit(fd_log.topics(), fd_log.data.as_ref()).expect("fd");
        assert_eq!(dec_fd.destination_chain_id, 8453);
        assert_eq!(dec_fd.deposit_id, U256::from(99u64));
        assert_eq!(dec_fd.output_token, TOK_A);
        assert_eq!(dec_fd.recipient, RECIP);
        assert_eq!(dec_fd.output_amount, U256::from(4_990u64));
        assert!(
            decode_across_source_deposit(fd_log.topics(), prefix(fd_log.data.as_ref(), 64))
                .is_none()
        );

        let v3fd = source_sol::V3FundsDeposited {
            inputToken: TOK_B,
            outputToken: TOK_A,
            inputAmount: U256::from(5_000u64),
            outputAmount: U256::from(4_990u64),
            destinationChainId: U256::from(8453u64),
            depositId: 77,
            quoteTimestamp: 100,
            fillDeadline: 200,
            exclusivityDeadline: 0,
            depositor: SENDER,
            recipient: RECIP,
            exclusiveRelayer: Address::ZERO,
            message: AlloyBytes::from(vec![0xbb; 64]),
        };
        let v3_log = v3fd.encode_log_data();
        let dec_v3 =
            decode_across_source_deposit(v3_log.topics(), v3_log.data.as_ref()).expect("v3");
        assert_eq!(dec_v3.deposit_id, U256::from(77u64));
        assert_eq!(dec_v3.recipient, RECIP);
    }

    #[test]
    fn everclear_and_op_finalized_differential_parity() {
        let ev_fill = raw_sol::IntentFilled {
            _intentId: REQ_ID,
            _solver: SENDER,
            _receiver: RECIP.into_word(),
            _amountOut: U256::from(123_456u64),
            _queueIdx: U256::from(3u64),
            _intent: raw_sol::EverclearIntent {
                initiator: SENDER.into_word(),
                receiver: RECIP.into_word(),
                inputAsset: TOK_B.into_word(),
                outputAsset: TOK_A.into_word(),
                origin: 1,
                nonce: 9,
                timestamp: U48::from(1_700_000_000u64),
                ttl: U48::from(3600u64),
                amount: U256::from(125_000u64),
                amountOutMin: U256::from(123_000u64),
                destinations: vec![8453, 10],
                data: AlloyBytes::from(vec![0x11; 35]),
            },
        };
        let ec_log = ev_fill.encode_log_data();
        let fast_ec =
            try_decode_everclear_intent_filled_fast(ec_log.topics(), ec_log.data.as_ref())
                .expect("fast ec")
                .expect("fast some");
        let full_ec =
            decode_everclear_event(ec_log.topics(), ec_log.data.as_ref()).expect("full ec");
        assert_eq!(fast_ec, full_ec);
        assert_eq!(full_ec.asset, TOK_A);
        assert_eq!(full_ec.recipient, RECIP);
        assert_eq!(full_ec.amount, U256::from(123_456u64));
        assert!(decode_everclear_event(ec_log.topics(), prefix(ec_log.data.as_ref(), 64)).is_err());

        let erc20_fin = raw_sol::ERC20BridgeFinalized {
            localToken: TOK_A,
            remoteToken: TOK_B,
            from: SENDER,
            to: RECIP,
            amount: U256::from(888u64),
            extraData: AlloyBytes::from(vec![0x22; 19]),
        };
        let e20_log = erc20_fin.encode_log_data();
        let dec_e20 =
            decode_op_bridge_finalized(e20_log.topics(), e20_log.data.as_ref()).expect("e20");
        assert_eq!(dec_e20.local_token, Some(TOK_A));
        assert_eq!(dec_e20.to, RECIP);
        assert_eq!(dec_e20.amount, U256::from(888u64));
        assert!(
            decode_op_bridge_finalized(e20_log.topics(), prefix(e20_log.data.as_ref(), 16))
                .is_err()
        );

        let eth_fin = raw_sol::ETHBridgeFinalized {
            from: SENDER,
            to: RECIP,
            amount: U256::from(999u64),
            extraData: AlloyBytes::new(),
        };
        let eth_log = eth_fin.encode_log_data();
        let dec_eth =
            decode_op_bridge_finalized(eth_log.topics(), eth_log.data.as_ref()).expect("eth");
        assert_eq!(dec_eth.local_token, None);
        assert_eq!(dec_eth.to, RECIP);
        assert_eq!(dec_eth.amount, U256::from(999u64));
    }

    #[test]
    fn ccip_v15_and_v16_source_send_differential_parity() {
        let v16_src = source_sol::CCIPMessageSent {
            destChainSelector: 15_971_525_489_660_198_786,
            sequenceNumber: 12,
            message: source_sol::CcipV16Evm2AnyRampMessage {
                header: source_sol::CcipV16RampMessageHeader {
                    messageId: REQ_ID,
                    sourceChainSelector: 5_009_297_550_715_157_269,
                    destChainSelector: 15_971_525_489_660_198_786,
                    sequenceNumber: 12,
                    nonce: 3,
                },
                sender: SENDER,
                data: AlloyBytes::from(vec![0xaa; 33]),
                receiver: AlloyBytes::from(RECIP.abi_encode()),
                extraArgs: AlloyBytes::from(vec![0xbb; 5]),
                feeToken: Address::ZERO,
                feeTokenAmount: U256::from(100u64),
                feeValueJuels: U256::from(200u64),
                tokenAmounts: vec![source_sol::CcipV16TokenAmt {
                    sourcePoolAddress: SENDER,
                    destTokenAddress: TOK_A,
                    extraData: AlloyBytes::from(vec![0xcc; 17]),
                    amount: U256::from(500u64),
                    destExecData: AlloyBytes::from(vec![0xdd; 32]),
                }],
            },
        };
        let v16_log = v16_src.encode_log_data();
        assert!(matches!(
            try_decode_ccip_v16_source_send_fast(v16_log.topics(), v16_log.data.as_ref()),
            FastDecode::Decoded(Some(r)) if r.message_id == REQ_ID && r.receiver == RECIP
        ));
        let dec_v16 =
            decode_ccip_source_send(v16_log.topics(), v16_log.data.as_ref()).expect("v16");
        assert_eq!(dec_v16.message_id, REQ_ID);
        assert_eq!(
            dec_v16.dest_chain_selector,
            Some(15_971_525_489_660_198_786)
        );
        assert_eq!(dec_v16.source_chain_selector, 5_009_297_550_715_157_269);
        assert_eq!(dec_v16.receiver, RECIP);
        assert!(
            decode_ccip_source_send(v16_log.topics(), prefix(v16_log.data.as_ref(), 64)).is_none()
        );

        let v15_src = source_sol::CCIPSendRequested {
            message: source_sol::CcipV15Evm2EvmMessage {
                sourceChainSelector: 5_009_297_550_715_157_269,
                sender: SENDER,
                receiver: RECIP,
                sequenceNumber: 12,
                gasLimit: U256::from(200_000u64),
                strict: false,
                nonce: 3,
                feeToken: Address::ZERO,
                feeTokenAmount: U256::from(100u64),
                data: AlloyBytes::from(vec![0xee; 9]),
                tokenAmounts: vec![source_sol::CcipTokenAmt {
                    token: TOK_A,
                    amount: U256::from(500u64),
                }],
                sourceTokenData: vec![AlloyBytes::from(vec![0xff; 3])],
                messageId: REQ_ID,
            },
        };
        let v15_log = v15_src.encode_log_data();
        assert!(matches!(
            try_decode_ccip_v15_source_send_fast(v15_log.topics(), v15_log.data.as_ref()),
            FastDecode::Decoded(Some(r)) if r.message_id == REQ_ID && r.receiver == RECIP
        ));
        let dec_v15 =
            decode_ccip_source_send(v15_log.topics(), v15_log.data.as_ref()).expect("v15");
        assert_eq!(dec_v15.dest_chain_selector, None);
        assert_eq!(dec_v15.receiver, RECIP);
    }

    #[test]
    fn ccip_execution_state_v15_and_v16_parity() {
        let exec_v16 = ccip_v16_sol::ExecutionStateChanged {
            sourceChainSelector: 5_009_297_550_715_157_269,
            sequenceNumber: 12,
            messageId: REQ_ID,
            messageHash: B256::repeat_byte(0x44),
            state: 2,
            returnData: AlloyBytes::from(vec![0x01; 45]),
            gasUsed: U256::from(120_000u64),
        };
        let ex16_log = exec_v16.encode_log_data();
        let dec_ex16 =
            decode_ccip_execution_state(ex16_log.topics(), ex16_log.data.as_ref()).expect("ex16");
        assert_eq!(
            dec_ex16.source_chain_selector,
            Some(5_009_297_550_715_157_269)
        );
        assert_eq!(dec_ex16.state, 2);
        assert_eq!(dec_ex16.message_id, REQ_ID);

        let exec_v15 = raw_sol::ExecutionStateChanged {
            sequenceNumber: 12,
            messageId: REQ_ID,
            state: 3,
            returnData: AlloyBytes::new(),
        };
        let ex15_log = exec_v15.encode_log_data();
        let dec_ex15 =
            decode_ccip_execution_state(ex15_log.topics(), ex15_log.data.as_ref()).expect("ex15");
        assert_eq!(dec_ex15.source_chain_selector, None);
        assert_eq!(dec_ex15.state, 3);
        assert!(
            decode_ccip_execution_state(ex15_log.topics(), prefix(ex15_log.data.as_ref(), 8))
                .is_err()
        );
    }

    #[test]
    fn cctp_zero_and_nonzero_mutable_fields_and_source_message_parity() {
        for nonzero_iris in [false, true] {
            let mut body = vec![0u8; 228 + 37];
            copy_into(&mut body, 36, RECIP.into_word().as_slice());
            copy_into(&mut body, 68, &U256::from(5_000_000u64).to_be_bytes::<32>());
            if nonzero_iris {
                copy_into(&mut body, 164, &U256::from(42u64).to_be_bytes::<32>());
                copy_into(&mut body, 196, &U256::from(99_999u64).to_be_bytes::<32>());
            }
            let ev = raw_sol::MessageReceived {
                caller: SENDER,
                sourceDomain: 0,
                nonce: REQ_ID,
                sender: SENDER.into_word(),
                finalityThresholdExecuted: 1000,
                messageBody: AlloyBytes::from(body.clone()),
            };
            let log = ev.encode_log_data();
            let dec = decode_cctp_message_received(log.topics(), log.data.as_ref()).expect("cctp");
            assert_eq!(dec.message_body_hash, alloy_primitives::keccak256(&body));
            assert_eq!(
                dec.legacy_source_burn_body_hash,
                hash_cctp_v2_legacy_source_burn_body(&body)
            );
            assert_eq!(
                dec.immutable_burn_body_hash,
                hash_cctp_v2_immutable_burn_body(&body)
            );
            assert_eq!(dec.burn_mint_recipient, Some(RECIP));
            if nonzero_iris {
                assert_ne!(
                    dec.legacy_source_burn_body_hash,
                    Some(dec.message_body_hash)
                );
            } else {
                assert_eq!(
                    dec.legacy_source_burn_body_hash,
                    Some(dec.message_body_hash)
                );
            }
        }

        let mut msg = vec![0u8; 148 + 228 + 19];
        copy_into(&mut msg, 4, &0u32.to_be_bytes());
        copy_into(&mut msg, 8, &6u32.to_be_bytes());
        copy_into(&mut msg, 12, REQ_ID.as_slice());
        copy_into(&mut msg, 148 + 36, RECIP.into_word().as_slice());
        copy_into(
            &mut msg,
            148 + 68,
            &U256::from(7_000u64).to_be_bytes::<32>(),
        );
        let sent_ev = source_sol::MessageSent {
            message: AlloyBytes::from(msg),
        };
        let sent_log = sent_ev.encode_log_data();
        let dec_sent = decode_cctp_source_message_sent(sent_log.topics(), sent_log.data.as_ref())
            .expect("sent");
        assert_eq!(dec_sent.source_domain, 0);
        assert_eq!(dec_sent.destination_domain, 6);
        assert_eq!(dec_sent.burn_mint_recipient, Some(RECIP));
        assert_eq!(dec_sent.burn_amount, Some(U256::from(7_000u64)));
    }

    #[test]
    fn relay_solver_call_differential_parity() {
        let mut transfer_call = encode_erc20_transfer(RECIP, U256::from(1_000u64)).to_vec();
        transfer_call.extend_from_slice(REQ_ID.as_slice());
        assert_eq!(
            compute_relay_erc20_v3_data_hash(RECIP, U256::from(1_000u64), REQ_ID),
            alloy_primitives::keccak256(&transfer_call)
        );
        let transfer_log = raw_sol::SolverCallExecuted {
            to: TOK_A,
            data: AlloyBytes::from(transfer_call),
            amount: U256::ZERO,
        }
        .encode_log_data();
        assert_eq!(
            decode_relay_erc20_solver_call_v2(transfer_log.topics(), transfer_log.data.as_ref())
                .expect("relay v2")
                .request_id,
            REQ_ID
        );
        assert_eq!(
            decode_relay_source_request_id(transfer_log.topics(), transfer_log.data.as_ref()),
            Some(REQ_ID)
        );

        let mut transfer_from_call =
            encode_erc20_transfer_from(SENDER, RECIP, U256::from(2_000u64)).to_vec();
        transfer_from_call.extend_from_slice(REQ_ID.as_slice());
        let transfer_from_log = raw_sol::SolverCallExecuted {
            to: TOK_A,
            data: AlloyBytes::from(transfer_from_call),
            amount: U256::ZERO,
        }
        .encode_log_data();
        assert_eq!(
            decode_relay_source_request_id(
                transfer_from_log.topics(),
                transfer_from_log.data.as_ref()
            ),
            Some(REQ_ID)
        );

        let native_log = raw_sol::SolverCallExecuted {
            to: RECIP,
            data: AlloyBytes::copy_from_slice(REQ_ID.as_slice()),
            amount: U256::from(5_000u64),
        }
        .encode_log_data();
        assert_eq!(
            decode_relay_native_solver_call(native_log.topics(), native_log.data.as_ref(), REQ_ID),
            Some((RECIP, U256::from(5_000u64)))
        );
        assert_eq!(
            decode_relay_source_request_id(native_log.topics(), native_log.data.as_ref()),
            Some(REQ_ID)
        );
    }

    #[test]
    fn streaming_keccak_superchain_and_op_sent_message_parity() {
        for msg_len in [0usize, 1, 31, 32, 33, 64] {
            let payload: Vec<u8> = (0..msg_len)
                .map(|i| u8::try_from((i * 19 + 7) & 0xff).unwrap_or(0))
                .collect();
            let sc_ev = l2_to_l2_sent_sol::SentMessage {
                destination: U256::from(10u64),
                target: RECIP,
                messageNonce: U256::from(42u64),
                sender: SENDER,
                message: AlloyBytes::from(payload.clone()),
            };
            let sc_log = sc_ev.encode_log_data();
            let sc_dec =
                decode_superchain_sent_message(8453, sc_log.topics(), sc_log.data.as_ref())
                    .expect("superchain");
            let sc_ref = alloy_primitives::keccak256(
                (
                    U256::from(10u64),
                    U256::from(8453u64),
                    U256::from(42u64),
                    SENDER,
                    RECIP,
                    AlloyBytes::from(payload.clone()),
                )
                    .abi_encode(),
            );
            assert_eq!(sc_dec.message_hash, sc_ref, "superchain hash len={msg_len}");

            let op_ev = source_sol::SentMessage {
                target: RECIP,
                sender: SENDER,
                message: AlloyBytes::from(payload.clone()),
                messageNonce: U256::from(77u64),
                gasLimit: U256::from(250_000u64),
            };
            let op_log = op_ev.encode_log_data();
            let ext_val = U256::from(1_000_000_000u64);
            let op_dec =
                decode_op_sent_message_hash(op_log.topics(), op_log.data.as_ref(), ext_val)
                    .expect("op sent");
            let op_ref = alloy_primitives::keccak256(
                source_sol::relayMessageCall {
                    _nonce: U256::from(77u64),
                    _sender: SENDER,
                    _target: RECIP,
                    _value: ext_val,
                    _minGasLimit: U256::from(250_000u64),
                    _message: AlloyBytes::from(payload),
                }
                .abi_encode(),
            );
            assert_eq!(op_dec, op_ref, "op sent hash len={msg_len}");
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies bit-for-bit parity across all 19 bridge calldata encoders and boundary padding lengths"
    )]
    fn direct_calldata_encoders_match_sol_call_bit_for_bit() {
        assert_eq!(
            encode_erc20_approve(RECIP, U256::from(123_456u64)).as_ref(),
            raw_sol::approveCall {
                spender: RECIP,
                amount: U256::from(123_456u64),
            }
            .abi_encode()
            .as_slice()
        );
        assert_eq!(
            encode_erc20_transfer(RECIP, U256::from(777u64)).as_ref(),
            raw_sol::transferCall {
                to: RECIP,
                amount: U256::from(777u64),
            }
            .abi_encode()
            .as_slice()
        );
        assert_eq!(
            encode_erc20_transfer_from(SENDER, RECIP, U256::from(888u64)).as_ref(),
            raw_sol::transferFromCall {
                from: SENDER,
                to: RECIP,
                amount: U256::from(888u64),
            }
            .abi_encode()
            .as_slice()
        );
        assert_eq!(
            encode_erc20_balance_of(RECIP).as_ref(),
            raw_sol::balanceOfCall { account: RECIP }
                .abi_encode()
                .as_slice()
        );
        assert_eq!(
            encode_cctp_v2_used_nonces(REQ_ID).as_ref(),
            raw_sol::usedNoncesCall {
                sourceAndNonce: REQ_ID
            }
            .abi_encode()
            .as_slice()
        );
        assert_eq!(
            encode_hyperlane_transfer_remote(8453, RECIP, U256::from(500u64)).as_ref(),
            raw_sol::transferRemoteCall {
                _destination: 8453,
                _recipient: address_to_b256(RECIP),
                _amountOrId: U256::from(500u64),
            }
            .abi_encode()
            .as_slice()
        );
        assert_eq!(
            encode_hyperlane_quote_gas(8453).as_ref(),
            raw_sol::quoteGasPaymentCall {
                _destinationDomain: 8453
            }
            .abi_encode()
            .as_slice()
        );
        assert_eq!(
            encode_hyperlane_delivered(REQ_ID).as_ref(),
            raw_sol::deliveredCall { _id: REQ_ID }
                .abi_encode()
                .as_slice()
        );
        assert_eq!(
            encode_superchain_send_erc20(TOK_A, RECIP, U256::from(999u64), 10).as_ref(),
            raw_sol::sendERC20Call {
                _token: TOK_A,
                _to: RECIP,
                _amount: U256::from(999u64),
                _chainId: U256::from(10u64),
            }
            .abi_encode()
            .as_slice()
        );
        assert_eq!(
            encode_op_successful_messages(REQ_ID).as_ref(),
            raw_sol::successfulMessagesCall { msgHash: REQ_ID }
                .abi_encode()
                .as_slice()
        );

        let cctp_p = CctpV2BurnParams {
            amount: U256::from(5_000_000u64),
            destination_domain: 6,
            mint_recipient: RECIP,
            burn_token: TOK_A,
            destination_caller: SENDER,
            max_fee: U256::from(250u64),
            min_finality_threshold: 1000,
        };
        assert_eq!(
            encode_cctp_v2_deposit_for_burn(&cctp_p).as_ref(),
            raw_sol::depositForBurnCall {
                amount: cctp_p.amount,
                destinationDomain: cctp_p.destination_domain,
                mintRecipient: address_to_b256(cctp_p.mint_recipient),
                burnToken: cctp_p.burn_token,
                destinationCaller: address_to_b256(cctp_p.destination_caller),
                maxFee: cctp_p.max_fee,
                minFinalityThreshold: cctp_p.min_finality_threshold,
            }
            .abi_encode()
            .as_slice()
        );

        // Dynamic-length encoders across boundary padding lengths (0, 1, 31, 32, 33, 65).
        for len in [0usize, 1, 31, 32, 33, 65] {
            let payload: Vec<u8> = (0..len)
                .map(|i| u8::try_from((i * 29 + 3) & 0xff).unwrap_or(0))
                .collect();
            let payload_b = Bytes::from(payload.clone());

            let across_p = AcrossV3DepositParams {
                depositor: SENDER,
                recipient: RECIP,
                input_token: TOK_A,
                output_token: TOK_B,
                input_amount: U256::from(1_000u64),
                output_amount: U256::from(990u64),
                destination_chain_id: 8453,
                exclusive_relayer: Address::ZERO,
                quote_timestamp: 100,
                fill_deadline: 200,
                exclusivity_parameter: 10,
                message: payload_b.clone(),
            };
            assert_eq!(
                encode_across_deposit_v3(&across_p).as_ref(),
                raw_sol::depositV3Call {
                    depositor: across_p.depositor,
                    recipient: across_p.recipient,
                    inputToken: across_p.input_token,
                    outputToken: across_p.output_token,
                    inputAmount: across_p.input_amount,
                    outputAmount: across_p.output_amount,
                    destinationChainId: U256::from(across_p.destination_chain_id),
                    exclusiveRelayer: across_p.exclusive_relayer,
                    quoteTimestamp: across_p.quote_timestamp,
                    fillDeadline: across_p.fill_deadline,
                    exclusivityParameter: across_p.exclusivity_parameter,
                    message: AlloyBytes::from(payload.clone()),
                }
                .abi_encode()
                .as_slice()
            );

            assert_eq!(
                encode_cctp_v2_receive_message(payload_b.clone(), Bytes::from(vec![0x77; len + 3]))
                    .as_ref(),
                raw_sol::receiveMessageCall {
                    message: AlloyBytes::from(payload.clone()),
                    attestation: AlloyBytes::from(vec![0x77; len + 3]),
                }
                .abi_encode()
                .as_slice()
            );

            let sg_p = StargateV2SendParams {
                dst_eid: 30184,
                recipient: RECIP,
                amount_ld: U256::from(5_000u64),
                min_amount_ld: U256::from(4_900u64),
                extra_options: payload_b.clone(),
                compose_msg: Bytes::from(vec![0x55; len / 2]),
                oft_cmd: Bytes::from(vec![0x01; len % 3]),
                native_fee_wei: U256::from(12_345u64),
                refund_address: SENDER,
            };
            let sg_sol = raw_sol::SendParam {
                dstEid: sg_p.dst_eid,
                to: address_to_b256(sg_p.recipient),
                amountLD: sg_p.amount_ld,
                minAmountLD: sg_p.min_amount_ld,
                extraOptions: AlloyBytes::from(payload.clone()),
                composeMsg: AlloyBytes::from(vec![0x55; len / 2]),
                oftCmd: AlloyBytes::from(vec![0x01; len % 3]),
            };
            assert_eq!(
                encode_stargate_v2_send(&sg_p).as_ref(),
                raw_sol::sendCall {
                    _sendParam: sg_sol.clone(),
                    _fee: raw_sol::MessagingFee {
                        nativeFee: sg_p.native_fee_wei,
                        lzTokenFee: U256::ZERO,
                    },
                    _refundAddress: sg_p.refund_address,
                }
                .abi_encode()
                .as_slice()
            );
            assert_eq!(
                encode_stargate_v2_quote_send(&sg_p).as_ref(),
                raw_sol::quoteSendCall {
                    _sendParam: sg_sol,
                    _payInLzToken: false,
                }
                .abi_encode()
                .as_slice()
            );

            let link_params = CcipSendParams {
                destination_chain_selector: 15_971_525_489_660_198_786,
                receiver: RECIP,
                token: TOK_A,
                amount: U256::from(42_000u64),
                fee_token: TOK_B,
                extra_args: payload_b.clone(),
            };
            let ccip_msg = raw_sol::EVM2AnyMessage {
                receiver: AlloyBytes::from(link_params.receiver.abi_encode()),
                data: AlloyBytes::new(),
                tokenAmounts: vec![raw_sol::EVMTokenAmount {
                    token: link_params.token,
                    amount: link_params.amount,
                }],
                feeToken: link_params.fee_token,
                extraArgs: AlloyBytes::from(payload.clone()),
            };
            assert_eq!(
                encode_ccip_send(&link_params).as_ref(),
                raw_sol::ccipSendCall {
                    destinationChainSelector: link_params.destination_chain_selector,
                    message: ccip_msg.clone(),
                }
                .abi_encode()
                .as_slice()
            );
            assert_eq!(
                encode_ccip_get_fee(&link_params).as_ref(),
                raw_sol::getFeeCall {
                    destinationChainSelector: link_params.destination_chain_selector,
                    message: ccip_msg,
                }
                .abi_encode()
                .as_slice()
            );

            let ec_p = EverclearIntentParams {
                destinations: if len == 0 {
                    vec![]
                } else {
                    vec![8453, 10, 42161]
                },
                receiver: RECIP,
                input_asset: TOK_A,
                output_asset: TOK_B,
                amount: U256::from(100_000u64),
                amount_out_min: U256::from(99_000u64),
                ttl_secs: 7200,
                data: payload_b.clone(),
            };
            assert_eq!(
                encode_everclear_new_intent(&ec_p)
                    .expect("ec encode")
                    .as_ref(),
                raw_sol::newIntentCall {
                    _destinations: ec_p.destinations.clone(),
                    _receiver: address_to_b256(ec_p.receiver),
                    _inputAsset: ec_p.input_asset,
                    _outputAsset: address_to_b256(ec_p.output_asset),
                    _amount: ec_p.amount,
                    _amountOutMin: ec_p.amount_out_min,
                    _ttl: U48::from(ec_p.ttl_secs),
                    _data: AlloyBytes::from(payload.clone()),
                }
                .abi_encode()
                .as_slice()
            );

            assert_eq!(
                encode_op_stack_bridge_erc20_to(
                    TOK_A,
                    TOK_B,
                    RECIP,
                    U256::from(1234u64),
                    200_000,
                    payload_b.clone()
                )
                .as_ref(),
                raw_sol::bridgeERC20ToCall {
                    _localToken: TOK_A,
                    _remoteToken: TOK_B,
                    _to: RECIP,
                    _amount: U256::from(1234u64),
                    _minGasLimit: 200_000,
                    _extraData: AlloyBytes::from(payload.clone()),
                }
                .abi_encode()
                .as_slice()
            );
            assert_eq!(
                encode_op_stack_bridge_eth_to(RECIP, 150_000, payload_b).as_ref(),
                raw_sol::bridgeETHToCall {
                    _to: RECIP,
                    _minGasLimit: 150_000,
                    _extraData: AlloyBytes::from(payload),
                }
                .abi_encode()
                .as_slice()
            );
        }

        // Relay multicall ERC-20 and native ETH parity.
        let mut expected_tf =
            encode_erc20_transfer_from(SENDER, RECIP, U256::from(5_000u64)).to_vec();
        expected_tf.extend_from_slice(REQ_ID.as_slice());
        assert_eq!(
            encode_relay_multicall(RECIP, Some(TOK_A), U256::from(5_000u64), SENDER, REQ_ID)
                .as_ref(),
            raw_sol::multicallCall {
                calls: vec![raw_sol::RelayCall {
                    target: TOK_A,
                    allowFailure: false,
                    value: U256::ZERO,
                    callData: AlloyBytes::from(expected_tf),
                }],
                refundTo: SENDER,
                nftRecipient: SENDER,
            }
            .abi_encode()
            .as_slice()
        );
        assert_eq!(
            encode_relay_multicall(RECIP, None, U256::from(5_000u64), SENDER, REQ_ID).as_ref(),
            raw_sol::multicallCall {
                calls: vec![raw_sol::RelayCall {
                    target: RECIP,
                    allowFailure: false,
                    value: U256::from(5_000u64),
                    callData: AlloyBytes::copy_from_slice(REQ_ID.as_slice()),
                }],
                refundTo: SENDER,
                nftRecipient: SENDER,
            }
            .abi_encode()
            .as_slice()
        );
    }

    #[test]
    fn fast_event_decoders_and_fallbacks_match_alloy_sol_types() {
        // Across v3.5+ FilledRelay fast path + dirty-padding fallback + non-EVM rejection.
        let fr = raw_sol::FilledRelay {
            inputToken: TOK_B.into_word(),
            outputToken: TOK_A.into_word(),
            inputAmount: U256::from(10_000u64),
            outputAmount: U256::from(9_900u64),
            repaymentChainId: U256::from(1u64),
            originChainId: U256::from(10u64),
            depositId: U256::from(777u64),
            fillDeadline: 1_800_000_000,
            exclusivityDeadline: 0,
            exclusiveRelayer: B256::ZERO,
            relayer: SENDER.into_word(),
            depositor: SENDER.into_word(),
            recipient: RECIP.into_word(),
            messageHash: REQ_ID,
            relayExecutionInfo: raw_sol::RelayExecutionEventInfo {
                updatedRecipient: SENDER.into_word(),
                updatedMessageHash: B256::ZERO,
                updatedOutputAmount: U256::from(9_950u64),
                fillType: 1,
            },
        };
        let fr_log = fr.encode_log_data();
        let fr_fast = try_decode_filled_relay_fast(fr_log.topics(), fr_log.data.as_ref())
            .expect("fast ok")
            .expect("fast hit");
        let fr_full = decode_across_fill_log(fr_log.topics(), fr_log.data.as_ref()).expect("full");
        assert_eq!(fr_fast, fr_full);
        assert_eq!(fr_full.origin_chain_id, 10);
        assert_eq!(fr_full.recipient, SENDER);
        assert_eq!(fr_full.delivered_amount, U256::from(9_950u64));
        assert!(decode_across_fill_log(fr_log.topics(), prefix(fr_log.data.as_ref(), 64)).is_err());

        // Everclear IntentAdded fast path + zero-copy data skip + non-EVM outputAsset handling.
        let ia = source_sol::IntentAdded {
            _intentId: REQ_ID,
            _queueIdx: U256::from(5u64),
            _intent: source_sol::EverclearSourceIntent {
                initiator: SENDER.into_word(),
                receiver: RECIP.into_word(),
                inputAsset: TOK_B.into_word(),
                outputAsset: TOK_A.into_word(),
                origin: 1,
                nonce: 42,
                timestamp: U48::from(1_700_000_000u64),
                ttl: U48::from(3600u64),
                amount: U256::from(100_000u64),
                amountOutMin: U256::from(99_000u64),
                destinations: vec![8453, 10],
                data: AlloyBytes::from(vec![0xaa; 131]),
            },
        };
        let ia_log = ia.encode_log_data();
        assert!(matches!(
            try_decode_everclear_source_intent_fast(ia_log.topics(), ia_log.data.as_ref()),
            FastDecode::Decoded(Some(ref r)) if r.intent_id == REQ_ID && r.destinations == [8453, 10]
        ));
        let ia_dec =
            decode_everclear_source_intent(ia_log.topics(), ia_log.data.as_ref()).expect("ia");
        assert_eq!(ia_dec.output_asset, Some(TOK_A));
        assert!(
            decode_everclear_source_intent(ia_log.topics(), prefix(ia_log.data.as_ref(), 32))
                .is_none()
        );

        // CCTP DepositForBurn fast path + hookData zero-copy skip.
        let dfb = source_sol::DepositForBurn {
            burnToken: TOK_A,
            amount: U256::from(2_000_000u64),
            depositor: SENDER,
            mintRecipient: RECIP.into_word(),
            destinationDomain: 6,
            destinationTokenMessenger: SENDER.into_word(),
            destinationCaller: B256::ZERO,
            maxFee: U256::from(500u64),
            minFinalityThreshold: 1000,
            hookData: AlloyBytes::from(vec![0xbb; 257]),
        };
        let dfb_log = dfb.encode_log_data();
        assert!(matches!(
            try_decode_cctp_source_deposit_for_burn_fast(dfb_log.topics(), dfb_log.data.as_ref()),
            FastDecode::Decoded(Some((6, r, a))) if r == RECIP && a == U256::from(2_000_000u64)
        ));
        assert_eq!(
            decode_cctp_source_deposit_for_burn(dfb_log.topics(), dfb_log.data.as_ref()),
            Some((6, RECIP, U256::from(2_000_000u64)))
        );
        assert!(
            decode_cctp_source_deposit_for_burn(
                dfb_log.topics(),
                prefix(dfb_log.data.as_ref(), 64)
            )
            .is_none()
        );

        // Return value fast paths + error parity.
        let u256_bytes = U256::from(987_654_321u64).to_be_bytes::<32>();
        assert_eq!(
            decode_u256_return(BridgeProtocol::AcrossV3, &u256_bytes).expect("u256"),
            U256::from(987_654_321u64)
        );
        assert!(decode_u256_return(BridgeProtocol::AcrossV3, &[0u8; 16]).is_err());
        let mut bool_true = [0u8; 32];
        set_byte(&mut bool_true, 31, 1);
        assert!(decode_bool_return(BridgeProtocol::AcrossV3, &bool_true).expect("bool true"));
        assert!(!decode_bool_return(BridgeProtocol::AcrossV3, &[0u8; 32]).expect("bool false"));
    }

    #[test]
    fn result_event_decoders_reject_missing_and_mismatched_topic0_zero_alloc() {
        let wrong = [B256::repeat_byte(0xAA), B256::ZERO, B256::ZERO, B256::ZERO];
        let empty: &[B256] = &[];
        let data = [0u8; 128];

        let assert_borrowed_err = |res: Result<(), BridgeError>, expected_proto: BridgeProtocol| {
            assert!(
                matches!(
                    res,
                    Err(BridgeError::AbiDecode {
                        protocol,
                        detail: std::borrow::Cow::Borrowed(_),
                    }) if protocol == expected_proto
                ),
                "expected static zero-alloc BridgeError::AbiDecode({expected_proto:?}), got {res:?}"
            );
        };

        for topics in [empty, &wrong[..]] {
            assert_borrowed_err(
                decode_cctp_message_received_raw(topics, &data).map(|_| ()),
                BridgeProtocol::CctpV2,
            );
            assert_borrowed_err(
                decode_cctp_message_received(topics, &data).map(|_| ()),
                BridgeProtocol::CctpV2,
            );
            assert_borrowed_err(
                decode_cctp_mint_and_withdraw(topics, &data).map(|_| ()),
                BridgeProtocol::CctpV2,
            );
            assert_borrowed_err(
                decode_stargate_oft_received(topics, &data).map(|_| ()),
                BridgeProtocol::StargateV2,
            );
            assert_borrowed_err(
                decode_ccip_execution_state(topics, &data).map(|_| ()),
                BridgeProtocol::ChainlinkCcip,
            );
            assert_borrowed_err(
                decode_erc20_transfer(BridgeProtocol::Relay, topics, &data).map(|_| ()),
                BridgeProtocol::Relay,
            );
            assert_borrowed_err(
                decode_relay_native_transfer(topics, &data).map(|_| ()),
                BridgeProtocol::Relay,
            );
            assert_borrowed_err(
                decode_hyperlane_process_id(topics, &data).map(|_| ()),
                BridgeProtocol::Hyperlane,
            );
            assert_borrowed_err(
                decode_hyperlane_received_transfer(topics, &data).map(|_| ()),
                BridgeProtocol::Hyperlane,
            );
            assert_borrowed_err(
                decode_superchain_relayed_message(topics, &data).map(|_| ()),
                BridgeProtocol::SuperchainErc20,
            );
            assert_borrowed_err(
                decode_superchain_relay_erc20(topics, &data).map(|_| ()),
                BridgeProtocol::SuperchainErc20,
            );
            assert_borrowed_err(
                decode_op_relayed_message(BridgeProtocol::NativeOpStack, topics, &data).map(|_| ()),
                BridgeProtocol::NativeOpStack,
            );
        }

        // Verify matching-topic0 malformed logs still enter decode_raw_log fallback cleanly.
        assert!(matches!(
            decode_erc20_transfer(
                BridgeProtocol::Relay,
                &[raw_sol::Transfer::SIGNATURE_HASH],
                &[]
            ),
            Err(BridgeError::AbiDecode {
                protocol: BridgeProtocol::Relay,
                ..
            })
        ));
        assert!(matches!(
            decode_ccip_execution_state(&[raw_sol::ExecutionStateChanged::SIGNATURE_HASH], &[]),
            Err(BridgeError::AbiDecode {
                protocol: BridgeProtocol::ChainlinkCcip,
                ..
            })
        ));
    }
}
