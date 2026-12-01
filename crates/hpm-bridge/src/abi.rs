//! Exact Solidity ABI encoders and event/view decoders (`alloy-sol-types`) matching
//! `contracts/manifest.toml` and `contracts/abis/bridges/*.json` 1:1.

use alloy_primitives::{Address, B256, Bytes as AlloyBytes, U256, aliases::U48};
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
    if word.0.get(..12)?.iter().any(|&b| b != 0) {
        return None;
    }
    Some(Address::from_word(word))
}

/// Encodes ERC-20 `approve(spender, amount)`.
#[must_use]
pub fn encode_erc20_approve(spender: Address, amount: U256) -> Bytes {
    Bytes::from(raw_sol::approveCall { spender, amount }.abi_encode())
}

/// Encodes ERC-20 `transfer(to, amount)`.
#[must_use]
pub fn encode_erc20_transfer(to: Address, amount: U256) -> Bytes {
    Bytes::from(raw_sol::transferCall { to, amount }.abi_encode())
}

/// Encodes ERC-20 `transferFrom(from, to, amount)`.
#[must_use]
pub fn encode_erc20_transfer_from(from: Address, to: Address, amount: U256) -> Bytes {
    Bytes::from(raw_sol::transferFromCall { from, to, amount }.abi_encode())
}

/// Encodes ERC-20 `balanceOf(account)`.
#[must_use]
pub fn encode_erc20_balance_of(account: Address) -> Bytes {
    Bytes::from(raw_sol::balanceOfCall { account }.abi_encode())
}

/// Decodes an ABI-encoded `uint256` return value.
///
/// # Errors
///
/// Returns [`BridgeError::AbiDecode`] if `raw` is not a valid 32-byte `uint256`.
pub fn decode_u256_return(protocol: BridgeProtocol, raw: &[u8]) -> Result<U256, BridgeError> {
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
    Bytes::from(
        raw_sol::depositV3Call {
            depositor: p.depositor,
            recipient: p.recipient,
            inputToken: p.input_token,
            outputToken: p.output_token,
            inputAmount: p.input_amount,
            outputAmount: p.output_amount,
            destinationChainId: U256::from(p.destination_chain_id),
            exclusiveRelayer: p.exclusive_relayer,
            quoteTimestamp: p.quote_timestamp,
            fillDeadline: p.fill_deadline,
            exclusivityParameter: p.exclusivity_parameter,
            message: AlloyBytes::from(p.message.clone()),
        }
        .abi_encode(),
    )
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
    Bytes::from(
        raw_sol::depositForBurnCall {
            amount: p.amount,
            destinationDomain: p.destination_domain,
            mintRecipient: address_to_b256(p.mint_recipient),
            burnToken: p.burn_token,
            destinationCaller: address_to_b256(p.destination_caller),
            maxFee: p.max_fee,
            minFinalityThreshold: p.min_finality_threshold,
        }
        .abi_encode(),
    )
}

/// Pure calldata encoder for `CCTPV2MessageTransmitter.receiveMessage(message, attestation)`
/// (used ONLY in explicit opt-in self-relay mode; makes ZERO outbound HTTP calls).
#[must_use]
pub fn encode_cctp_v2_receive_message(message: Bytes, attestation: Bytes) -> Bytes {
    Bytes::from(
        raw_sol::receiveMessageCall {
            message: AlloyBytes::from(message),
            attestation: AlloyBytes::from(attestation),
        }
        .abi_encode(),
    )
}

/// Encodes `CCTPV2MessageTransmitter.usedNonces(sourceAndNonce)` view probe.
#[must_use]
pub fn encode_cctp_v2_used_nonces(source_and_nonce: B256) -> Bytes {
    Bytes::from(
        raw_sol::usedNoncesCall {
            sourceAndNonce: source_and_nonce,
        }
        .abi_encode(),
    )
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

/// Decodes CCTP v2 `MessageReceived` log.
///
/// # Errors
///
/// Returns [`BridgeError::AbiDecode`] on decode failure.
pub fn decode_cctp_message_received(
    topics: &[B256],
    data: &[u8],
) -> Result<DecodedCctpMessageReceived, BridgeError> {
    let ev =
        raw_sol::MessageReceived::decode_raw_log(topics.iter().copied(), data).map_err(|e| {
            BridgeError::AbiDecode {
                protocol: BridgeProtocol::CctpV2,
                detail: e.to_string().into(),
            }
        })?;
    let body = ev.messageBody.as_ref();
    Ok(DecodedCctpMessageReceived {
        source_domain: ev.sourceDomain,
        nonce: ev.nonce,
        finality_threshold_executed: ev.finalityThresholdExecuted,
        message_body_hash: alloy_primitives::keccak256(body),
        legacy_source_burn_body_hash: hash_cctp_v2_legacy_source_burn_body(body),
        immutable_burn_body_hash: hash_cctp_v2_immutable_burn_body(body),
        burn_mint_recipient: decode_cctp_v2_burn_mint_recipient(body),
    })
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

/// Encodes `StargateV2Pool.send(SendParam, MessagingFee, refundAddress)`.
#[must_use]
pub fn encode_stargate_v2_send(p: &StargateV2SendParams) -> Bytes {
    let send_param = raw_sol::SendParam {
        dstEid: p.dst_eid,
        to: address_to_b256(p.recipient),
        amountLD: p.amount_ld,
        minAmountLD: p.min_amount_ld,
        extraOptions: AlloyBytes::from(p.extra_options.clone()),
        composeMsg: AlloyBytes::from(p.compose_msg.clone()),
        oftCmd: AlloyBytes::from(p.oft_cmd.clone()),
    };
    let fee = raw_sol::MessagingFee {
        nativeFee: p.native_fee_wei,
        lzTokenFee: U256::ZERO,
    };
    Bytes::from(
        raw_sol::sendCall {
            _sendParam: send_param,
            _fee: fee,
            _refundAddress: p.refund_address,
        }
        .abi_encode(),
    )
}

/// Encodes `StargateV2Pool.quoteSend(SendParam, false)` for pure-RPC fee quoting.
#[must_use]
pub fn encode_stargate_v2_quote_send(p: &StargateV2SendParams) -> Bytes {
    let send_param = raw_sol::SendParam {
        dstEid: p.dst_eid,
        to: address_to_b256(p.recipient),
        amountLD: p.amount_ld,
        minAmountLD: p.min_amount_ld,
        extraOptions: AlloyBytes::from(p.extra_options.clone()),
        composeMsg: AlloyBytes::from(p.compose_msg.clone()),
        oftCmd: AlloyBytes::from(p.oft_cmd.clone()),
    };
    Bytes::from(
        raw_sol::quoteSendCall {
            _sendParam: send_param,
            _payInLzToken: false,
        }
        .abi_encode(),
    )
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

/// Encodes `CCIPRouter.ccipSend(destinationChainSelector, EVM2AnyMessage)`.
#[must_use]
pub fn encode_ccip_send(p: &CcipSendParams) -> Bytes {
    let msg = raw_sol::EVM2AnyMessage {
        receiver: AlloyBytes::from(p.receiver.abi_encode()),
        data: AlloyBytes::new(),
        tokenAmounts: vec![raw_sol::EVMTokenAmount {
            token: p.token,
            amount: p.amount,
        }],
        feeToken: p.fee_token,
        extraArgs: AlloyBytes::from(p.extra_args.clone()),
    };
    Bytes::from(
        raw_sol::ccipSendCall {
            destinationChainSelector: p.destination_chain_selector,
            message: msg,
        }
        .abi_encode(),
    )
}

/// Encodes `CCIPRouter.getFee(destinationChainSelector, EVM2AnyMessage)` for pure-RPC quoting.
#[must_use]
pub fn encode_ccip_get_fee(p: &CcipSendParams) -> Bytes {
    let msg = raw_sol::EVM2AnyMessage {
        receiver: AlloyBytes::from(p.receiver.abi_encode()),
        data: AlloyBytes::new(),
        tokenAmounts: vec![raw_sol::EVMTokenAmount {
            token: p.token,
            amount: p.amount,
        }],
        feeToken: p.fee_token,
        extraArgs: AlloyBytes::from(p.extra_args.clone()),
    };
    Bytes::from(
        raw_sol::getFeeCall {
            destinationChainSelector: p.destination_chain_selector,
            message: msg,
        }
        .abi_encode(),
    )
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
    let ev = raw_sol::ExecutionStateChanged::decode_raw_log(topics.iter().copied(), data).map_err(
        |e| BridgeError::AbiDecode {
            protocol: BridgeProtocol::ChainlinkCcip,
            detail: e.to_string().into(),
        },
    )?;
    Ok(DecodedCcipExecutionState {
        source_chain_selector: None,
        sequence_number: ev.sequenceNumber,
        message_id: ev.messageId,
        state: ev.state,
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
    let ttl = U48::try_from(p.ttl_secs)
        .map_err(|_| BridgeError::InvalidQuoteRequest("Everclear ttl exceeds uint48".into()))?;
    Ok(Bytes::from(
        raw_sol::newIntentCall {
            _destinations: p.destinations.clone(),
            _receiver: address_to_b256(p.receiver),
            _inputAsset: p.input_asset,
            _outputAsset: address_to_b256(p.output_asset),
            _amount: p.amount,
            _amountOutMin: p.amount_out_min,
            _ttl: ttl,
            _data: AlloyBytes::from(p.data.clone()),
        }
        .abi_encode(),
    ))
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
    let call = src_token.map_or_else(
        || raw_sol::RelayCall {
            target: depository,
            allowFailure: false,
            value: amount,
            callData: AlloyBytes::copy_from_slice(intent_tag.as_slice()),
        },
        |token| {
            let mut transfer_bytes =
                encode_erc20_transfer_from(refund_to, depository, amount).to_vec();
            transfer_bytes.extend_from_slice(intent_tag.as_slice());
            raw_sol::RelayCall {
                target: token,
                allowFailure: false,
                value: U256::ZERO,
                callData: AlloyBytes::from(transfer_bytes),
            }
        },
    );
    Bytes::from(
        raw_sol::multicallCall {
            calls: vec![call],
            refundTo: refund_to,
            nftRecipient: refund_to,
        }
        .abi_encode(),
    )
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

/// Strictly decodes a Relay Router v2 `SolverCallExecuted(address, bytes, uint256)` event whose
/// calldata is the exact 100-byte Relay-tagged ERC-20 `transfer(recipient, amount) || request_id`
/// payload (`R2-M2`).
#[must_use]
pub fn decode_relay_erc20_solver_call_v2(
    topics: &[B256],
    data: &[u8],
) -> Option<DecodedRelayErc20Fulfillment> {
    if topics.first() != Some(&raw_sol::SolverCallExecuted::SIGNATURE_HASH) {
        return None;
    }
    let ev = raw_sol::SolverCallExecuted::decode_raw_log(topics.iter().copied(), data).ok()?;
    let call = ev.data.as_ref();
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
        token: ev.to,
        recipient,
        amount,
        request_id,
    })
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
    let transfer_bytes = encode_erc20_transfer(recipient, amount);
    if transfer_bytes.len() == 68 {
        let (head, tail) = payload.split_at_mut(68);
        head.copy_from_slice(&transfer_bytes);
        tail.copy_from_slice(request_id.as_slice());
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
        let ev = raw_sol::SolverCallExecuted::decode_raw_log(topics.iter().copied(), data).ok()?;
        if ev.amount.is_zero() || ev.data.as_ref() != expected_request_id.as_slice() {
            return None;
        }
        return Some((ev.to, ev.amount));
    }
    if sig_topic == relay_v3_sol::SolverCallExecuted::SIGNATURE_HASH {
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

/// Strictly extracts a Relay source `request_id` from a source-chain `SolverCallExecuted` log (`R2-B3`).
///
/// Accepts exact 132-byte ERC-20 `transferFrom(sender, depository, amount) || request_id`,
/// legacy 100-byte ERC-20 `transfer(depository, amount) || request_id`, or exact 32-byte native
/// `data == request_id` emitted during `RelayRouter.multicall`.
#[must_use]
pub fn decode_relay_source_request_id(topics: &[B256], data: &[u8]) -> Option<B256> {
    if let Some(erc20) = decode_relay_erc20_solver_call_v2(topics, data) {
        return Some(erc20.request_id);
    }
    if topics.first() != Some(&raw_sol::SolverCallExecuted::SIGNATURE_HASH) {
        return None;
    }
    let ev = raw_sol::SolverCallExecuted::decode_raw_log(topics.iter().copied(), data).ok()?;
    let call = ev.data.as_ref();
    if call.len() == 132 && call.get(..4) == Some(ERC20_TRANSFER_FROM_SELECTOR_BYTES.as_slice()) {
        let _from = b256_to_address_strict(B256::from_slice(call.get(4..36)?))?;
        let _to = b256_to_address_strict(B256::from_slice(call.get(36..68)?))?;
        let amount = U256::from_be_slice(call.get(68..100)?);
        let req_id = B256::from_slice(call.get(100..132)?);
        if !amount.is_zero() && !req_id.is_zero() {
            return Some(req_id);
        }
        return None;
    }
    if call.len() == 32 && !ev.amount.is_zero() {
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
    if topics.first() != Some(&source_sol::MessageSent::SIGNATURE_HASH) {
        return None;
    }
    let ev = source_sol::MessageSent::decode_raw_log(topics.iter().copied(), data).ok()?;
    let msg = ev.message.as_ref();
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

/// Decodes Circle CCTP v2 `DepositForBurn` returning `(destination_domain, mint_recipient, amount)`.
#[must_use]
pub fn decode_cctp_source_deposit_for_burn(
    topics: &[B256],
    data: &[u8],
) -> Option<(u32, Address, U256)> {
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

/// Decodes Chainlink CCIP source `CCIPSendRequested` (v1.5) or `CCIPMessageSent` (v1.6+, `R2-B3`, `R4-B2`).
#[must_use]
pub fn decode_ccip_source_send(topics: &[B256], data: &[u8]) -> Option<DecodedCcipSourceSend> {
    let sig = *topics.first()?;
    if sig == source_sol::CCIPMessageSent::SIGNATURE_HASH {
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

/// Decodes Everclear `IntentAdded` (`R2-B3`).
#[must_use]
pub fn decode_everclear_source_intent(
    topics: &[B256],
    data: &[u8],
) -> Option<DecodedEverclearSourceIntent> {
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

/// Decodes `L2ToL2CrossDomainMessenger.SentMessage` and computes canonical `messageHash` (`R2-B3`).
#[must_use]
pub fn decode_superchain_sent_message(
    source_chain_id: u64,
    topics: &[B256],
    data: &[u8],
) -> Option<DecodedSuperchainSentMessage> {
    if topics.first() != Some(&l2_to_l2_sent_sol::SentMessage::SIGNATURE_HASH) {
        return None;
    }
    let ev = l2_to_l2_sent_sol::SentMessage::decode_raw_log(topics.iter().copied(), data).ok()?;
    let destination_chain_id = u64::try_from(ev.destination).ok()?;
    let encoded = (
        ev.destination,
        U256::from(source_chain_id),
        ev.messageNonce,
        ev.sender,
        ev.target,
        ev.message,
    )
        .abi_encode();
    let message_hash = alloy_primitives::keccak256(encoded);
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
    if topics.first() != Some(&source_sol::SendERC20::SIGNATURE_HASH) {
        return None;
    }
    let ev = source_sol::SendERC20::decode_raw_log(topics.iter().copied(), data).ok()?;
    let dest = u64::try_from(ev.destination).ok()?;
    Some((ev.token, ev.to, ev.amount, dest))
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
    if topics.first() != Some(&source_sol::SentMessage::SIGNATURE_HASH) {
        return None;
    }
    let ev = source_sol::SentMessage::decode_raw_log(topics.iter().copied(), data).ok()?;
    let relay_calldata = source_sol::relayMessageCall {
        _nonce: ev.messageNonce,
        _sender: ev.sender,
        _target: ev.target,
        _value: extension_value,
        _minGasLimit: ev.gasLimit,
        _message: ev.message,
    }
    .abi_encode();
    Some(alloy_primitives::keccak256(relay_calldata))
}

/// Decodes OP Stack `SentMessageExtension1(sender, value)`, returning `value` (`R2-B3`).
#[must_use]
pub fn decode_op_sent_message_extension(topics: &[B256], data: &[u8]) -> Option<U256> {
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
    Bytes::from(
        raw_sol::transferRemoteCall {
            _destination: destination_domain,
            _recipient: address_to_b256(recipient),
            _amountOrId: amount,
        }
        .abi_encode(),
    )
}

/// Encodes `HypERC20.quoteGasPayment(destinationDomain)`.
#[must_use]
pub fn encode_hyperlane_quote_gas(destination_domain: u32) -> Bytes {
    Bytes::from(
        raw_sol::quoteGasPaymentCall {
            _destinationDomain: destination_domain,
        }
        .abi_encode(),
    )
}

/// Encodes Hyperlane `Mailbox.delivered(messageId)` view probe.
#[must_use]
pub fn encode_hyperlane_delivered(message_id: B256) -> Bytes {
    Bytes::from(raw_sol::deliveredCall { _id: message_id }.abi_encode())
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
    Bytes::from(
        raw_sol::sendERC20Call {
            _token: token,
            _to: to,
            _amount: amount,
            _chainId: U256::from(dst_chain_id),
        }
        .abi_encode(),
    )
}

/// Encodes `L1StandardBridge/L2StandardBridge.bridgeERC20To(...)`.
#[must_use]
pub fn encode_op_stack_bridge_erc20_to(
    local_token: Address,
    remote_token: Address,
    to: Address,
    amount: U256,
    min_gas_limit: u32,
    extra_data: Bytes,
) -> Bytes {
    Bytes::from(
        raw_sol::bridgeERC20ToCall {
            _localToken: local_token,
            _remoteToken: remote_token,
            _to: to,
            _amount: amount,
            _minGasLimit: min_gas_limit,
            _extraData: AlloyBytes::from(extra_data),
        }
        .abi_encode(),
    )
}

/// Encodes `L1StandardBridge/L2StandardBridge.bridgeETHTo(...)`.
#[must_use]
pub fn encode_op_stack_bridge_eth_to(to: Address, min_gas_limit: u32, extra_data: Bytes) -> Bytes {
    Bytes::from(
        raw_sol::bridgeETHToCall {
            _to: to,
            _minGasLimit: min_gas_limit,
            _extraData: AlloyBytes::from(extra_data),
        }
        .abi_encode(),
    )
}

/// Encodes `CrossDomainMessenger.successfulMessages(msgHash)` view probe.
#[must_use]
pub fn encode_op_successful_messages(msg_hash: B256) -> Bytes {
    Bytes::from(raw_sol::successfulMessagesCall { msgHash: msg_hash }.abi_encode())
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
