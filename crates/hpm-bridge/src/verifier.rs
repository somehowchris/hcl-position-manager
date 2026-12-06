//! 100% RPC-only [`ArrivalVerifier`] verifying cross-chain destination fills and canonical source
//! refunds exclusively through [`hpm_rpc::ErpcClient`] (`SPEC-07 §4`, `ADR-001`).
//!
//! Zero external bridge explorer / relayer / Iris HTTP APIs are EVER called: every fill, storage
//! slot/view probe (`usedNonces`, `delivered`, `successfulMessages`), balance delta, and finality
//! confirmation check is pinned strictly to canonical EIP-1898 block headers.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::future::{Future, poll_fn};
use std::pin::pin;
use std::task::Poll;

use alloy_eips::BlockNumberOrTag;
use alloy_primitives::{Address, B256, U256, address};
use alloy_rpc_types_eth::{Log, TransactionReceipt};
use hpm_domain::{AssetId, AssetKind, Chain};
use hpm_rpc::{CanonicalReceipt, ErpcClient, LogScanRequest, RpcError, SnapshotHeader};
use serde::{Deserialize, Serialize};

use crate::abi::{
    across_fill_event_topics, across_refund_event_topics, ccip_execution_state_changed_topic,
    ccip_v16_execution_state_changed_topic, cctp_message_received_topic,
    cctp_mint_and_withdraw_topic, compute_cctp_v2_body_correlation, decode_across_fill_log,
    decode_across_refund_for_recipient, decode_across_source_deposit, decode_bool_return,
    decode_ccip_execution_state, decode_ccip_source_send, decode_cctp_message_received,
    decode_cctp_mint_and_withdraw, decode_cctp_source_deposit_for_burn,
    decode_cctp_source_message_sent, decode_erc20_transfer, decode_everclear_event,
    decode_everclear_source_intent, decode_hyperlane_dispatch_id, decode_hyperlane_process_id,
    decode_hyperlane_received_transfer, decode_hyperlane_sent_transfer, decode_op_bridge_finalized,
    decode_op_relayed_message, decode_op_sent_message_extension, decode_op_sent_message_hash,
    decode_relay_erc20_solver_call_v2, decode_relay_native_solver_call,
    decode_relay_native_transfer, decode_relay_source_request_id, decode_stargate_oft_received,
    decode_stargate_oft_sent, decode_superchain_relay_erc20, decode_superchain_relayed_message,
    decode_superchain_send_erc20, decode_superchain_sent_message, decode_u256_return,
    encode_cctp_v2_used_nonces, encode_erc20_balance_of, encode_hyperlane_delivered,
    encode_op_successful_messages, erc20_transfer_topic, everclear_fill_event_topics,
    everclear_settled_topic, hyperlane_process_id_topic, hyperlane_received_transfer_topic,
    op_bridge_finalized_topics, op_relayed_message_topic, relay_solver_call_executed_topics,
    relay_solver_native_transfer_topic, stargate_oft_received_topic, superchain_relay_erc20_topic,
    superchain_relayed_message_topic, verify_relay_erc20_solver_call_v3,
};
use crate::adapters::{
    BridgeProtocol, ccip_chain_selector, cctp_domain, compute_global_receipt_key, hyperlane_domain,
    layerzero_eid,
};
use crate::error::BridgeError;
use crate::saga::{CURRENT_SAGA_SCHEMA_VERSION, CrossChainSagaStore, SagaRecord};

/// Returns the canonical wrapped native token (`WETH9`) address for `chain` (`contracts/manifest.toml`).
///
/// Used by Across V3 source and destination verification (`R2-B3`): Across V3 settles native ETH
/// fills with `outputToken == canonical_wrapped_native(dst_chain)` and NEVER skips denomination
/// validation on `AssetKind::Native`!
#[must_use]
pub const fn canonical_wrapped_native(chain: Chain) -> Address {
    match chain {
        Chain::EthereumMainnet => address!("C02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"),
        Chain::Base | Chain::Optimism => address!("4200000000000000000000000000000000000006"),
        Chain::ArbitrumOne => address!("82aF49447D8a07e3bd95BD0d56f35241523fBab1"),
    }
}

/// Sealed canonical-receipt source confirmation (`R2-B3`, `R2-M10`).
///
/// Minted exclusively by [`ArrivalVerifier::verify_source_tx_confirmation`] or
/// [`ArrivalVerifier::verify_legacy_source_tx_confirmation`]; all fields are private so callers
/// can NEVER forge or self-assert a `SourceBridgeCorrelationId`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedSourceConfirmation {
    saga_id: B256,
    protocol: BridgeProtocol,
    src_chain: Chain,
    dst_chain: Chain,
    source_tx_hash: B256,
    source_block_hash: B256,
    source_block_number: u64,
    source_bridge_id: SourceBridgeCorrelationId,
    legacy_source_bridge_id: Option<SourceBridgeCorrelationId>,
    verified_src_emitter: Address,
    verified_dst_asset: AssetId,
    verified_dst_emitter: Address,
    verified_recipient: Address,
    verified_at_unix_secs: u64,
}

impl VerifiedSourceConfirmation {
    /// Owning saga ID verified against the source receipt.
    #[must_use]
    pub const fn saga_id(&self) -> B256 {
        self.saga_id
    }

    /// Bridge protocol verified onchain.
    #[must_use]
    pub const fn protocol(&self) -> BridgeProtocol {
        self.protocol
    }

    /// Source chain on which the transaction confirmed canonically.
    #[must_use]
    pub const fn src_chain(&self) -> Chain {
        self.src_chain
    }

    /// Destination chain verified against the source bridge initiation log.
    #[must_use]
    pub const fn dst_chain(&self) -> Chain {
        self.dst_chain
    }

    /// Confirmed canonical source transaction hash.
    #[must_use]
    pub const fn source_tx_hash(&self) -> B256 {
        self.source_tx_hash
    }

    /// Canonical source block hash verified via `ErpcClient::verify_header_canonical`.
    #[must_use]
    pub const fn source_block_hash(&self) -> B256 {
        self.source_block_hash
    }

    /// Canonical source block number.
    #[must_use]
    pub const fn source_block_number(&self) -> u64 {
        self.source_block_number
    }

    /// Exact canonical `SourceBridgeCorrelationId` extracted from the source receipt logs.
    #[must_use]
    pub const fn source_bridge_id(&self) -> SourceBridgeCorrelationId {
        self.source_bridge_id
    }

    /// Legacy pre-upgrade `SourceBridgeCorrelationId` (e.g., full-body CCTP v2 correlation)
    /// accepted during in-flight saga reconciliation so pre-upgrade transfers never strand.
    #[must_use]
    pub const fn legacy_source_bridge_id(&self) -> Option<SourceBridgeCorrelationId> {
        self.legacy_source_bridge_id
    }

    /// Source bridge contract emitter validated against the canonical source receipt (`R3-B3`).
    #[must_use]
    pub const fn verified_src_emitter(&self) -> Address {
        self.verified_src_emitter
    }

    /// Destination asset validated against the source bridge initiation event.
    #[must_use]
    pub const fn verified_dst_asset(&self) -> AssetId {
        self.verified_dst_asset
    }

    /// Expected primary destination emitter bound to this saga.
    #[must_use]
    pub const fn verified_dst_emitter(&self) -> Address {
        self.verified_dst_emitter
    }

    /// Persisted destination recipient validated against the source bridge initiation event (`R3-B3`).
    #[must_use]
    pub const fn verified_recipient(&self) -> Address {
        self.verified_recipient
    }

    /// Unix timestamp in seconds when verification completed.
    #[must_use]
    pub const fn verified_at_unix_secs(&self) -> u64 {
        self.verified_at_unix_secs
    }
}

/// Confirmation finality policy enforced by [`ArrivalVerifier`] before releasing credit.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed confirmation finality policy ontology"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "policy", rename_all = "snake_case")]
pub enum ConfirmationPolicy {
    /// Require the fill block to be `<= finalized` canonical head (`BlockNumberOrTag::Finalized`).
    Finalized,
    /// Require the fill block to be `<= safe` canonical head minus `min_confirmations`
    /// (`BlockNumberOrTag::Safe`).
    SafeWithDepth {
        /// Minimum additional blocks on top of the fill block beneath `safe`.
        min_confirmations: u64,
    },
}

/// Inclusive block scan range and confirmation policy for [`ArrivalVerifier`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArrivalScanWindow {
    /// Inclusive starting block number.
    pub from_block: u64,
    /// Inclusive ending block number.
    pub to_block: u64,
    /// Finality/confirmation policy required before declaring `Finalized`.
    pub policy: ConfirmationPolicy,
}

/// Canonical source-to-destination bridge correlation identifier persisted on every saga (`B2`)
/// and verified 1:1 against destination RPC fill evidence so Transfer #1 can NEVER credit Saga #2.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 9-protocol canonical source-bridge correlation ID ontology"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceBridgeCorrelationId {
    /// Across v3 origin `depositId` (`uint256`).
    AcrossDepositId(U256),
    /// Circle CCTP v2 raw `bytes32` message nonce (domain-scoped in saga CAS key; queried raw in
    /// `MessageTransmitterV2.usedNonces(nonce)`, `M5`).
    CctpMessageNonce(B256),
    /// `LayerZero` v2 / Stargate v2 message `guid` (`bytes32`).
    StargateGuid(B256),
    /// Chainlink CCIP `messageId` (`bytes32`).
    CcipMessageId(B256),
    /// Everclear `intentId` (`bytes32`).
    EverclearIntentId(B256),
    /// Relay v2/v3 source-intent `requestId` (`bytes32`, `Codex P1 #3`).
    RelayRequestId(B256),
    /// Hyperlane `Mailbox` `messageId` (`bytes32`).
    HyperlaneMessageId(B256),
    /// Optimism `L2ToL2CrossDomainMessenger` canonical `messageHash` (`bytes32`, `M6`).
    SuperchainMessageHash(B256),
    /// Native OP Stack `CrossDomainMessenger` canonical `msgHash` (`bytes32`, `M4`).
    OpStackMessageHash(B256),
}

impl SourceBridgeCorrelationId {
    /// Returns the [`BridgeProtocol`] owning this correlation ID.
    #[must_use]
    pub const fn protocol(self) -> BridgeProtocol {
        match self {
            Self::AcrossDepositId(_) => BridgeProtocol::AcrossV3,
            Self::CctpMessageNonce(_) => BridgeProtocol::CctpV2,
            Self::StargateGuid(_) => BridgeProtocol::StargateV2,
            Self::CcipMessageId(_) => BridgeProtocol::ChainlinkCcip,
            Self::EverclearIntentId(_) => BridgeProtocol::Everclear,
            Self::RelayRequestId(_) => BridgeProtocol::Relay,
            Self::HyperlaneMessageId(_) => BridgeProtocol::Hyperlane,
            Self::SuperchainMessageHash(_) => BridgeProtocol::SuperchainErc20,
            Self::OpStackMessageHash(_) => BridgeProtocol::NativeOpStack,
        }
    }

    /// Returns `true` iff the underlying identifier is all-zero (always rejected fail-closed).
    #[must_use]
    pub fn is_zero(self) -> bool {
        match self {
            Self::AcrossDepositId(id) => id.is_zero(),
            Self::CctpMessageNonce(id)
            | Self::StargateGuid(id)
            | Self::CcipMessageId(id)
            | Self::EverclearIntentId(id)
            | Self::RelayRequestId(id)
            | Self::HyperlaneMessageId(id)
            | Self::SuperchainMessageHash(id)
            | Self::OpStackMessageHash(id) => id.is_zero(),
        }
    }

    /// Computes the single canonical global `redb` `receipt_res` CAS key for `(self, src_chain,
    /// dst_chain)` — ensuring one canonical fill ALWAYS maps to exactly one key (`M4`, `M5`, `B2`).
    #[must_use]
    pub fn canonical_receipt_key(self, src_chain: Chain, dst_chain: Chain) -> B256 {
        match self {
            Self::AcrossDepositId(deposit_id) => compute_global_receipt_key(
                BridgeProtocol::AcrossV3,
                src_chain,
                dst_chain,
                &deposit_id.to_be_bytes::<32>(),
            ),
            Self::CctpMessageNonce(nonce) => {
                let mut scoped = [0u8; 36];
                let (dom_part, nonce_part) = scoped.split_at_mut(4);
                dom_part.copy_from_slice(&cctp_domain(src_chain).to_be_bytes());
                nonce_part.copy_from_slice(nonce.as_slice());
                compute_global_receipt_key(BridgeProtocol::CctpV2, src_chain, dst_chain, &scoped)
            }
            Self::StargateGuid(id) => compute_global_receipt_key(
                BridgeProtocol::StargateV2,
                src_chain,
                dst_chain,
                id.as_slice(),
            ),
            Self::CcipMessageId(id) => compute_global_receipt_key(
                BridgeProtocol::ChainlinkCcip,
                src_chain,
                dst_chain,
                id.as_slice(),
            ),
            Self::EverclearIntentId(id) => compute_global_receipt_key(
                BridgeProtocol::Everclear,
                src_chain,
                dst_chain,
                id.as_slice(),
            ),
            Self::RelayRequestId(id) => compute_global_receipt_key(
                BridgeProtocol::Relay,
                src_chain,
                dst_chain,
                id.as_slice(),
            ),
            Self::HyperlaneMessageId(id) => compute_global_receipt_key(
                BridgeProtocol::Hyperlane,
                src_chain,
                dst_chain,
                id.as_slice(),
            ),
            Self::SuperchainMessageHash(id) => compute_global_receipt_key(
                BridgeProtocol::SuperchainErc20,
                src_chain,
                dst_chain,
                id.as_slice(),
            ),
            Self::OpStackMessageHash(id) => compute_global_receipt_key(
                BridgeProtocol::NativeOpStack,
                src_chain,
                dst_chain,
                id.as_slice(),
            ),
        }
    }
}

/// Protocol-specific RPC log + storage probe descriptor for all 9 bridges (compact variants).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 9-protocol RPC arrival verification probe ontology"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ArrivalProtocolProbe {
    /// Across v3 `FilledV3Relay` / `FilledRelay` on destination `SpokePool`.
    AcrossV3 {
        /// Destination Across v3 `SpokePool` address.
        spoke_pool: Address,
        /// Origin `depositId`.
        deposit_id: U256,
    },
    /// Circle CCTP v2 `MessageReceived` + `MintAndWithdraw` + `usedNonces(nonce) == 1` (`M5`).
    CctpV2 {
        /// Destination `MessageTransmitterV2` address.
        message_transmitter: Address,
        /// Destination `TokenMessengerV2` address.
        token_messenger: Address,
        /// Raw canonical CCTP v2 `bytes32` message nonce queried directly via
        /// `MessageTransmitterV2.usedNonces(nonce)` per `MessageTransmitterV2.sol:194-209`.
        nonce: B256,
    },
    /// Stargate v2 `OFTReceived` on destination `StargateV2Pool`.
    StargateV2 {
        /// Destination `StargateV2Pool` address.
        dst_pool: Address,
        /// `LayerZero` v2 message GUID.
        guid: B256,
    },
    /// Chainlink CCIP v1.5 / v1.6+ `ExecutionStateChanged` on destination `OffRamp` (`M7`).
    ChainlinkCcip {
        /// Destination Chainlink CCIP `OffRamp` address.
        off_ramp: Address,
        /// Canonical CCIP `messageId`.
        message_id: B256,
    },
    /// Everclear `IntentFilled` / `Settled` on destination `EverclearSpoke`.
    Everclear {
        /// Destination `EverclearSpoke` address.
        dst_spoke: Address,
        /// Canonical Everclear `intentId`.
        intent_id: B256,
    },
    /// Relay v2/v3 solver fill bound to exact source-intent `request_id` (`Codex P1 #3`).
    Relay {
        /// Destination `RelayRouter` address.
        dst_router: Address,
        /// Source-intent-specific canonical Relay `requestId` (`bytes32`, non-zero!).
        request_id: B256,
    },
    /// Hyperlane `ReceivedTransferRemote` + `Mailbox.ProcessId` + `delivered(message_id) == true`.
    Hyperlane {
        /// Destination Hyperlane Warp Route address.
        dst_warp_route: Address,
        /// Destination Hyperlane `Mailbox` address.
        dst_mailbox: Address,
        /// Canonical Hyperlane `messageId`.
        message_id: B256,
    },
    /// `SuperchainERC20` `RelayERC20` + `L2ToL2CrossDomainMessenger.RelayedMessage(source, nonce,
    /// messageHash, returnDataHash)` + `successfulMessages(msg_hash) == true` (`M6`).
    SuperchainErc20 {
        /// Destination `SuperchainTokenBridge` (`0x4200...0028`).
        token_bridge: Address,
        /// Destination `L2ToL2CrossDomainMessenger` (`0x4200...0023`).
        messenger: Address,
        /// Expected indexed cross-L2 message nonce (`topic2` in `L2ToL2CrossDomainMessenger`).
        expected_nonce: U256,
        /// Expected indexed cross-L2 message hash (`topic3` in `L2ToL2CrossDomainMessenger`).
        expected_msg_hash: B256,
    },
    /// Native OP Stack `ERC20BridgeFinalized` / `ETHBridgeFinalized` + mandatory same-tx
    /// `CrossDomainMessenger.RelayedMessage(expected_msg_hash)` + `successfulMessages` (`M4`).
    NativeOpStack {
        /// Destination `L1StandardBridge` or `L2StandardBridge`.
        dst_bridge: Address,
        /// Destination `CrossDomainMessenger`.
        messenger: Address,
        /// Mandatory canonical cross-domain message hash (`B256`, non-zero!).
        expected_msg_hash: B256,
    },
}

impl ArrivalProtocolProbe {
    /// Returns the [`BridgeProtocol`] associated with this probe.
    #[must_use]
    pub const fn protocol(&self) -> BridgeProtocol {
        match self {
            Self::AcrossV3 { .. } => BridgeProtocol::AcrossV3,
            Self::CctpV2 { .. } => BridgeProtocol::CctpV2,
            Self::StargateV2 { .. } => BridgeProtocol::StargateV2,
            Self::ChainlinkCcip { .. } => BridgeProtocol::ChainlinkCcip,
            Self::Everclear { .. } => BridgeProtocol::Everclear,
            Self::Relay { .. } => BridgeProtocol::Relay,
            Self::Hyperlane { .. } => BridgeProtocol::Hyperlane,
            Self::SuperchainErc20 { .. } => BridgeProtocol::SuperchainErc20,
            Self::NativeOpStack { .. } => BridgeProtocol::NativeOpStack,
        }
    }

    /// Returns the canonical [`SourceBridgeCorrelationId`] enforced by this probe (`B2`).
    #[must_use]
    pub const fn correlation_id(&self) -> SourceBridgeCorrelationId {
        match *self {
            Self::AcrossV3 { deposit_id, .. } => {
                SourceBridgeCorrelationId::AcrossDepositId(deposit_id)
            }
            Self::CctpV2 { nonce, .. } => SourceBridgeCorrelationId::CctpMessageNonce(nonce),
            Self::StargateV2 { guid, .. } => SourceBridgeCorrelationId::StargateGuid(guid),
            Self::ChainlinkCcip { message_id, .. } => {
                SourceBridgeCorrelationId::CcipMessageId(message_id)
            }
            Self::Everclear { intent_id, .. } => {
                SourceBridgeCorrelationId::EverclearIntentId(intent_id)
            }
            Self::Relay { request_id, .. } => SourceBridgeCorrelationId::RelayRequestId(request_id),
            Self::Hyperlane { message_id, .. } => {
                SourceBridgeCorrelationId::HyperlaneMessageId(message_id)
            }
            Self::SuperchainErc20 {
                expected_msg_hash, ..
            } => SourceBridgeCorrelationId::SuperchainMessageHash(expected_msg_hash),
            Self::NativeOpStack {
                expected_msg_hash, ..
            } => SourceBridgeCorrelationId::OpStackMessageHash(expected_msg_hash),
        }
    }

    /// Returns the primary destination bridge emitter contract bound to this probe (`B2`).
    #[must_use]
    pub const fn primary_emitter(&self) -> Address {
        match *self {
            Self::AcrossV3 { spoke_pool, .. } => spoke_pool,
            Self::CctpV2 {
                message_transmitter,
                ..
            } => message_transmitter,
            Self::StargateV2 { dst_pool, .. } => dst_pool,
            Self::ChainlinkCcip { off_ramp, .. } => off_ramp,
            Self::Everclear { dst_spoke, .. } => dst_spoke,
            Self::Relay { dst_router, .. } => dst_router,
            Self::Hyperlane { dst_warp_route, .. } => dst_warp_route,
            Self::SuperchainErc20 { token_bridge, .. } => token_bridge,
            Self::NativeOpStack { dst_bridge, .. } => dst_bridge,
        }
    }
}

/// Complete arrival verification request passed to [`ArrivalVerifier::verify_arrival`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArrivalVerificationRequest {
    /// Originating source chain.
    pub src_chain: Chain,
    /// Destination chain where arrival is verified.
    pub dst_chain: Chain,
    /// Expected delivered destination asset (native ETH or ERC-20 token).
    pub dst_asset: AssetId,
    /// Expected destination recipient address.
    pub recipient: Address,
    /// Minimum acceptable delivered amount (fail-closed if actual < `min_amount_out`).
    pub min_amount_out: U256,
    /// Protocol-specific RPC log + storage probe specification.
    pub probe: ArrivalProtocolProbe,
}

/// Sealed finality status carried inside [`VerifiedArrival`] (`R3-B3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
enum ArrivalFinality {
    /// Canonical destination block observed, but required confirmation depth / finality not yet met.
    Unfinalized,
    /// Canonical destination block satisfies configured finality / confirmation depth.
    Finalized,
}

/// Sealed destination arrival evidence minted EXCLUSIVELY by [`ArrivalVerifier::verify_arrival`]
/// (`R3-B3`).
///
/// All fields are private and `Deserialize` is intentionally omitted so external callers can NEVER
/// forge or self-construct a `VerifiedArrival` to bypass RPC verification!
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct VerifiedArrival {
    protocol: BridgeProtocol,
    dst_chain: Chain,
    source_bridge_id: SourceBridgeCorrelationId,
    dst_asset: AssetId,
    dst_emitter: Address,
    receipt_key: B256,
    dst_tx_hash: B256,
    dst_log_index: u64,
    dst_block_hash: B256,
    dst_block_number: u64,
    delivered_amount: U256,
    recipient: Address,
    finality: ArrivalFinality,
}

impl VerifiedArrival {
    /// Bridge protocol verified onchain.
    #[must_use]
    pub const fn protocol(&self) -> BridgeProtocol {
        self.protocol
    }

    /// Destination chain verified onchain.
    #[must_use]
    pub const fn dst_chain(&self) -> Chain {
        self.dst_chain
    }

    /// Exact source-to-destination bridge correlation ID verified onchain (`B2`).
    #[must_use]
    pub const fn source_bridge_id(&self) -> SourceBridgeCorrelationId {
        self.source_bridge_id
    }

    /// Exact delivered destination asset verified onchain (`B2`).
    #[must_use]
    pub const fn dst_asset(&self) -> AssetId {
        self.dst_asset
    }

    /// Exact primary destination bridge emitter contract verified onchain (`B2`).
    #[must_use]
    pub const fn dst_emitter(&self) -> Address {
        self.dst_emitter
    }

    /// Canonical global cross-saga receipt key (`receipt_res` CAS key).
    #[must_use]
    pub const fn receipt_key(&self) -> B256 {
        self.receipt_key
    }

    /// Destination fill transaction hash.
    #[must_use]
    pub const fn dst_tx_hash(&self) -> B256 {
        self.dst_tx_hash
    }

    /// Destination fill log index.
    #[must_use]
    pub const fn dst_log_index(&self) -> u64 {
        self.dst_log_index
    }

    /// Canonical destination block hash.
    #[must_use]
    pub const fn dst_block_hash(&self) -> B256 {
        self.dst_block_hash
    }

    /// Canonical destination block height.
    #[must_use]
    pub const fn dst_block_number(&self) -> u64 {
        self.dst_block_number
    }

    /// Actual verified delivered amount on destination chain (`>= min_amount_out`).
    #[must_use]
    pub const fn delivered_amount(&self) -> U256 {
        self.delivered_amount
    }

    /// Verified destination recipient address.
    #[must_use]
    pub const fn recipient(&self) -> Address {
        self.recipient
    }

    /// Returns `true` iff this arrival satisfied finality / confirmation depth requirements and is
    /// eligible for atomic credit reservation (`R3-B3`).
    #[must_use]
    pub const fn is_finalized(&self) -> bool {
        matches!(self.finality, ArrivalFinality::Finalized)
    }
}

/// Result of a single RPC-only [`ArrivalVerifier::verify_arrival`] check.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed RPC arrival verification outcome ontology"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArrivalCheckOutcome {
    /// No matching fill log observed in the scanned block range yet.
    Pending,
    /// Matching canonical fill observed, but confirmation depth / finality is NOT yet satisfied.
    ///
    /// Carries a sealed unfinalized [`VerifiedArrival`] (`is_finalized() == false`) accepted ONLY
    /// by [`crate::CrossChainSagaStore::record_dest_fill_observed`], NEVER by credit reservation!
    ObservedUnfinalized(VerifiedArrival),
    /// Fill verified canonically at required finality/depth AND pinned storage/balance checks
    /// passed (`is_finalized() == true`)! Ready for atomic `redb` `receipt_res` CAS reservation.
    Finalized(VerifiedArrival),
    /// Previously observed destination block hash was evicted off the canonical chain.
    Reorged {
        /// Evicted non-canonical block hash.
        evicted_block_hash: B256,
    },
    /// Destination execution failed or relayer stalled (e.g., CCIP `state == 3` FAILURE).
    NeedsManualRelay {
        /// Affected bridge protocol.
        protocol: BridgeProtocol,
        /// Explanation.
        reason: Cow<'static, str>,
    },
}

/// Source-chain canonical refund verification request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RefundVerificationRequest {
    /// Bridge protocol being checked.
    pub protocol: BridgeProtocol,
    /// Source chain where refund is expected.
    pub src_chain: Chain,
    /// Source bridge contract emitting canonical refund event.
    pub src_contract: Address,
    /// Source token refunded (`AssetKind::Erc20` or `Native`).
    pub src_asset: AssetId,
    /// Original depositor / refund recipient address.
    pub refund_recipient: Address,
    /// Canonical intent/request ID (mandatory non-zero `request_id` for Relay; required for Everclear).
    pub intent_id: Option<B256>,
    /// Minimum expected refund amount (`> 0`).
    pub min_refund_amount: U256,
}

/// Result of [`ArrivalVerifier::verify_source_refund`].
#[expect(
    clippy::exhaustive_enums,
    reason = "closed RPC source refund verification outcome ontology"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RefundCheckOutcome {
    /// Canonical refund log not observed yet.
    Pending,
    /// Canonical source-chain refund verified at required confirmation depth.
    Refunded {
        /// Source refund transaction hash.
        src_tx_hash: B256,
        /// Canonical source block hash.
        src_block_hash: B256,
        /// Canonical source block height.
        src_block_number: u64,
        /// Verified refunded amount credited to `refund_recipient`.
        refunded_amount: U256,
    },
    /// Protocol requires manual executor retry / relay recovery instead of automatic refund.
    ManualRecoveryRequired {
        /// Affected bridge protocol.
        protocol: BridgeProtocol,
        /// Static guidance.
        reason: &'static str,
    },
}

/// Strictly RPC-only cross-chain arrival and refund verifier backed exclusively by
/// [`hpm_rpc::ErpcClient`].
#[derive(Debug)]
pub struct ArrivalVerifier<'a> {
    erpc: &'a ErpcClient,
}

/// Internal decoded candidate fill extracted from raw RPC logs prior to finality & balance checks.
struct CandidateFill {
    receipt_key: B256,
    tx_hash: B256,
    log_index: u64,
    block_hash: B256,
    block_number: u64,
    delivered_amount: U256,
}

impl<'a> ArrivalVerifier<'a> {
    /// Constructs a strictly RPC-only [`ArrivalVerifier`] bound to `erpc`.
    #[must_use]
    pub const fn new(erpc: &'a ErpcClient) -> Self {
        Self { erpc }
    }

    /// Re-verifies that a previously observed unfinalized destination block hash is still
    /// canonical on `dst_chain`.
    ///
    /// Returns `Ok(true)` if canonical, `Ok(false)` if evicted by a destination reorg.
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError::Rpc`] on non-reorg RPC transport errors.
    pub async fn is_observed_block_canonical(
        &self,
        dst_chain: Chain,
        observed_block_hash: B256,
        observed_block_number: u64,
    ) -> Result<bool, BridgeError> {
        let live = self
            .erpc
            .fetch_snapshot_header(dst_chain, BlockNumberOrTag::Number(observed_block_number))
            .await?;
        Ok(live.block_hash == observed_block_hash)
    }

    /// Verifies destination-chain fill evidence 100% via `hpm-rpc` EIP-1898-pinned `eth_getLogs`
    /// and `eth_call` probes.
    ///
    /// Rejects removed logs, partial/recipient/token mismatches, under-deliveries (`<
    /// min_amount_out`), unverified storage probes (`usedNonces != 1`, `delivered == false`,
    /// `successfulMessages == false`), insufficient recipient balances, and reorged blocks
    /// fail-closed!
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError::ArrivalVerificationFailed`], [`BridgeError::AbiDecode`], or
    /// [`BridgeError::Rpc`].
    pub async fn verify_arrival(
        &self,
        req: &ArrivalVerificationRequest,
        window: &ArrivalScanWindow,
    ) -> Result<ArrivalCheckOutcome, BridgeError> {
        let protocol = req.probe.protocol();
        let source_bridge_id = req.probe.correlation_id();
        let dst_emitter = req.probe.primary_emitter();
        if req.dst_asset.chain != req.dst_chain {
            return Err(BridgeError::ArrivalVerificationFailed {
                protocol,
                detail: Cow::Borrowed("dst_asset chain disagrees with dst_chain"),
            });
        }
        if req.recipient.is_zero()
            || req.min_amount_out.is_zero()
            || source_bridge_id.is_zero()
            || dst_emitter.is_zero()
        {
            return Err(BridgeError::ArrivalVerificationFailed {
                protocol,
                detail: Cow::Borrowed(
                    "recipient, min_amount_out, correlation_id, and dst_emitter must be non-zero",
                ),
            });
        }

        let (anchor_tag, required_depth) = match window.policy {
            ConfirmationPolicy::Finalized => (BlockNumberOrTag::Finalized, 0u64),
            ConfirmationPolicy::SafeWithDepth { min_confirmations } => {
                (BlockNumberOrTag::Safe, min_confirmations)
            }
        };
        let anchor_header = self
            .erpc
            .fetch_snapshot_header(req.dst_chain, anchor_tag)
            .await?;

        let (candidate, resolved_cctp_nonce) = match self.find_candidate_fill(req, window).await? {
            FillScanResult::Pending => return Ok(ArrivalCheckOutcome::Pending),
            FillScanResult::NeedsManualRelay(reason) => {
                return Ok(ArrivalCheckOutcome::NeedsManualRelay { protocol, reason });
            }
            FillScanResult::Found(fill) => (fill, None),
            FillScanResult::FoundWithCctpNonce(fill, iris_nonce) => (fill, Some(iris_nonce)),
        };

        // Check under-delivery fail-closed.
        if candidate.delivered_amount < req.min_amount_out {
            return Err(BridgeError::ArrivalVerificationFailed {
                protocol,
                detail: Cow::Owned(format!(
                    "delivered amount {} < required min_amount_out {}",
                    candidate.delivered_amount, req.min_amount_out
                )),
            });
        }

        // Verify exact block header canonicality (EIP-1898 reorg guard!).
        let Some(log_header) = self
            .verify_log_block_canonical(req.dst_chain, candidate.block_hash, candidate.block_number)
            .await?
        else {
            return Ok(ArrivalCheckOutcome::Reorged {
                evicted_block_hash: candidate.block_hash,
            });
        };

        // Run protocol-specific EIP-1898-pinned storage / getter probes!
        self.verify_protocol_storage_probes(req, &log_header, resolved_cctp_nonce)
            .await?;

        // Cross-check EIP-1898-pinned recipient balance on destination chain!
        self.verify_recipient_balance(
            protocol,
            &log_header,
            req.dst_asset,
            req.recipient,
            candidate.delivered_amount,
        )
        .await?;

        // Enforce confirmation depth against anchored Finalized/Safe header.
        let required_head = candidate.block_number.saturating_add(required_depth);
        let is_finalized = anchor_header.block_number >= required_head;
        let arrival = VerifiedArrival {
            protocol,
            dst_chain: req.dst_chain,
            source_bridge_id,
            dst_asset: req.dst_asset,
            dst_emitter,
            receipt_key: candidate.receipt_key,
            dst_tx_hash: candidate.tx_hash,
            dst_log_index: candidate.log_index,
            dst_block_hash: candidate.block_hash,
            dst_block_number: candidate.block_number,
            delivered_amount: candidate.delivered_amount,
            recipient: req.recipient,
            finality: if is_finalized {
                ArrivalFinality::Finalized
            } else {
                ArrivalFinality::Unfinalized
            },
        };
        if !is_finalized {
            return Ok(ArrivalCheckOutcome::ObservedUnfinalized(arrival));
        }

        Ok(ArrivalCheckOutcome::Finalized(arrival))
    }

    /// Verifies canonical source-chain refund evidence via `hpm-rpc` ONLY.
    ///
    /// **Attestation Honesty (`SPEC-07`)**: Strictly rejects [`BridgeProtocol::CctpV2`] with
    /// [`BridgeError::ProtocolDoesNotSupportAutomaticRefund`] because CCTP v2 burns are permanent!
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError::ProtocolDoesNotSupportAutomaticRefund`] for `CctpV2`, or
    /// [`BridgeError`] on RPC/decoding/canonicality errors.
    pub async fn verify_source_refund(
        &self,
        req: &RefundVerificationRequest,
        window: &ArrivalScanWindow,
    ) -> Result<RefundCheckOutcome, BridgeError> {
        if req.protocol == BridgeProtocol::CctpV2 {
            return Err(BridgeError::ProtocolDoesNotSupportAutomaticRefund(
                BridgeProtocol::CctpV2,
            ));
        }
        // R5-M3 / W3: Both Relay and Everclear source refunds MUST bind a non-zero `intent_id`!
        let relay_request_id = if req.protocol == BridgeProtocol::Relay {
            let Some(request_id) = req.intent_id.filter(|id| !id.is_zero()) else {
                return Err(BridgeError::ArrivalVerificationFailed {
                    protocol: BridgeProtocol::Relay,
                    detail: Cow::Borrowed(
                        "Relay source refund verification requires non-zero intent_id (request_id)",
                    ),
                });
            };
            Some(request_id)
        } else {
            None
        };
        if req.protocol == BridgeProtocol::Everclear
            && req.intent_id.as_ref().is_none_or(B256::is_zero)
        {
            return Err(BridgeError::ArrivalVerificationFailed {
                protocol: BridgeProtocol::Everclear,
                detail: Cow::Borrowed(
                    "Everclear source refund verification requires non-zero intent_id",
                ),
            });
        }
        let Some(scan) = build_source_refund_scan(req, window) else {
            return Ok(RefundCheckOutcome::ManualRecoveryRequired {
                protocol: req.protocol,
                reason: "protocol does not emit automatic source refunds; recover via manual executor retry",
            });
        };

        let (anchor_tag, required_depth) = match window.policy {
            ConfirmationPolicy::Finalized => (BlockNumberOrTag::Finalized, 0u64),
            ConfirmationPolicy::SafeWithDepth { min_confirmations } => {
                (BlockNumberOrTag::Safe, min_confirmations)
            }
        };
        let anchor_header = self
            .erpc
            .fetch_snapshot_header(req.src_chain, anchor_tag)
            .await?;

        let logs = self.erpc.get_logs_adaptive(&scan).await?;
        for log in &logs {
            if log.removed {
                continue;
            }
            let Some((block_hash, block_number, tx_hash, log_idx)) = extract_log_meta(log) else {
                continue;
            };
            let Some(refunded_amount) = decode_source_refund_amount(req, log)? else {
                continue;
            };
            if refunded_amount < req.min_refund_amount {
                continue;
            }
            if let Some(request_id) = relay_request_id
                && !self
                    .tx_has_strict_relay_fulfillment(
                        req.src_chain,
                        block_hash,
                        block_number,
                        tx_hash,
                        log_idx,
                        req.src_contract,
                        req.src_asset,
                        req.refund_recipient,
                        refunded_amount,
                        request_id,
                    )
                    .await?
            {
                continue;
            }
            if self
                .verify_log_block_canonical(req.src_chain, block_hash, block_number)
                .await?
                .is_none()
            {
                continue;
            }
            if anchor_header.block_number < block_number.saturating_add(required_depth) {
                return Ok(RefundCheckOutcome::Pending);
            }
            return Ok(RefundCheckOutcome::Refunded {
                src_tx_hash: tx_hash,
                src_block_hash: block_hash,
                src_block_number: block_number,
                refunded_amount,
            });
        }

        Ok(RefundCheckOutcome::Pending)
    }

    async fn find_candidate_fill(
        &self,
        req: &ArrivalVerificationRequest,
        window: &ArrivalScanWindow,
    ) -> Result<FillScanResult, BridgeError> {
        match req.probe {
            ArrivalProtocolProbe::AcrossV3 {
                spoke_pool,
                deposit_id,
            } => {
                self.scan_across_fill(req, window, spoke_pool, deposit_id)
                    .await
            }
            ArrivalProtocolProbe::CctpV2 {
                message_transmitter,
                token_messenger,
                nonce,
            } => {
                self.scan_cctp_v2_fill(req, window, message_transmitter, token_messenger, nonce)
                    .await
            }
            ArrivalProtocolProbe::StargateV2 { dst_pool, guid } => {
                self.scan_stargate_v2_fill(req, window, dst_pool, guid)
                    .await
            }
            ArrivalProtocolProbe::ChainlinkCcip {
                off_ramp,
                message_id,
            } => self.scan_ccip_fill(req, window, off_ramp, message_id).await,
            ArrivalProtocolProbe::Everclear {
                dst_spoke,
                intent_id,
            } => {
                self.scan_everclear_fill(req, window, dst_spoke, intent_id)
                    .await
            }
            ArrivalProtocolProbe::Relay {
                dst_router,
                request_id,
            } => {
                self.scan_relay_fill(req, window, dst_router, request_id)
                    .await
            }
            ArrivalProtocolProbe::Hyperlane {
                dst_warp_route,
                dst_mailbox,
                message_id,
            } => {
                self.scan_hyperlane_fill(req, window, dst_warp_route, dst_mailbox, message_id)
                    .await
            }
            ArrivalProtocolProbe::SuperchainErc20 {
                token_bridge,
                messenger,
                expected_nonce,
                expected_msg_hash,
            } => {
                self.scan_superchain_fill(
                    req,
                    window,
                    token_bridge,
                    messenger,
                    expected_nonce,
                    expected_msg_hash,
                )
                .await
            }
            ArrivalProtocolProbe::NativeOpStack {
                dst_bridge,
                messenger,
                expected_msg_hash,
            } => {
                self.scan_native_op_stack_fill(
                    req,
                    window,
                    dst_bridge,
                    messenger,
                    expected_msg_hash,
                )
                .await
            }
        }
    }

    async fn scan_across_fill(
        &self,
        req: &ArrivalVerificationRequest,
        window: &ArrivalScanWindow,
        spoke_pool: Address,
        deposit_id: U256,
    ) -> Result<FillScanResult, BridgeError> {
        let mut scan = LogScanRequest::new(req.dst_chain, window.from_block, window.to_block);
        scan.addresses.push(spoke_pool);
        scan.topics[0] = Some(across_fill_event_topics().to_vec());
        scan.topics[1] = Some(vec![B256::from(U256::from(req.src_chain.chain_id().0))]);
        scan.topics[2] = Some(vec![B256::from(deposit_id)]);

        let logs = self.erpc.get_logs_adaptive(&scan).await?;
        for log in &logs {
            if log.removed || log.address() != spoke_pool {
                continue;
            }
            let Some((block_hash, block_number, tx_hash, log_index)) = extract_log_meta(log) else {
                continue;
            };
            let decoded = decode_across_fill_log(log.topics(), log.data().data.as_ref())?;
            if decoded.origin_chain_id != req.src_chain.chain_id().0
                || decoded.deposit_id != deposit_id
            {
                continue;
            }
            if decoded.recipient != req.recipient {
                return Err(BridgeError::ArrivalVerificationFailed {
                    protocol: BridgeProtocol::AcrossV3,
                    detail: Cow::Borrowed("Across fill recipient mismatch"),
                });
            }
            // R2-B3: Validate outputToken for BOTH ERC-20 AND Native ETH (Across V3 settles
            // native ETH fills with `outputToken == canonical_wrapped_native(dst_chain)`).
            let expected_output_token = match req.dst_asset.kind {
                AssetKind::Erc20(expected_tok) => expected_tok,
                AssetKind::Native => canonical_wrapped_native(req.dst_chain),
            };
            if decoded.output_token != expected_output_token {
                return Err(BridgeError::ArrivalVerificationFailed {
                    protocol: BridgeProtocol::AcrossV3,
                    detail: Cow::Borrowed("Across fill outputToken mismatch"),
                });
            }
            let receipt_key = compute_global_receipt_key(
                BridgeProtocol::AcrossV3,
                req.src_chain,
                req.dst_chain,
                &deposit_id.to_be_bytes::<32>(),
            );
            return Ok(FillScanResult::Found(CandidateFill {
                receipt_key,
                tx_hash,
                log_index,
                block_hash,
                block_number,
                delivered_amount: decoded.delivered_amount,
            }));
        }
        Ok(FillScanResult::Pending)
    }

    async fn scan_cctp_v2_fill(
        &self,
        req: &ArrivalVerificationRequest,
        window: &ArrivalScanWindow,
        message_transmitter: Address,
        token_messenger: Address,
        nonce: B256,
    ) -> Result<FillScanResult, BridgeError> {
        let AssetKind::Erc20(expected_usdc) = req.dst_asset.kind else {
            return Err(BridgeError::ArrivalVerificationFailed {
                protocol: BridgeProtocol::CctpV2,
                detail: Cow::Borrowed("CCTP v2 destination asset must be ERC-20 USDC"),
            });
        };

        let expected_src_domain = cctp_domain(req.src_chain);
        let expected_dst_domain = cctp_domain(req.dst_chain);
        let Some(matched) = self
            .match_cctp_message_received_tx(
                req.dst_chain,
                window,
                message_transmitter,
                expected_src_domain,
                expected_dst_domain,
                req.recipient,
                nonce,
            )
            .await?
        else {
            return Ok(FillScanResult::Pending);
        };

        // In Circle's `MessageTransmitterV2.receiveMessage()`, `TokenMessengerV2` emits
        // `MintAndWithdraw` inside `handleReceive*Message()` strictly BEFORE `MessageTransmitterV2`
        // emits `MessageReceived`. Bound the scan strictly to `(prev_msg_log_index, matched.log_index)`
        // so batched receives to the same `(recipient, token)` in one tx NEVER cross-credit!
        let prev_msg_log_index = self
            .find_previous_cctp_message_received_log_index(
                req.dst_chain,
                message_transmitter,
                matched.block_hash,
                matched.block_number,
                matched.tx_hash,
                matched.log_index,
            )
            .await?;

        let mut mint_scan =
            LogScanRequest::new(req.dst_chain, matched.block_number, matched.block_number);
        mint_scan.addresses.push(token_messenger);
        mint_scan.topics[0] = Some(vec![cctp_mint_and_withdraw_topic()]);
        mint_scan.topics[1] = Some(vec![req.recipient.into_word()]);
        mint_scan.topics[2] = Some(vec![expected_usdc.into_word()]);

        let mint_logs = self.erpc.get_logs_adaptive(&mint_scan).await?;
        let mut paired_mint: Option<(u64, U256)> = None;
        for log in &mint_logs {
            if log.removed || log.address() != token_messenger {
                continue;
            }
            let Some((block_hash, block_number, tx_hash, log_index)) = extract_log_meta(log) else {
                continue;
            };
            if tx_hash != matched.tx_hash
                || block_hash != matched.block_hash
                || block_number != matched.block_number
            {
                continue;
            }
            if log_index >= matched.log_index
                || prev_msg_log_index.is_some_and(|prev| log_index <= prev)
            {
                continue;
            }
            let mint = decode_cctp_mint_and_withdraw(log.topics(), log.data().data.as_ref())?;
            if mint.mint_recipient != req.recipient || mint.mint_token != expected_usdc {
                return Err(BridgeError::ArrivalVerificationFailed {
                    protocol: BridgeProtocol::CctpV2,
                    detail: Cow::Borrowed("CCTP v2 MintAndWithdraw recipient or token mismatch"),
                });
            }
            if paired_mint.is_some() {
                return Err(BridgeError::ArrivalVerificationFailed {
                    protocol: BridgeProtocol::CctpV2,
                    detail: Cow::Borrowed(
                        "ambiguous CCTP v2 arrival: multiple MintAndWithdraw logs inside single MessageReceived window",
                    ),
                });
            }
            paired_mint = Some((log_index, mint.amount));
        }

        let Some((mint_log_index, delivered_amount)) = paired_mint else {
            return Err(BridgeError::ArrivalVerificationFailed {
                protocol: BridgeProtocol::CctpV2,
                detail: Cow::Borrowed(
                    "MessageReceived observed without uniquely paired MintAndWithdraw in its execution window",
                ),
            });
        };
        let receipt_key = SourceBridgeCorrelationId::CctpMessageNonce(nonce)
            .canonical_receipt_key(req.src_chain, req.dst_chain);
        Ok(FillScanResult::FoundWithCctpNonce(
            CandidateFill {
                receipt_key,
                tx_hash: matched.tx_hash,
                log_index: mint_log_index,
                block_hash: matched.block_hash,
                block_number: matched.block_number,
                delivered_amount,
            },
            matched.resolved_iris_nonce,
        ))
    }

    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "strict CCTP v2 MessageReceived scan binding source/destination domains, recipient, and unambiguous 1:1 correlation across current and legacy digests"
    )]
    async fn match_cctp_message_received_tx(
        &self,
        dst_chain: Chain,
        window: &ArrivalScanWindow,
        message_transmitter: Address,
        expected_src_domain: u32,
        expected_dst_domain: u32,
        expected_recipient: Address,
        nonce: B256,
    ) -> Result<Option<MatchedCctpMessageReceived>, BridgeError> {
        let mut msg_scan = LogScanRequest::new(dst_chain, window.from_block, window.to_block);
        msg_scan.addresses.push(message_transmitter);
        msg_scan.topics[0] = Some(vec![cctp_message_received_topic()]);
        msg_scan.topics[2] = Some(vec![nonce]);

        let msg_logs = self.erpc.get_logs_adaptive(&msg_scan).await?;
        let mut exact_match: Option<MatchedCctpMessageReceived> = None;
        for log in &msg_logs {
            if log.removed || log.address() != message_transmitter {
                continue;
            }
            let Some((block_hash, block_number, tx_hash, log_index)) = extract_log_meta(log) else {
                continue;
            };
            let decoded = decode_cctp_message_received(log.topics(), log.data().data.as_ref())?;
            if decoded.source_domain == expected_src_domain
                && !decoded.nonce.is_zero()
                && decoded.nonce == nonce
            {
                if exact_match.is_some() {
                    return Err(BridgeError::ArrivalVerificationFailed {
                        protocol: BridgeProtocol::CctpV2,
                        detail: Cow::Borrowed(
                            "ambiguous CCTP v2 arrival: duplicate MessageReceived events for identical nonce",
                        ),
                    });
                }
                exact_match = Some(MatchedCctpMessageReceived {
                    block_hash,
                    block_number,
                    tx_hash,
                    log_index,
                    resolved_iris_nonce: decoded.nonce,
                });
            }
        }
        if let Some(matched) = exact_match {
            return Ok(Some(matched));
        }

        // Fallback for live Circle CCTP v2 source burns where `MessageSent` carried
        // `EMPTY_NONCE = bytes32(0)` and `nonce` holds either:
        // - the canonical immutable `BurnMessageV2` body correlation digest (excluding Iris
        //   `feeExecuted` and `expirationBlock`), OR
        // - the legacy pre-upgrade full-body correlation digest (upgrade compatibility for
        //   in-flight transfers persisted prior to immutable-body hashing).
        // Require a strictly unambiguous 1:1 match across the scan window!
        let mut body_scan = LogScanRequest::new(dst_chain, window.from_block, window.to_block);
        body_scan.addresses.push(message_transmitter);
        body_scan.topics[0] = Some(vec![cctp_message_received_topic()]);
        let body_logs = self.erpc.get_logs_adaptive(&body_scan).await?;
        let mut body_match: Option<MatchedCctpMessageReceived> = None;
        for log in &body_logs {
            if log.removed || log.address() != message_transmitter {
                continue;
            }
            let Some((block_hash, block_number, tx_hash, log_index)) = extract_log_meta(log) else {
                continue;
            };
            let decoded = decode_cctp_message_received(log.topics(), log.data().data.as_ref())?;
            if decoded.source_domain != expected_src_domain || decoded.nonce.is_zero() {
                continue;
            }
            let matches_immutable = decoded.burn_mint_recipient == Some(expected_recipient)
                && decoded.immutable_burn_body_hash.is_some_and(|body_hash| {
                    compute_cctp_v2_body_correlation(
                        decoded.source_domain,
                        expected_dst_domain,
                        body_hash,
                    ) == nonce
                });
            let matches_legacy_full = decoded
                .burn_mint_recipient
                .is_none_or(|rcpt| rcpt == expected_recipient)
                && ((!decoded.message_body_hash.is_zero()
                    && compute_cctp_v2_body_correlation(
                        decoded.source_domain,
                        expected_dst_domain,
                        decoded.message_body_hash,
                    ) == nonce)
                    || decoded
                        .legacy_source_burn_body_hash
                        .is_some_and(|body_hash| {
                            compute_cctp_v2_body_correlation(
                                decoded.source_domain,
                                expected_dst_domain,
                                body_hash,
                            ) == nonce
                        }));
            if matches_immutable || matches_legacy_full {
                if body_match.is_some() {
                    return Err(BridgeError::ArrivalVerificationFailed {
                        protocol: BridgeProtocol::CctpV2,
                        detail: Cow::Borrowed(
                            "ambiguous CCTP v2 empty-nonce arrival: multiple destination MessageReceived events match the same immutable burn fields without distinct nonce identity",
                        ),
                    });
                }
                body_match = Some(MatchedCctpMessageReceived {
                    block_hash,
                    block_number,
                    tx_hash,
                    log_index,
                    resolved_iris_nonce: decoded.nonce,
                });
            }
        }
        Ok(body_match)
    }

    async fn find_previous_cctp_message_received_log_index(
        &self,
        dst_chain: Chain,
        message_transmitter: Address,
        block_hash: B256,
        block_number: u64,
        tx_hash: B256,
        msg_log_index: u64,
    ) -> Result<Option<u64>, BridgeError> {
        let mut scan = LogScanRequest::new(dst_chain, block_number, block_number);
        scan.addresses.push(message_transmitter);
        scan.topics[0] = Some(vec![cctp_message_received_topic()]);
        let logs = self.erpc.get_logs_adaptive(&scan).await?;
        let mut prev: Option<u64> = None;
        for log in &logs {
            if log.removed
                || log.address() != message_transmitter
                || log.block_hash != Some(block_hash)
                || log.block_number != Some(block_number)
                || log.transaction_hash != Some(tx_hash)
            {
                continue;
            }
            if let Some(idx) = log.log_index
                && idx < msg_log_index
            {
                prev = Some(prev.map_or(idx, |cur| cur.max(idx)));
            }
        }
        Ok(prev)
    }

    async fn scan_stargate_v2_fill(
        &self,
        req: &ArrivalVerificationRequest,
        window: &ArrivalScanWindow,
        dst_pool: Address,
        guid: B256,
    ) -> Result<FillScanResult, BridgeError> {
        let mut scan = LogScanRequest::new(req.dst_chain, window.from_block, window.to_block);
        scan.addresses.push(dst_pool);
        scan.topics[0] = Some(vec![stargate_oft_received_topic()]);
        scan.topics[1] = Some(vec![guid]);

        let logs = self.erpc.get_logs_adaptive(&scan).await?;
        let expected_src_eid = layerzero_eid(req.src_chain);
        for log in &logs {
            if log.removed || log.address() != dst_pool {
                continue;
            }
            let Some((block_hash, block_number, tx_hash, log_index)) = extract_log_meta(log) else {
                continue;
            };
            let decoded = decode_stargate_oft_received(log.topics(), log.data().data.as_ref())?;
            if decoded.guid != guid || decoded.src_eid != expected_src_eid {
                continue;
            }
            if decoded.to_address != req.recipient {
                return Err(BridgeError::ArrivalVerificationFailed {
                    protocol: BridgeProtocol::StargateV2,
                    detail: Cow::Borrowed("Stargate OFTReceived recipient mismatch"),
                });
            }
            let receipt_key = compute_global_receipt_key(
                BridgeProtocol::StargateV2,
                req.src_chain,
                req.dst_chain,
                guid.as_slice(),
            );
            return Ok(FillScanResult::Found(CandidateFill {
                receipt_key,
                tx_hash,
                log_index,
                block_hash,
                block_number,
                delivered_amount: decoded.amount_received_ld,
            }));
        }
        Ok(FillScanResult::Pending)
    }

    async fn scan_ccip_fill(
        &self,
        req: &ArrivalVerificationRequest,
        window: &ArrivalScanWindow,
        off_ramp: Address,
        message_id: B256,
    ) -> Result<FillScanResult, BridgeError> {
        if !matches!(req.dst_asset.kind, AssetKind::Erc20(_)) {
            return Err(BridgeError::ArrivalVerificationFailed {
                protocol: BridgeProtocol::ChainlinkCcip,
                detail: Cow::Borrowed(
                    "Chainlink CCIP arrival verification requires an ERC-20 destination asset",
                ),
            });
        }
        let expected_src_selector = ccip_chain_selector(req.src_chain);
        let logs = self
            .fetch_ccip_execution_logs(
                req.dst_chain,
                window,
                off_ramp,
                expected_src_selector,
                message_id,
            )
            .await?;

        let summary = summarize_ccip_logs(&logs, off_ramp, expected_src_selector, message_id)?;

        if let Some((block_hash, block_number, tx_hash, log_index)) = summary.latest_success {
            let prev_exec_log_index = self
                .find_previous_ccip_exec_log_index(
                    req.dst_chain,
                    off_ramp,
                    block_hash,
                    block_number,
                    tx_hash,
                    log_index,
                )
                .await?;
            let delivered = self
                .scan_same_tx_erc20_credit(
                    BridgeProtocol::ChainlinkCcip,
                    req.dst_chain,
                    block_hash,
                    block_number,
                    tx_hash,
                    prev_exec_log_index,
                    log_index,
                    req.dst_asset,
                    req.recipient,
                )
                .await?
                .ok_or(BridgeError::ArrivalVerificationFailed {
                    protocol: BridgeProtocol::ChainlinkCcip,
                    detail: Cow::Borrowed(
                        "CCIP ExecutionStateChanged(SUCCESS) lacks matching same-tx ERC-20 Transfer to recipient",
                    ),
                })?;
            let receipt_key = SourceBridgeCorrelationId::CcipMessageId(message_id)
                .canonical_receipt_key(req.src_chain, req.dst_chain);
            return Ok(FillScanResult::Found(CandidateFill {
                receipt_key,
                tx_hash,
                log_index,
                block_hash,
                block_number,
                delivered_amount: delivered,
            }));
        }
        if summary.saw_failure {
            return Ok(FillScanResult::NeedsManualRelay(Cow::Borrowed(
                "Chainlink CCIP OffRamp emitted ExecutionStateChanged(state=3 FAILURE) with no subsequent SUCCESS; manual execute required",
            )));
        }
        if let Some(state) = summary.saw_non_terminal {
            return Err(BridgeError::ArrivalVerificationFailed {
                protocol: BridgeProtocol::ChainlinkCcip,
                detail: Cow::Owned(format!(
                    "CCIP ExecutionStateChanged emitted non-terminal state {state}"
                )),
            });
        }
        Ok(FillScanResult::Pending)
    }

    async fn fetch_ccip_execution_logs(
        &self,
        dst_chain: Chain,
        window: &ArrivalScanWindow,
        off_ramp: Address,
        expected_src_selector: u64,
        message_id: B256,
    ) -> Result<Vec<Log>, BridgeError> {
        let mut scan_v15 = LogScanRequest::new(dst_chain, window.from_block, window.to_block);
        scan_v15.addresses.push(off_ramp);
        scan_v15.topics[0] = Some(vec![ccip_execution_state_changed_topic()]);
        scan_v15.topics[2] = Some(vec![message_id]);

        let mut scan_v16 = LogScanRequest::new(dst_chain, window.from_block, window.to_block);
        scan_v16.addresses.push(off_ramp);
        scan_v16.topics[0] = Some(vec![ccip_v16_execution_state_changed_topic()]);
        scan_v16.topics[1] = Some(vec![B256::from(U256::from(expected_src_selector))]);
        scan_v16.topics[3] = Some(vec![message_id]);

        let (mut combined, v16_logs) = try_join2(
            self.erpc.get_logs_adaptive(&scan_v15),
            self.erpc.get_logs_adaptive(&scan_v16),
        )
        .await?;
        combined.extend(v16_logs);
        Ok(combined)
    }

    async fn scan_everclear_fill(
        &self,
        req: &ArrivalVerificationRequest,
        window: &ArrivalScanWindow,
        dst_spoke: Address,
        intent_id: B256,
    ) -> Result<FillScanResult, BridgeError> {
        let mut scan = LogScanRequest::new(req.dst_chain, window.from_block, window.to_block);
        scan.addresses.push(dst_spoke);
        scan.topics[0] = Some(everclear_fill_event_topics().to_vec());
        scan.topics[1] = Some(vec![intent_id]);

        let logs = self.erpc.get_logs_adaptive(&scan).await?;
        for log in &logs {
            if log.removed || log.address() != dst_spoke {
                continue;
            }
            let Some((block_hash, block_number, tx_hash, log_index)) = extract_log_meta(log) else {
                continue;
            };
            let ev = decode_everclear_event(log.topics(), log.data().data.as_ref())?;
            if ev.intent_id != intent_id {
                continue;
            }
            if ev.recipient != req.recipient {
                return Err(BridgeError::ArrivalVerificationFailed {
                    protocol: BridgeProtocol::Everclear,
                    detail: Cow::Borrowed("Everclear fill recipient mismatch"),
                });
            }
            if let AssetKind::Erc20(expected_tok) = req.dst_asset.kind
                && ev.asset != expected_tok
            {
                return Err(BridgeError::ArrivalVerificationFailed {
                    protocol: BridgeProtocol::Everclear,
                    detail: Cow::Borrowed("Everclear fill asset mismatch"),
                });
            }
            let receipt_key = compute_global_receipt_key(
                BridgeProtocol::Everclear,
                req.src_chain,
                req.dst_chain,
                intent_id.as_slice(),
            );
            return Ok(FillScanResult::Found(CandidateFill {
                receipt_key,
                tx_hash,
                log_index,
                block_hash,
                block_number,
                delivered_amount: ev.amount,
            }));
        }
        Ok(FillScanResult::Pending)
    }

    async fn scan_relay_fill(
        &self,
        req: &ArrivalVerificationRequest,
        window: &ArrivalScanWindow,
        dst_router: Address,
        request_id: B256,
    ) -> Result<FillScanResult, BridgeError> {
        if request_id.is_zero() {
            return Err(BridgeError::ArrivalVerificationFailed {
                protocol: BridgeProtocol::Relay,
                detail: Cow::Borrowed("Relay arrival verification requires non-zero request_id"),
            });
        }
        match req.dst_asset.kind {
            AssetKind::Native => {
                self.scan_relay_native_fill(req, window, dst_router, request_id)
                    .await
            }
            AssetKind::Erc20(expected_tok) => {
                self.scan_relay_erc20_fill(req, window, dst_router, expected_tok, request_id)
                    .await
            }
        }
    }

    async fn scan_relay_native_fill(
        &self,
        req: &ArrivalVerificationRequest,
        window: &ArrivalScanWindow,
        dst_router: Address,
        request_id: B256,
    ) -> Result<FillScanResult, BridgeError> {
        let mut scan = LogScanRequest::new(req.dst_chain, window.from_block, window.to_block);
        scan.addresses.push(dst_router);
        scan.topics[0] = Some(relay_solver_call_executed_topics().to_vec());

        let router_logs = self.erpc.get_logs_adaptive(&scan).await?;
        for log in &router_logs {
            if log.removed || log.address() != dst_router {
                continue;
            }
            let Some((block_hash, block_number, tx_hash, log_index)) = extract_log_meta(log) else {
                continue;
            };
            let Some((to, delivered_amount)) =
                decode_relay_native_solver_call(log.topics(), log.data().data.as_ref(), request_id)
            else {
                continue;
            };
            if to != req.recipient {
                continue;
            }
            let receipt_key = SourceBridgeCorrelationId::RelayRequestId(request_id)
                .canonical_receipt_key(req.src_chain, req.dst_chain);
            return Ok(FillScanResult::Found(CandidateFill {
                receipt_key,
                tx_hash,
                log_index,
                block_hash,
                block_number,
                delivered_amount,
            }));
        }
        Ok(FillScanResult::Pending)
    }

    async fn scan_relay_erc20_fill(
        &self,
        req: &ArrivalVerificationRequest,
        window: &ArrivalScanWindow,
        dst_router: Address,
        expected_tok: Address,
        request_id: B256,
    ) -> Result<FillScanResult, BridgeError> {
        // #16 + R3-M2: Invert the Relay ERC-20 arrival scan to eliminate N+1 `eth_getLogs` storms.
        // Issue ONE strictly filtered `Transfer(dst_router, recipient, _)` query across
        // `[window.from_block, window.to_block]`. When zero matching transfers exist, return
        // `Pending` immediately (0 router scans, 1 RPC call total). Otherwise, query `dst_router`
        // strictly for the deduplicated candidate block(s) and enforce the exact V2/V3
        // `(prev_solver_idx, solver_idx)` windowing, single-use transfer tracking, and FC-08
        // block-hash binding.
        let mut xfer_scan = LogScanRequest::new(req.dst_chain, window.from_block, window.to_block);
        xfer_scan.addresses.push(expected_tok);
        xfer_scan.topics[0] = Some(vec![erc20_transfer_topic()]);
        xfer_scan.topics[1] = Some(vec![dst_router.into_word()]);
        xfer_scan.topics[2] = Some(vec![req.recipient.into_word()]);

        let xfer_logs = self.erpc.get_logs_adaptive(&xfer_scan).await?;
        let mut xfers_by_tx: BTreeMap<(u64, B256, B256), Vec<&Log>> = BTreeMap::new();
        let mut candidate_blocks: BTreeSet<u64> = BTreeSet::new();
        for xl in &xfer_logs {
            if xl.removed || xl.address() != expected_tok {
                continue;
            }
            let Some((block_hash, block_number, tx_hash, _)) = extract_log_meta(xl) else {
                continue;
            };
            if block_hash.is_zero()
                || block_number < window.from_block
                || block_number > window.to_block
            {
                continue;
            }
            if !decode_erc20_transfer(BridgeProtocol::Relay, xl.topics(), xl.data().data.as_ref())
                .is_ok_and(|(from, to, _)| from == dst_router && to == req.recipient)
            {
                continue;
            }
            let _ = candidate_blocks.insert(block_number);
            xfers_by_tx
                .entry((block_number, block_hash, tx_hash))
                .or_default()
                .push(xl);
        }

        if candidate_blocks.is_empty() {
            return Ok(FillScanResult::Pending);
        }

        let mut consumed_transfers_by_tx: BTreeMap<(B256, B256, u64), BTreeSet<u64>> =
            BTreeMap::new();
        for block_number in candidate_blocks {
            let mut router_scan = LogScanRequest::new(req.dst_chain, block_number, block_number);
            router_scan.addresses.push(dst_router);
            router_scan.topics[0] = Some(relay_solver_call_executed_topics().to_vec());

            let router_logs = self.erpc.get_logs_adaptive(&router_scan).await?;
            let tx_solver_windows = collect_sorted_solver_indices_by_tx(&router_logs, dst_router);

            for log in &router_logs {
                if log.removed || log.address() != dst_router {
                    continue;
                }
                let Some((block_hash, log_block_number, tx_hash, log_index)) =
                    extract_log_meta(log)
                else {
                    continue;
                };
                if log_block_number != block_number || block_hash.is_zero() {
                    continue;
                }
                let Some(tx_xfers) = xfers_by_tx.get(&(block_number, block_hash, tx_hash)) else {
                    continue;
                };
                let window_key = (tx_hash, block_hash, block_number);
                let prev_solver_idx = tx_solver_windows
                    .get(&window_key)
                    .and_then(|sorted| previous_solver_log_index(sorted, log_index));
                let consumed = consumed_transfers_by_tx.entry(window_key).or_default();
                let Some((delivered_amount, matched_xfer_idx)) = match_relay_erc20_solver_log(
                    req,
                    dst_router,
                    expected_tok,
                    request_id,
                    block_hash,
                    block_number,
                    tx_hash,
                    prev_solver_idx,
                    log_index,
                    consumed,
                    tx_xfers,
                    log,
                ) else {
                    continue;
                };
                let _ = consumed.insert(matched_xfer_idx);
                let receipt_key = SourceBridgeCorrelationId::RelayRequestId(request_id)
                    .canonical_receipt_key(req.src_chain, req.dst_chain);
                return Ok(FillScanResult::Found(CandidateFill {
                    receipt_key,
                    tx_hash,
                    log_index,
                    block_hash,
                    block_number,
                    delivered_amount,
                }));
            }
        }
        Ok(FillScanResult::Pending)
    }

    async fn scan_hyperlane_fill(
        &self,
        req: &ArrivalVerificationRequest,
        window: &ArrivalScanWindow,
        dst_warp_route: Address,
        dst_mailbox: Address,
        message_id: B256,
    ) -> Result<FillScanResult, BridgeError> {
        let mut mailbox_scan =
            LogScanRequest::new(req.dst_chain, window.from_block, window.to_block);
        mailbox_scan.addresses.push(dst_mailbox);
        mailbox_scan.topics[0] = Some(vec![hyperlane_process_id_topic()]);
        mailbox_scan.topics[1] = Some(vec![message_id]);
        let mailbox_logs = self.erpc.get_logs_adaptive(&mailbox_scan).await?;
        let mut processed_txs: Vec<(u64, B256)> = Vec::new();
        for mlog in &mailbox_logs {
            if mlog.removed
                || mlog.address() != dst_mailbox
                || mlog.topics().first() != Some(&hyperlane_process_id_topic())
            {
                continue;
            }
            let Some((_, m_blk, m_tx, _)) = extract_log_meta(mlog) else {
                continue;
            };
            if decode_hyperlane_process_id(mlog.topics(), mlog.data().data.as_ref())? == message_id
            {
                processed_txs.push((m_blk, m_tx));
            }
        }
        if processed_txs.is_empty() {
            return Ok(FillScanResult::Pending);
        }

        let mut scan = LogScanRequest::new(req.dst_chain, window.from_block, window.to_block);
        scan.addresses.push(dst_warp_route);
        scan.topics[0] = Some(vec![hyperlane_received_transfer_topic()]);
        scan.topics[2] = Some(vec![req.recipient.into_word()]);

        let expected_origin = hyperlane_domain(req.src_chain);
        let logs = self.erpc.get_logs_adaptive(&scan).await?;
        for log in &logs {
            if log.removed || log.address() != dst_warp_route {
                continue;
            }
            let Some((block_hash, block_number, tx_hash, log_index)) = extract_log_meta(log) else {
                continue;
            };
            if !processed_txs.contains(&(block_number, tx_hash)) {
                continue;
            }
            let (origin, recipient, amount) =
                decode_hyperlane_received_transfer(log.topics(), log.data().data.as_ref())?;
            if origin != expected_origin || recipient != req.recipient {
                continue;
            }
            let receipt_key = compute_global_receipt_key(
                BridgeProtocol::Hyperlane,
                req.src_chain,
                req.dst_chain,
                message_id.as_slice(),
            );
            return Ok(FillScanResult::Found(CandidateFill {
                receipt_key,
                tx_hash,
                log_index,
                block_hash,
                block_number,
                delivered_amount: amount,
            }));
        }
        Ok(FillScanResult::Pending)
    }

    async fn scan_superchain_fill(
        &self,
        req: &ArrivalVerificationRequest,
        window: &ArrivalScanWindow,
        token_bridge: Address,
        messenger: Address,
        expected_nonce: U256,
        expected_msg_hash: B256,
    ) -> Result<FillScanResult, BridgeError> {
        if expected_msg_hash.is_zero() {
            return Err(BridgeError::ArrivalVerificationFailed {
                protocol: BridgeProtocol::SuperchainErc20,
                detail: Cow::Borrowed(
                    "SuperchainERC20 requires non-zero canonical expected_msg_hash",
                ),
            });
        }
        let AssetKind::Erc20(expected_tok) = req.dst_asset.kind else {
            return Err(BridgeError::ArrivalVerificationFailed {
                protocol: BridgeProtocol::SuperchainErc20,
                detail: Cow::Borrowed("SuperchainERC20 requires ERC-20 destination asset"),
            });
        };
        let mut scan = LogScanRequest::new(req.dst_chain, window.from_block, window.to_block);
        scan.addresses.push(token_bridge);
        scan.topics[0] = Some(vec![superchain_relay_erc20_topic()]);
        scan.topics[1] = Some(vec![expected_tok.into_word()]);
        scan.topics[3] = Some(vec![req.recipient.into_word()]);

        let expected_source = req.src_chain.chain_id().0;
        let logs = self.erpc.get_logs_adaptive(&scan).await?;
        for log in &logs {
            if log.removed || log.address() != token_bridge {
                continue;
            }
            let Some((block_hash, block_number, tx_hash, log_index)) = extract_log_meta(log) else {
                continue;
            };
            let (token, to, amount, source) =
                decode_superchain_relay_erc20(log.topics(), log.data().data.as_ref())?;
            if token != expected_tok || to != req.recipient || source != expected_source {
                continue;
            }
            // M6: Verify canonical L2ToL2CrossDomainMessenger.RelayedMessage(
            //   uint256 indexed source, uint256 indexed nonce, bytes32 indexed messageHash,
            //   bytes32 returnDataHash) verifying topics 1, 2, AND 3 in the same block & tx!
            let mut mscan = LogScanRequest::new(req.dst_chain, block_number, block_number);
            mscan.addresses.push(messenger);
            mscan.topics[0] = Some(vec![superchain_relayed_message_topic()]);
            mscan.topics[1] = Some(vec![B256::from(U256::from(expected_source))]);
            mscan.topics[2] = Some(vec![B256::from(expected_nonce)]);
            mscan.topics[3] = Some(vec![expected_msg_hash]);
            let mlogs = self.erpc.get_logs_adaptive(&mscan).await?;
            let msg_matched = mlogs.iter().any(|ml| {
                !ml.removed
                    && ml.address() == messenger
                    && ml.transaction_hash == Some(tx_hash)
                    && ml.topics().first() == Some(&superchain_relayed_message_topic())
                    && decode_superchain_relayed_message(ml.topics(), ml.data().data.as_ref())
                        .is_ok_and(|ev| {
                            ev.source_chain_id == expected_source
                                && ev.nonce == expected_nonce
                                && ev.message_hash == expected_msg_hash
                        })
            });
            if !msg_matched {
                continue;
            }
            let receipt_key = SourceBridgeCorrelationId::SuperchainMessageHash(expected_msg_hash)
                .canonical_receipt_key(req.src_chain, req.dst_chain);
            return Ok(FillScanResult::Found(CandidateFill {
                receipt_key,
                tx_hash,
                log_index,
                block_hash,
                block_number,
                delivered_amount: amount,
            }));
        }
        Ok(FillScanResult::Pending)
    }

    async fn scan_native_op_stack_fill(
        &self,
        req: &ArrivalVerificationRequest,
        window: &ArrivalScanWindow,
        dst_bridge: Address,
        messenger: Address,
        expected_msg_hash: B256,
    ) -> Result<FillScanResult, BridgeError> {
        if expected_msg_hash.is_zero() {
            return Err(BridgeError::ArrivalVerificationFailed {
                protocol: BridgeProtocol::NativeOpStack,
                detail: Cow::Borrowed(
                    "Native OP Stack requires non-zero canonical expected_msg_hash",
                ),
            });
        }
        let relayed_txs = self
            .scan_relayed_message_txs(req.dst_chain, window, messenger, expected_msg_hash)
            .await?;
        if relayed_txs.is_empty() {
            return Ok(FillScanResult::Pending);
        }

        let mut scan = LogScanRequest::new(req.dst_chain, window.from_block, window.to_block);
        scan.addresses.push(dst_bridge);
        scan.topics[0] = Some(op_bridge_finalized_topics().to_vec());

        let logs = self.erpc.get_logs_adaptive(&scan).await?;
        for log in &logs {
            if log.removed || log.address() != dst_bridge {
                continue;
            }
            let Some((block_hash, block_number, tx_hash, log_index)) = extract_log_meta(log) else {
                continue;
            };
            if !relayed_txs.contains(&(block_number, tx_hash)) {
                continue;
            }
            let ev = decode_op_bridge_finalized(log.topics(), log.data().data.as_ref())?;
            if ev.to != req.recipient {
                continue;
            }
            let asset_matches = match (req.dst_asset.kind, ev.local_token) {
                (AssetKind::Native, None) => true,
                (AssetKind::Erc20(expected), Some(actual)) => expected == actual,
                _ => false,
            };
            if !asset_matches {
                continue;
            }
            // M4: Always derive receipt key strictly from canonical `expected_msg_hash` (never tx_hash!).
            let receipt_key = SourceBridgeCorrelationId::OpStackMessageHash(expected_msg_hash)
                .canonical_receipt_key(req.src_chain, req.dst_chain);
            return Ok(FillScanResult::Found(CandidateFill {
                receipt_key,
                tx_hash,
                log_index,
                block_hash,
                block_number,
                delivered_amount: ev.amount,
            }));
        }
        Ok(FillScanResult::Pending)
    }

    async fn scan_relayed_message_txs(
        &self,
        dst_chain: Chain,
        window: &ArrivalScanWindow,
        messenger: Address,
        expected_msg_hash: B256,
    ) -> Result<Vec<(u64, B256)>, BridgeError> {
        let mut msg_scan = LogScanRequest::new(dst_chain, window.from_block, window.to_block);
        msg_scan.addresses.push(messenger);
        msg_scan.topics[0] = Some(vec![op_relayed_message_topic()]);
        msg_scan.topics[1] = Some(vec![expected_msg_hash]);

        let logs = self.erpc.get_logs_adaptive(&msg_scan).await?;
        let mut matched = Vec::new();
        for log in &logs {
            if log.removed
                || log.address() != messenger
                || log.topics().first() != Some(&op_relayed_message_topic())
            {
                continue;
            }
            let Some((_, blk_num, tx_hash, _)) = extract_log_meta(log) else {
                continue;
            };
            if decode_op_relayed_message(
                BridgeProtocol::NativeOpStack,
                log.topics(),
                log.data().data.as_ref(),
            )? == expected_msg_hash
            {
                matched.push((blk_num, tx_hash));
            }
        }
        Ok(matched)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "strict Relay refund/fulfillment verification binding router, block_hash, asset, recipient, amount, request_id, and log window"
    )]
    async fn tx_has_strict_relay_fulfillment(
        &self,
        chain: Chain,
        block_hash: B256,
        block_number: u64,
        tx_hash: B256,
        transfer_log_index: u64,
        router: Address,
        asset: AssetId,
        recipient: Address,
        amount: U256,
        request_id: B256,
    ) -> Result<bool, BridgeError> {
        if block_hash.is_zero() || tx_hash.is_zero() || request_id.is_zero() {
            return Ok(false);
        }
        let mut scan = LogScanRequest::new(chain, block_number, block_number);
        scan.addresses.push(router);
        scan.topics[0] = Some(relay_solver_call_executed_topics().to_vec());
        let logs = self.erpc.get_logs_adaptive(&scan).await?;
        let tx_solver_windows = collect_sorted_solver_indices_by_tx(&logs, router);
        let sorted_indices = tx_solver_windows.get(&(tx_hash, block_hash, block_number));
        Ok(logs.iter().any(|l| {
            if l.removed
                || l.address() != router
                || l.transaction_hash != Some(tx_hash)
                || l.block_hash != Some(block_hash)
                || l.block_number != Some(block_number)
            {
                return false;
            }
            let Some(solver_idx) = l.log_index else {
                return false;
            };
            match asset.kind {
                AssetKind::Native => {
                    decode_relay_native_solver_call(l.topics(), l.data().data.as_ref(), request_id)
                        .is_some_and(|(to, amt)| to == recipient && amt == amount)
                }
                AssetKind::Erc20(token) => {
                    let prev_idx =
                        sorted_indices.and_then(|s| previous_solver_log_index(s, solver_idx));
                    let in_window = prev_idx.is_none_or(|p| transfer_log_index > p)
                        && transfer_log_index < solver_idx;
                    in_window
                        && (decode_relay_erc20_solver_call_v2(l.topics(), l.data().data.as_ref())
                            .is_some_and(|ev| {
                                ev.token == token
                                    && ev.recipient == recipient
                                    && ev.amount == amount
                                    && ev.request_id == request_id
                            })
                            || verify_relay_erc20_solver_call_v3(
                                l.topics(),
                                l.data().data.as_ref(),
                                token,
                                recipient,
                                amount,
                                request_id,
                            ))
                }
            }
        }))
    }

    async fn find_previous_ccip_exec_log_index(
        &self,
        dst_chain: Chain,
        off_ramp: Address,
        block_hash: B256,
        block_number: u64,
        tx_hash: B256,
        exec_log_index: u64,
    ) -> Result<Option<u64>, BridgeError> {
        let mut scan = LogScanRequest::new(dst_chain, block_number, block_number);
        scan.addresses.push(off_ramp);
        scan.topics[0] = Some(vec![
            ccip_execution_state_changed_topic(),
            ccip_v16_execution_state_changed_topic(),
        ]);
        let logs = self.erpc.get_logs_adaptive(&scan).await?;
        let mut prev: Option<u64> = None;
        for log in &logs {
            if log.removed
                || log.address() != off_ramp
                || log.block_hash != Some(block_hash)
                || log.block_number != Some(block_number)
                || log.transaction_hash != Some(tx_hash)
            {
                continue;
            }
            if let Some(idx) = log.log_index
                && idx < exec_log_index
            {
                prev = Some(prev.map_or(idx, |cur| cur.max(idx)));
            }
        }
        Ok(prev)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "strict CCIP same-tx ERC-20 credit scan pinned to block_hash, token address, and exclusive message log-index window"
    )]
    async fn scan_same_tx_erc20_credit(
        &self,
        protocol: BridgeProtocol,
        dst_chain: Chain,
        block_hash: B256,
        block_number: u64,
        tx_hash: B256,
        prev_exec_log_index: Option<u64>,
        exec_log_index: u64,
        dst_asset: AssetId,
        recipient: Address,
    ) -> Result<Option<U256>, BridgeError> {
        let AssetKind::Erc20(token) = dst_asset.kind else {
            return Ok(None);
        };
        let mut scan = LogScanRequest::new(dst_chain, block_number, block_number);
        scan.addresses.push(token);
        scan.topics[0] = Some(vec![erc20_transfer_topic()]);
        scan.topics[2] = Some(vec![recipient.into_word()]);
        let logs = self.erpc.get_logs_adaptive(&scan).await?;
        let mut total = U256::ZERO;
        let mut found = false;
        for log in &logs {
            if log.removed
                || log.address() != token
                || log.block_hash != Some(block_hash)
                || log.block_number != Some(block_number)
                || log.transaction_hash != Some(tx_hash)
            {
                continue;
            }
            let Some(log_idx) = log.log_index else {
                continue;
            };
            // Bound strictly to `(prev_exec_log_index, exec_log_index)` so batched OffRamp
            // executions in the same transaction NEVER double-count each other's ERC-20 transfers!
            if log_idx >= exec_log_index || prev_exec_log_index.is_some_and(|p| log_idx <= p) {
                continue;
            }
            let (_from, to, amt) =
                decode_erc20_transfer(protocol, log.topics(), log.data().data.as_ref())?;
            if to == recipient {
                total = total
                    .checked_add(amt)
                    .ok_or(BridgeError::ArrivalVerificationFailed {
                        protocol,
                        detail: Cow::Borrowed("ERC-20 transfer sum overflow"),
                    })?;
                found = true;
            }
        }
        Ok(found.then_some(total))
    }

    async fn verify_bool_probe(
        &self,
        protocol: BridgeProtocol,
        pinned_header: &SnapshotHeader,
        target: Address,
        calldata: bytes::Bytes,
        fail_msg: &'static str,
    ) -> Result<(), BridgeError> {
        let raw = self
            .erpc
            .eth_call_pinned(pinned_header, target, calldata)
            .await?;
        let ok = decode_bool_return(protocol, raw.as_ref())?;
        if !ok {
            return Err(BridgeError::ArrivalVerificationFailed {
                protocol,
                detail: Cow::Borrowed(fail_msg),
            });
        }
        Ok(())
    }

    async fn verify_protocol_storage_probes(
        &self,
        req: &ArrivalVerificationRequest,
        pinned_header: &SnapshotHeader,
        resolved_cctp_nonce: Option<B256>,
    ) -> Result<(), BridgeError> {
        match req.probe {
            ArrivalProtocolProbe::CctpV2 {
                message_transmitter,
                nonce,
                ..
            } => {
                // M5: Query Circle MessageTransmitterV2.usedNonces(raw_message_nonce) directly
                // per MessageTransmitterV2.sol:194-209 (using the Iris-populated nonce discovered
                // from destination `MessageReceived` when source `MessageSent` carried EMPTY_NONCE).
                let probe_nonce = resolved_cctp_nonce.unwrap_or(nonce);
                let raw = self
                    .erpc
                    .eth_call_pinned(
                        pinned_header,
                        message_transmitter,
                        encode_cctp_v2_used_nonces(probe_nonce),
                    )
                    .await?;
                let used = decode_u256_return(BridgeProtocol::CctpV2, raw.as_ref())?;
                if used != U256::from(1u64) {
                    return Err(BridgeError::ArrivalVerificationFailed {
                        protocol: BridgeProtocol::CctpV2,
                        detail: Cow::Owned(format!(
                            "CCTP v2 usedNonces(nonce) returned {used}, expected 1"
                        )),
                    });
                }
            }
            ArrivalProtocolProbe::Hyperlane {
                dst_mailbox,
                message_id,
                ..
            } => {
                self.verify_bool_probe(
                    BridgeProtocol::Hyperlane,
                    pinned_header,
                    dst_mailbox,
                    encode_hyperlane_delivered(message_id),
                    "Hyperlane Mailbox.delivered(message_id) is false",
                )
                .await?;
            }
            ArrivalProtocolProbe::SuperchainErc20 {
                messenger,
                expected_msg_hash,
                ..
            } => {
                self.verify_bool_probe(
                    BridgeProtocol::SuperchainErc20,
                    pinned_header,
                    messenger,
                    encode_op_successful_messages(expected_msg_hash),
                    "L2ToL2CrossDomainMessenger.successfulMessages(msg_hash) is false",
                )
                .await?;
            }
            ArrivalProtocolProbe::NativeOpStack {
                messenger,
                expected_msg_hash,
                ..
            } => {
                self.verify_bool_probe(
                    BridgeProtocol::NativeOpStack,
                    pinned_header,
                    messenger,
                    encode_op_successful_messages(expected_msg_hash),
                    "CrossDomainMessenger.successfulMessages(msg_hash) is false",
                )
                .await?;
            }
            ArrivalProtocolProbe::AcrossV3 { .. }
            | ArrivalProtocolProbe::StargateV2 { .. }
            | ArrivalProtocolProbe::ChainlinkCcip { .. }
            | ArrivalProtocolProbe::Everclear { .. }
            | ArrivalProtocolProbe::Relay { .. } => {}
        }
        Ok(())
    }

    async fn verify_recipient_balance(
        &self,
        protocol: BridgeProtocol,
        pinned_header: &SnapshotHeader,
        dst_asset: AssetId,
        recipient: Address,
        min_expected: U256,
    ) -> Result<(), BridgeError> {
        let observed = match dst_asset.kind {
            AssetKind::Native => {
                self.erpc
                    .get_balance_pinned(pinned_header, recipient)
                    .await?
            }
            AssetKind::Erc20(token) => {
                let raw = self
                    .erpc
                    .eth_call_pinned(pinned_header, token, encode_erc20_balance_of(recipient))
                    .await?;
                decode_u256_return(protocol, raw.as_ref())?
            }
        };
        if observed < min_expected {
            return Err(BridgeError::ArrivalVerificationFailed {
                protocol,
                detail: Cow::Owned(format!(
                    "destination balanceOf({recipient}) at pinned block is {observed} < delivered {min_expected}"
                )),
            });
        }
        Ok(())
    }

    async fn verify_log_block_canonical(
        &self,
        chain: Chain,
        expected_hash: B256,
        expected_number: u64,
    ) -> Result<Option<SnapshotHeader>, BridgeError> {
        let header = match self.erpc.fetch_block_by_hash(chain, expected_hash).await {
            Ok(hdr) => hdr,
            Err(RpcError::ReorgDetected { .. } | RpcError::BlockNotFound { .. }) => {
                return Ok(None);
            }
            Err(other) => return Err(BridgeError::Rpc(other)),
        };
        if header.block_number != expected_number {
            return Ok(None);
        }
        match self.erpc.verify_header_canonical(&header).await {
            Ok(()) => Ok(Some(header)),
            Err(RpcError::ReorgDetected { .. } | RpcError::BlockNotFound { .. }) => Ok(None),
            Err(other) => Err(BridgeError::Rpc(other)),
        }
    }

    /// Loads the persisted [`SagaRecord`] directly from `store` by `saga_id`, verifies its
    /// persisted `source_tx_hash` against a canonical succeeded (`status == 1`) source-chain
    /// transaction receipt via `hpm-rpc::ErpcClient`, validates logs strictly against the store's
    /// persisted `(expected_src_emitter, dst_chain, expected_dst_asset, recipient)`, and mints a
    /// sealed [`VerifiedSourceConfirmation`] (`R3-B3`).
    ///
    /// Accepts ZERO caller-supplied `SagaRecord` or `expected_src_emitter` — all expected bridge
    /// intent comes strictly from durable `CrossChainSagaStore` state!
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError`] if the saga is missing, requires legacy migration, has no
    /// `source_tx_hash`, receipt is missing/reverted/reorged, or source logs disagree with
    /// persisted saga intent.
    pub async fn verify_source_tx_confirmation(
        &self,
        store: &CrossChainSagaStore,
        saga_id: B256,
        now_unix_secs: u64,
    ) -> Result<VerifiedSourceConfirmation, BridgeError> {
        let saga = store
            .load_saga(saga_id)?
            .ok_or(BridgeError::SagaNotFound(saga_id))?;
        if saga.needs_reverification() {
            return Err(BridgeError::LegacySagaNeedsReverification { saga_id });
        }
        self.verify_source_tx_confirmation_inner(
            &saga,
            saga.expected_src_emitter,
            saga.expected_dst_asset,
            saga.expected_dst_emitter,
            now_unix_secs,
        )
        .await
    }

    /// Re-verifies a legacy pre-upgrade saga row (`schema_version < 2`, `R3-M10`) loaded directly
    /// from `store` against its canonical onchain source transaction receipt, preserving any
    /// already-pinned non-zero identity fields and minting a sealed [`VerifiedSourceConfirmation`]
    /// for [`crate::CrossChainSagaStore::reverify_legacy_saga_from_source`].
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError`] if the saga is missing, is ALREADY on the current schema version
    /// (`>= 2`), any fallback conflicts with an already-pinned non-zero identity field, or the
    /// source receipt fails canonical/event validation.
    pub async fn verify_legacy_source_tx_confirmation(
        &self,
        store: &CrossChainSagaStore,
        saga_id: B256,
        fallback_src_emitter: Address,
        fallback_dst_asset: AssetId,
        fallback_dst_emitter: Address,
        now_unix_secs: u64,
    ) -> Result<VerifiedSourceConfirmation, BridgeError> {
        let saga = store
            .load_saga(saga_id)?
            .ok_or(BridgeError::SagaNotFound(saga_id))?;
        if saga.schema_version >= CURRENT_SAGA_SCHEMA_VERSION {
            return Err(BridgeError::IllegalSagaTransition {
                saga_id,
                from: saga.state,
                attempted: "verify_legacy_source_tx_confirmation",
                detail: Cow::Borrowed(
                    "legacy source re-verification is restricted strictly to pre-v3 saga rows",
                ),
            });
        }
        let resolved_src_emitter = resolve_legacy_address(
            saga.protocol,
            saga.expected_src_emitter,
            fallback_src_emitter,
            "legacy saga already pins expected_src_emitter; fallback conflicts",
        )?;
        let resolved_dst_emitter = resolve_legacy_address(
            saga.protocol,
            saga.expected_dst_emitter,
            fallback_dst_emitter,
            "legacy saga already pins expected_dst_emitter; fallback conflicts",
        )?;
        let resolved_dst_asset = resolve_legacy_dst_asset(&saga, fallback_dst_asset)?;

        self.verify_source_tx_confirmation_inner(
            &saga,
            resolved_src_emitter,
            resolved_dst_asset,
            resolved_dst_emitter,
            now_unix_secs,
        )
        .await
    }

    async fn verify_source_tx_confirmation_inner(
        &self,
        saga: &SagaRecord,
        expected_src_emitter: Address,
        expected_dst_asset: AssetId,
        expected_dst_emitter: Address,
        now_unix_secs: u64,
    ) -> Result<VerifiedSourceConfirmation, BridgeError> {
        let Some(source_tx_hash) = saga.source_tx_hash else {
            return Err(BridgeError::ArrivalVerificationFailed {
                protocol: saga.protocol,
                detail: Cow::Borrowed("saga has no recorded source_tx_hash"),
            });
        };
        if source_tx_hash.is_zero()
            || expected_src_emitter.is_zero()
            || expected_dst_emitter.is_zero()
            || saga.recipient.is_zero()
            || expected_dst_asset.chain != saga.dst_chain
        {
            return Err(BridgeError::ArrivalVerificationFailed {
                protocol: saga.protocol,
                detail: Cow::Borrowed(
                    "invalid zero source_tx_hash, emitter, recipient, or mismatched expected_dst_asset chain",
                ),
            });
        }
        if matches!(expected_dst_asset.kind, AssetKind::Erc20(tok) if tok.is_zero()) {
            return Err(BridgeError::ArrivalVerificationFailed {
                protocol: saga.protocol,
                detail: Cow::Borrowed("expected_dst_asset ERC-20 token address cannot be zero"),
            });
        }

        let (receipt, header) =
            fetch_verified_canonical_receipt(self.erpc, saga.src_chain, source_tx_hash).await?;
        let (source_bridge_id, legacy_source_bridge_id, verified_recipient) =
            extract_source_bridge_id_from_receipt(
                saga,
                expected_dst_asset,
                expected_src_emitter,
                &receipt,
            )?;
        if verified_recipient != saga.recipient {
            return Err(BridgeError::ArrivalVerificationFailed {
                protocol: saga.protocol,
                detail: Cow::Borrowed(
                    "decoded source receipt recipient disagrees with persisted saga.recipient",
                ),
            });
        }
        if let Some(prebound) = saga.expected_source_bridge_id
            && saga.state != crate::saga::SagaState::SourceReorged
            && prebound != source_bridge_id
            && legacy_source_bridge_id != Some(prebound)
        {
            return Err(BridgeError::ArrivalVerificationFailed {
                protocol: saga.protocol,
                detail: Cow::Borrowed(
                    "source receipt correlation ID disagrees with saga pre-bound expected_source_bridge_id",
                ),
            });
        }

        Ok(VerifiedSourceConfirmation {
            saga_id: saga.saga_id,
            protocol: saga.protocol,
            src_chain: saga.src_chain,
            dst_chain: saga.dst_chain,
            source_tx_hash,
            source_block_hash: header.block_hash,
            source_block_number: header.block_number,
            source_bridge_id,
            legacy_source_bridge_id,
            verified_src_emitter: expected_src_emitter,
            verified_dst_asset: expected_dst_asset,
            verified_dst_emitter: expected_dst_emitter,
            verified_recipient,
            verified_at_unix_secs: now_unix_secs,
        })
    }
}

fn resolve_legacy_address(
    protocol: BridgeProtocol,
    pinned: Address,
    fallback: Address,
    conflict_msg: &'static str,
) -> Result<Address, BridgeError> {
    if !pinned.is_zero() {
        if !fallback.is_zero() && fallback != pinned {
            return Err(BridgeError::ArrivalVerificationFailed {
                protocol,
                detail: Cow::Borrowed(conflict_msg),
            });
        }
        return Ok(pinned);
    }
    Ok(fallback)
}

fn resolve_legacy_dst_asset(saga: &SagaRecord, fallback: AssetId) -> Result<AssetId, BridgeError> {
    let pinned_is_uninitialized =
        matches!(saga.expected_dst_asset.kind, AssetKind::Erc20(tok) if tok.is_zero());
    if !pinned_is_uninitialized {
        if fallback != saga.expected_dst_asset {
            return Err(BridgeError::ArrivalVerificationFailed {
                protocol: saga.protocol,
                detail: Cow::Borrowed(
                    "legacy saga already pins expected_dst_asset; fallback conflicts",
                ),
            });
        }
        return Ok(saga.expected_dst_asset);
    }
    Ok(fallback)
}

/// Concurrently polls two fallible futures to completion without requiring `tokio` as a
/// non-dev dependency, returning the first error immediately (`#80`).
async fn try_join2<T, U, E>(
    fut_a: impl Future<Output = Result<T, E>> + Send,
    fut_b: impl Future<Output = Result<U, E>> + Send,
) -> Result<(T, U), E>
where
    T: Send,
    U: Send,
    E: Send,
{
    let mut fut_a = pin!(fut_a);
    let mut fut_b = pin!(fut_b);
    let mut out_a: Option<T> = None;
    let mut out_b: Option<U> = None;

    poll_fn(|cx| {
        if out_a.is_none()
            && let Poll::Ready(res) = fut_a.as_mut().poll(cx)
        {
            match res {
                Ok(val) => out_a = Some(val),
                Err(err) => return Poll::Ready(Err(err)),
            }
        }
        if out_b.is_none()
            && let Poll::Ready(res) = fut_b.as_mut().poll(cx)
        {
            match res {
                Ok(val) => out_b = Some(val),
                Err(err) => return Poll::Ready(Err(err)),
            }
        }
        match (out_a.take(), out_b.take()) {
            (Some(a), Some(b)) => Poll::Ready(Ok((a, b))),
            (a, b) => {
                out_a = a;
                out_b = b;
                Poll::Pending
            }
        }
    })
    .await
}

#[expect(
    clippy::too_many_arguments,
    reason = "strict Relay ERC-20 v2/v3 per-call window fulfillment matcher binding token, recipient, amount, request_id, block_hash, and transfer log index"
)]
fn match_relay_erc20_solver_log(
    req: &ArrivalVerificationRequest,
    dst_router: Address,
    expected_tok: Address,
    request_id: B256,
    block_hash: B256,
    block_number: u64,
    tx_hash: B256,
    prev_solver_idx: Option<u64>,
    solver_idx: u64,
    consumed_transfers: &BTreeSet<u64>,
    tx_xfer_logs: &[&Log],
    solver_log: &Log,
) -> Option<(U256, u64)> {
    if let Some(v2) =
        decode_relay_erc20_solver_call_v2(solver_log.topics(), solver_log.data().data.as_ref())
    {
        if v2.token != expected_tok || v2.recipient != req.recipient || v2.request_id != request_id
        {
            return None;
        }
        for &xl in tx_xfer_logs {
            let Some(xfer_idx) = relay_window_matching_transfer_index(
                xl,
                expected_tok,
                tx_hash,
                block_hash,
                block_number,
                prev_solver_idx,
                solver_idx,
                consumed_transfers,
            ) else {
                continue;
            };
            if decode_erc20_transfer(BridgeProtocol::Relay, xl.topics(), xl.data().data.as_ref())
                .is_ok_and(|(from, to, amt)| {
                    from == dst_router && to == req.recipient && amt == v2.amount
                })
            {
                return Some((v2.amount, xfer_idx));
            }
        }
        return None;
    }

    // V3 path: verify exact Keccak-256 `dataHash == keccak256(transfer(recipient, amt) || request_id)`
    // strictly against an unconsumed `Transfer(dst_router, recipient, amt)` in the SAME block
    // (`block_hash`, `block_number`) inside `(prev_solver_idx, solver_idx)`.
    for &xl in tx_xfer_logs {
        let Some(xfer_idx) = relay_window_matching_transfer_index(
            xl,
            expected_tok,
            tx_hash,
            block_hash,
            block_number,
            prev_solver_idx,
            solver_idx,
            consumed_transfers,
        ) else {
            continue;
        };
        if let Ok((from, to, amt)) =
            decode_erc20_transfer(BridgeProtocol::Relay, xl.topics(), xl.data().data.as_ref())
            && from == dst_router
            && to == req.recipient
            && verify_relay_erc20_solver_call_v3(
                solver_log.topics(),
                solver_log.data().data.as_ref(),
                expected_tok,
                req.recipient,
                amt,
                request_id,
            )
        {
            return Some((amt, xfer_idx));
        }
    }
    None
}

fn collect_sorted_solver_indices_by_tx(
    router_logs: &[Log],
    router: Address,
) -> BTreeMap<(B256, B256, u64), Vec<u64>> {
    let mut map: BTreeMap<(B256, B256, u64), Vec<u64>> = BTreeMap::new();
    for log in router_logs {
        if log.removed || log.address() != router {
            continue;
        }
        if let Some((blk_hash, blk_num, tx_hash, idx)) = extract_log_meta(log) {
            map.entry((tx_hash, blk_hash, blk_num))
                .or_default()
                .push(idx);
        }
    }
    for indices in map.values_mut() {
        indices.sort_unstable();
        indices.dedup();
    }
    map
}

fn previous_solver_log_index(sorted_indices: &[u64], solver_idx: u64) -> Option<u64> {
    let pos = sorted_indices.partition_point(|&idx| idx < solver_idx);
    pos.checked_sub(1)
        .and_then(|prev_pos| sorted_indices.get(prev_pos).copied())
}

#[expect(
    clippy::too_many_arguments,
    reason = "Relay ERC-20 transfer window matcher enforcing exact (tx_hash, block_hash, block_number) and exclusive solver index bounds"
)]
fn relay_window_matching_transfer_index(
    xl: &Log,
    expected_tok: Address,
    tx_hash: B256,
    block_hash: B256,
    block_number: u64,
    prev_solver_idx: Option<u64>,
    solver_idx: u64,
    consumed_transfers: &BTreeSet<u64>,
) -> Option<u64> {
    if xl.removed
        || xl.address() != expected_tok
        || xl.transaction_hash != Some(tx_hash)
        || xl.block_hash != Some(block_hash)
        || xl.block_number != Some(block_number)
        || block_hash.is_zero()
    {
        return None;
    }
    let xfer_idx = xl.log_index?;
    if consumed_transfers.contains(&xfer_idx) {
        return None;
    }
    let after_prev = prev_solver_idx.is_none_or(|prev| xfer_idx > prev);
    (after_prev && xfer_idx < solver_idx).then_some(xfer_idx)
}

/// Fetches `eth_getTransactionReceipt(tx_hash)` over the hardened `ErpcClient` transport,
/// requires `receipt.transaction_hash == tx_hash`, `receipt.status() == true`, non-zero block
/// metadata, AND live canonical inclusion via `erpc.fetch_block_by_hash` +
/// `erpc.verify_header_canonical` (`R2-B3`, `R2-M1`).
async fn fetch_verified_canonical_receipt(
    erpc: &ErpcClient,
    chain: Chain,
    tx_hash: B256,
) -> Result<(TransactionReceipt, SnapshotHeader), BridgeError> {
    let CanonicalReceipt { receipt, header } = erpc
        .get_receipt_canonical(chain, tx_hash)
        .await
        .map_err(|error| match error {
            RpcError::InvalidReceipt { .. } => BridgeError::Storage(error.to_string()),
            _ => error.into(),
        })?
        .ok_or_else(|| {
            BridgeError::Storage(format!(
                "transaction receipt {tx_hash} not found on {chain}"
            ))
        })?;
    if !receipt.status() {
        return Err(BridgeError::Storage(format!(
            "transaction {tx_hash} reverted onchain (status == 0)"
        )));
    }
    Ok((receipt, header))
}

fn extract_source_bridge_id_from_receipt(
    saga: &SagaRecord,
    expected_dst_asset: AssetId,
    expected_src_emitter: Address,
    receipt: &TransactionReceipt,
) -> Result<
    (
        SourceBridgeCorrelationId,
        Option<SourceBridgeCorrelationId>,
        Address,
    ),
    BridgeError,
> {
    let logs = receipt.inner.logs();
    let found = match saga.protocol {
        BridgeProtocol::AcrossV3 => extract_across_source_id(
            logs,
            expected_src_emitter,
            saga.dst_chain,
            expected_dst_asset,
            saga.recipient,
        )
        .map(|id| (id, None, saga.recipient)),
        BridgeProtocol::CctpV2 => extract_cctp_source_id(
            logs,
            expected_src_emitter,
            saga.src_chain,
            saga.dst_chain,
            saga.recipient,
        )
        .map(|(id, legacy_id)| (id, legacy_id, saga.recipient)),
        BridgeProtocol::StargateV2 => {
            extract_stargate_source_id(logs, expected_src_emitter, saga.dst_chain)
                .map(|id| (id, None, saga.recipient))
        }
        BridgeProtocol::ChainlinkCcip => extract_ccip_source_id(
            logs,
            expected_src_emitter,
            saga.src_chain,
            saga.dst_chain,
            saga.recipient,
        )
        .map(|(id, rcpt)| (id, None, rcpt)),
        BridgeProtocol::Everclear => extract_everclear_source_id(
            logs,
            expected_src_emitter,
            saga.dst_chain,
            expected_dst_asset,
            saga.recipient,
        )
        .map(|id| (id, None, saga.recipient)),
        BridgeProtocol::Relay => {
            extract_relay_source_id(logs, expected_src_emitter).map(|id| (id, None, saga.recipient))
        }
        BridgeProtocol::Hyperlane => {
            extract_hyperlane_source_id(logs, expected_src_emitter, saga.dst_chain, saga.recipient)
                .map(|id| (id, None, saga.recipient))
        }
        BridgeProtocol::SuperchainErc20 => extract_superchain_source_id(
            logs,
            expected_src_emitter,
            saga.src_chain,
            saga.dst_chain,
            saga.recipient,
        )
        .map(|id| (id, None, saga.recipient)),
        BridgeProtocol::NativeOpStack => extract_op_stack_source_id(logs, expected_src_emitter)
            .map(|id| (id, None, saga.recipient)),
    };
    found.ok_or(BridgeError::ArrivalVerificationFailed {
        protocol: saga.protocol,
        detail: Cow::Borrowed(
            "canonical source receipt does not contain a matching bridge initiation event for saga",
        ),
    })
}

fn extract_across_source_id(
    logs: &[Log],
    emitter: Address,
    dst_chain: Chain,
    expected_dst_asset: AssetId,
    expected_recipient: Address,
) -> Option<SourceBridgeCorrelationId> {
    let expected_tok = match expected_dst_asset.kind {
        AssetKind::Erc20(t) => t,
        AssetKind::Native => canonical_wrapped_native(dst_chain),
    };
    for log in logs {
        if log.removed || log.address() != emitter {
            continue;
        }
        if let Some(dep) = decode_across_source_deposit(log.topics(), log.data().data.as_ref())
            && dep.destination_chain_id == dst_chain.chain_id().0
            && dep.recipient == expected_recipient
            && dep.output_token == expected_tok
            && !dep.deposit_id.is_zero()
        {
            return Some(SourceBridgeCorrelationId::AcrossDepositId(dep.deposit_id));
        }
    }
    None
}

fn extract_cctp_source_id(
    logs: &[Log],
    emitter: Address,
    src_chain: Chain,
    dst_chain: Chain,
    expected_recipient: Address,
) -> Option<(SourceBridgeCorrelationId, Option<SourceBridgeCorrelationId>)> {
    let want_src_dom = cctp_domain(src_chain);
    let want_dst_dom = cctp_domain(dst_chain);
    // Filter source `DepositForBurn` logs STRICTLY by the canonical Circle `TokenMessengerV2`
    // emitter address, rejecting arbitrary/spoofed emitters and verifying exact burn amount!
    let mut canonical_burn_amount: Option<U256> = None;
    let mut matching_burns = 0usize;
    for log in logs {
        if log.removed || log.address() != crate::adapters::CCTP_V2_TOKEN_MESSENGER {
            continue;
        }
        if let Some((dom, rcpt, amount)) =
            decode_cctp_source_deposit_for_burn(log.topics(), log.data().data.as_ref())
        {
            if dom != want_dst_dom || rcpt != expected_recipient || amount.is_zero() {
                return None;
            }
            canonical_burn_amount = Some(amount);
            matching_burns = matching_burns.saturating_add(1);
        }
    }
    // Fail closed on BOTH nonzero-nonce and empty-nonce CCTP v2 source receipts unless a unique
    // canonical Circle `TokenMessengerV2::DepositForBurn` event proves `(destinationDomain,
    // mintRecipient, amount > 0)`!
    if matching_burns != 1 || canonical_burn_amount.is_none() {
        return None;
    }
    let mut matched: Option<(SourceBridgeCorrelationId, Option<SourceBridgeCorrelationId>)> = None;
    for log in logs {
        if log.removed || log.address() != emitter {
            continue;
        }
        if let Some(msg) = decode_cctp_source_message_sent(log.topics(), log.data().data.as_ref())
            && msg.source_domain == want_src_dom
            && msg.destination_domain == want_dst_dom
        {
            // Enforce exact `BurnMessageV2` recipient and burn-amount parity against the canonical
            // `TokenMessengerV2::DepositForBurn` event on BOTH nonzero-nonce and empty-nonce paths.
            if msg.burn_mint_recipient != Some(expected_recipient)
                || msg.burn_amount != canonical_burn_amount
            {
                return None;
            }
            let candidate = if !msg.nonce.is_zero() {
                (SourceBridgeCorrelationId::CctpMessageNonce(msg.nonce), None)
            } else if let Some(body_hash) = msg.message_body_hash {
                // Live Circle CCTP v2 `MessageTransmitterV2.sendMessage()` emits `EMPTY_NONCE =
                // bytes32(0)` on the source chain: bind strictly to `(source_domain,
                // destination_domain, immutable_burn_body_hash)`, require a unique canonical
                // `TokenMessengerV2::DepositForBurn` with matching `(destinationDomain,
                // mintRecipient, amount)`, and expose the legacy full-body correlation digest
                // for in-flight upgrade reconciliation!
                let immutable_id =
                    SourceBridgeCorrelationId::CctpMessageNonce(compute_cctp_v2_body_correlation(
                        msg.source_domain,
                        msg.destination_domain,
                        body_hash,
                    ));
                let legacy_id = msg.legacy_full_body_hash.map(|legacy_hash| {
                    SourceBridgeCorrelationId::CctpMessageNonce(compute_cctp_v2_body_correlation(
                        msg.source_domain,
                        msg.destination_domain,
                        legacy_hash,
                    ))
                });
                (immutable_id, legacy_id)
            } else {
                continue;
            };
            if matched.is_some() {
                // Ambiguous multiple matching CCTP MessageSent events in one source tx: fail closed!
                return None;
            }
            matched = Some(candidate);
        }
    }
    matched
}

fn extract_stargate_source_id(
    logs: &[Log],
    emitter: Address,
    dst_chain: Chain,
) -> Option<SourceBridgeCorrelationId> {
    let want_eid = layerzero_eid(dst_chain);
    for log in logs {
        if log.removed || log.address() != emitter {
            continue;
        }
        if let Some((guid, dst_eid, _)) =
            decode_stargate_oft_sent(log.topics(), log.data().data.as_ref())
            && dst_eid == want_eid
        {
            return Some(SourceBridgeCorrelationId::StargateGuid(guid));
        }
    }
    None
}

fn extract_ccip_source_id(
    logs: &[Log],
    emitter: Address,
    src_chain: Chain,
    dst_chain: Chain,
    expected_recipient: Address,
) -> Option<(SourceBridgeCorrelationId, Address)> {
    let want_src = ccip_chain_selector(src_chain);
    let want_dst = ccip_chain_selector(dst_chain);
    for log in logs {
        if log.removed || log.address() != emitter {
            continue;
        }
        if let Some(send) = decode_ccip_source_send(log.topics(), log.data().data.as_ref())
            && send.source_chain_selector == want_src
            && send.dest_chain_selector.is_none_or(|d| d == want_dst)
            && send.receiver == expected_recipient
        {
            return Some((
                SourceBridgeCorrelationId::CcipMessageId(send.message_id),
                send.receiver,
            ));
        }
    }
    None
}

fn extract_everclear_source_id(
    logs: &[Log],
    emitter: Address,
    dst_chain: Chain,
    expected_dst_asset: AssetId,
    expected_recipient: Address,
) -> Option<SourceBridgeCorrelationId> {
    let want_dst = u32::try_from(dst_chain.chain_id().0).ok()?;
    for log in logs {
        if log.removed || log.address() != emitter {
            continue;
        }
        if let Some(ev) = decode_everclear_source_intent(log.topics(), log.data().data.as_ref())
            && ev.receiver == expected_recipient
            && ev.destinations.contains(&want_dst)
        {
            let asset_ok = match (expected_dst_asset.kind, ev.output_asset) {
                (AssetKind::Erc20(tok), Some(out)) => tok == out,
                (_, None) => true,
                (AssetKind::Native, Some(out)) => out == canonical_wrapped_native(dst_chain),
            };
            if asset_ok {
                return Some(SourceBridgeCorrelationId::EverclearIntentId(ev.intent_id));
            }
        }
    }
    None
}

fn extract_relay_source_id(logs: &[Log], emitter: Address) -> Option<SourceBridgeCorrelationId> {
    for log in logs {
        if log.removed || log.address() != emitter {
            continue;
        }
        if let Some(req_id) = decode_relay_source_request_id(log.topics(), log.data().data.as_ref())
        {
            return Some(SourceBridgeCorrelationId::RelayRequestId(req_id));
        }
    }
    None
}

fn extract_hyperlane_source_id(
    logs: &[Log],
    emitter: Address,
    dst_chain: Chain,
    expected_recipient: Address,
) -> Option<SourceBridgeCorrelationId> {
    let want_dom = hyperlane_domain(dst_chain);
    for log in logs {
        if log.removed {
            continue;
        }
        if let Some((dest, rcpt, _)) =
            decode_hyperlane_sent_transfer(log.topics(), log.data().data.as_ref())
            && (dest != want_dom || rcpt != expected_recipient)
        {
            return None;
        }
    }
    for log in logs {
        if log.removed || log.address() != emitter {
            continue;
        }
        if let Some(msg_id) = decode_hyperlane_dispatch_id(log.topics(), log.data().data.as_ref()) {
            return Some(SourceBridgeCorrelationId::HyperlaneMessageId(msg_id));
        }
    }
    None
}

fn extract_superchain_source_id(
    logs: &[Log],
    emitter: Address,
    src_chain: Chain,
    dst_chain: Chain,
    expected_recipient: Address,
) -> Option<SourceBridgeCorrelationId> {
    let want_dst = dst_chain.chain_id().0;
    for log in logs {
        if log.removed {
            continue;
        }
        if let Some((_, to, _, dest)) =
            decode_superchain_send_erc20(log.topics(), log.data().data.as_ref())
            && (dest != want_dst || to != expected_recipient)
        {
            return None;
        }
    }
    for log in logs {
        if log.removed || log.address() != emitter {
            continue;
        }
        if let Some(sent) = decode_superchain_sent_message(
            src_chain.chain_id().0,
            log.topics(),
            log.data().data.as_ref(),
        ) && sent.destination_chain_id == want_dst
        {
            return Some(SourceBridgeCorrelationId::SuperchainMessageHash(
                sent.message_hash,
            ));
        }
    }
    None
}

fn extract_op_stack_source_id(logs: &[Log], emitter: Address) -> Option<SourceBridgeCorrelationId> {
    let ext_value = logs
        .iter()
        .find_map(|l| {
            (!l.removed && l.address() == emitter)
                .then(|| decode_op_sent_message_extension(l.topics(), l.data().data.as_ref()))
                .flatten()
        })
        .unwrap_or(U256::ZERO);
    for log in logs {
        if log.removed || log.address() != emitter {
            continue;
        }
        if let Some(msg_hash) =
            decode_op_sent_message_hash(log.topics(), log.data().data.as_ref(), ext_value)
        {
            return Some(SourceBridgeCorrelationId::OpStackMessageHash(msg_hash));
        }
    }
    None
}

struct MatchedCctpMessageReceived {
    block_hash: B256,
    block_number: u64,
    tx_hash: B256,
    log_index: u64,
    resolved_iris_nonce: B256,
}

enum FillScanResult {
    Pending,
    NeedsManualRelay(Cow<'static, str>),
    Found(CandidateFill),
    FoundWithCctpNonce(CandidateFill, B256),
}

fn build_source_refund_scan(
    req: &RefundVerificationRequest,
    window: &ArrivalScanWindow,
) -> Option<LogScanRequest> {
    if !req.protocol.supports_automatic_source_refund() {
        return None;
    }
    let mut scan = LogScanRequest::new(req.src_chain, window.from_block, window.to_block);
    match req.protocol {
        BridgeProtocol::AcrossV3 => {
            scan.addresses.push(req.src_contract);
            scan.topics[0] = Some(across_refund_event_topics().to_vec());
        }
        BridgeProtocol::Everclear => {
            let id = req.intent_id.filter(|v| !v.is_zero())?;
            scan.addresses.push(req.src_contract);
            // Only `Settled` represents a source-chain refund/settlement (never `IntentFilled`!).
            scan.topics[0] = Some(vec![everclear_settled_topic()]);
            scan.topics[1] = Some(vec![id]);
        }
        BridgeProtocol::Relay => {
            if let AssetKind::Erc20(token) = req.src_asset.kind {
                scan.addresses.push(token);
                scan.topics[0] = Some(vec![erc20_transfer_topic()]);
                scan.topics[1] = Some(vec![req.src_contract.into_word()]);
                scan.topics[2] = Some(vec![req.refund_recipient.into_word()]);
            } else {
                scan.addresses.push(req.src_contract);
                scan.topics[0] = Some(vec![relay_solver_native_transfer_topic()]);
            }
        }
        _ => return None,
    }
    Some(scan)
}

fn decode_source_refund_amount(
    req: &RefundVerificationRequest,
    log: &Log,
) -> Result<Option<U256>, BridgeError> {
    match req.protocol {
        BridgeProtocol::AcrossV3 => {
            let token = match req.src_asset.kind {
                AssetKind::Erc20(tok) => tok,
                AssetKind::Native => {
                    let weth = canonical_wrapped_native(req.src_chain);
                    if weth.is_zero() {
                        return Ok(None);
                    }
                    weth
                }
            };
            decode_across_refund_for_recipient(
                log.topics(),
                log.data().data.as_ref(),
                token,
                req.refund_recipient,
            )
        }
        BridgeProtocol::Everclear => {
            let Some(expected_id) = req.intent_id.filter(|v| !v.is_zero()) else {
                return Ok(None);
            };
            if log.topics().first() != Some(&everclear_settled_topic()) {
                return Ok(None);
            }
            let ev = decode_everclear_event(log.topics(), log.data().data.as_ref())?;
            let id_ok = ev.intent_id == expected_id;
            let asset_ok = matches!(req.src_asset.kind, AssetKind::Erc20(t) if t == ev.asset);
            let recipient_ok = ev.recipient == req.refund_recipient;
            Ok((id_ok && asset_ok && recipient_ok).then_some(ev.amount))
        }
        BridgeProtocol::Relay => match req.src_asset.kind {
            AssetKind::Erc20(expected_token) => {
                if log.address() != expected_token {
                    return Ok(None);
                }
                let (from, to, amt) = decode_erc20_transfer(
                    BridgeProtocol::Relay,
                    log.topics(),
                    log.data().data.as_ref(),
                )?;
                Ok((from == req.src_contract && to == req.refund_recipient).then_some(amt))
            }
            AssetKind::Native => {
                if log.address() != req.src_contract {
                    return Ok(None);
                }
                let (to, amt) =
                    decode_relay_native_transfer(log.topics(), log.data().data.as_ref())?;
                Ok((to == req.refund_recipient).then_some(amt))
            }
        },
        _ => Ok(None),
    }
}

struct CcipWindowSummary {
    latest_success: Option<(B256, u64, B256, u64)>,
    saw_failure: bool,
    saw_non_terminal: Option<u8>,
}

fn summarize_ccip_logs(
    logs: &[Log],
    off_ramp: Address,
    expected_src_selector: u64,
    message_id: B256,
) -> Result<CcipWindowSummary, BridgeError> {
    let mut latest_success: Option<(B256, u64, B256, u64)> = None;
    let mut saw_failure = false;
    let mut saw_non_terminal: Option<u8> = None;

    for log in logs {
        if log.removed || log.address() != off_ramp {
            continue;
        }
        let Some(&sig) = log.topics().first() else {
            continue;
        };
        if sig != ccip_execution_state_changed_topic()
            && sig != ccip_v16_execution_state_changed_topic()
        {
            continue;
        }
        let Some((block_hash, block_number, tx_hash, log_index)) = extract_log_meta(log) else {
            continue;
        };
        let ev = decode_ccip_execution_state(log.topics(), log.data().data.as_ref())?;
        if ev.message_id != message_id {
            continue;
        }
        if let Some(src_sel) = ev.source_chain_selector
            && src_sel != expected_src_selector
        {
            continue;
        }
        match ev.state {
            2 => {
                let is_newer = latest_success.is_none_or(|(_, prev_blk, _, prev_idx)| {
                    (block_number, log_index) >= (prev_blk, prev_idx)
                });
                if is_newer {
                    latest_success = Some((block_hash, block_number, tx_hash, log_index));
                }
            }
            3 => saw_failure = true,
            other => saw_non_terminal = Some(other),
        }
    }

    Ok(CcipWindowSummary {
        latest_success,
        saw_failure,
        saw_non_terminal,
    })
}

fn extract_log_meta(log: &Log) -> Option<(B256, u64, B256, u64)> {
    Some((
        log.block_hash?,
        log.block_number?,
        log.transaction_hash?,
        log.log_index?,
    ))
}
