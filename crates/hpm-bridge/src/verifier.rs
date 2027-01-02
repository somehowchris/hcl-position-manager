//! 100% RPC-only [`ArrivalVerifier`] verifying cross-chain destination fills and canonical source
//! refunds exclusively through [`hpm_rpc::ErpcClient`] (`SPEC-07 §4`, `ADR-001`).
//!
//! Zero external bridge explorer / relayer / Iris HTTP APIs are EVER called: every fill, storage
//! slot/view probe (`usedNonces`, `delivered`, `successfulMessages`), balance delta, and finality
//! confirmation check is pinned strictly to canonical EIP-1898 block headers.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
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
    across_claimed_relayer_refund_topic, across_executed_relayer_refund_root_topic,
    across_fill_event_topics, across_refund_event_topics, ccip_execution_state_changed_topic,
    ccip_v16_execution_state_changed_topic, cctp_message_received_body_matches_correlation,
    cctp_message_received_topic, cctp_mint_and_withdraw_topic, compute_cctp_v2_body_correlation,
    decode_across_fill_log, decode_across_refund_for_recipient, decode_across_source_deposit,
    decode_bool_return, decode_ccip_execution_state, decode_ccip_source_send,
    decode_cctp_message_received_raw, decode_cctp_mint_and_withdraw,
    decode_cctp_source_deposit_for_burn, decode_cctp_source_message_sent, decode_erc20_transfer,
    decode_everclear_event, decode_everclear_source_intent, decode_hyperlane_dispatch_id,
    decode_hyperlane_process_id, decode_hyperlane_received_transfer,
    decode_hyperlane_sent_transfer, decode_op_bridge_finalized, decode_op_relayed_message,
    decode_op_sent_message_extension, decode_op_sent_message_hash,
    decode_relay_erc20_solver_call_v2, decode_relay_native_transfer,
    decode_relay_source_request_id, decode_stargate_oft_received, decode_stargate_oft_sent,
    decode_superchain_relay_erc20, decode_superchain_relayed_message, decode_superchain_send_erc20,
    decode_superchain_sent_message, decode_u256_return, encode_cctp_v2_used_nonces,
    encode_erc20_balance_of, encode_hyperlane_delivered, encode_op_successful_messages,
    erc20_transfer_topic, everclear_fill_event_topics, everclear_settled_topic,
    hyperlane_process_id_topic, hyperlane_received_transfer_topic,
    match_relay_native_solver_call_prehashed, op_bridge_finalized_topics, op_relayed_message_topic,
    relay_solver_call_executed_topics, relay_solver_native_transfer_topic,
    stargate_oft_received_topic, superchain_relay_erc20_topic, superchain_relayed_message_topic,
    verify_relay_erc20_solver_call_v3,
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

/// Concurrently polls two infallible futures to completion with zero `dyn` and zero `unsafe`.
async fn join2_infallible<A, B, FA, FB>(fut_a: FA, fut_b: FB) -> (A, B)
where
    FA: Future<Output = A> + Send,
    FB: Future<Output = B> + Send,
    A: Send,
    B: Send,
{
    let mut fut_a = pin!(fut_a);
    let mut fut_b = pin!(fut_b);
    let mut out_a: Option<A> = None;
    let mut out_b: Option<B> = None;

    poll_fn(|cx| {
        if out_a.is_none()
            && let Poll::Ready(val) = fut_a.as_mut().poll(cx)
        {
            out_a = Some(val);
        }
        if out_b.is_none()
            && let Poll::Ready(val) = fut_b.as_mut().poll(cx)
        {
            out_b = Some(val);
        }
        match (out_a.take(), out_b.take()) {
            (Some(a), Some(b)) => Poll::Ready((a, b)),
            (a, b) => {
                out_a = a;
                out_b = b;
                Poll::Pending
            }
        }
    })
    .await
}

/// Concurrently polls four concrete `Box::pin`-allocated infallible futures to completion with
/// strictly zero `dyn` and zero `unsafe`, keeping caller future stack frames compact.
async fn join4_infallible<A, B, C, D, FA, FB, FC, FD>(
    fut_a: FA,
    fut_b: FB,
    fut_c: FC,
    fut_d: FD,
) -> (A, B, C, D)
where
    FA: Future<Output = A> + Send,
    FB: Future<Output = B> + Send,
    FC: Future<Output = C> + Send,
    FD: Future<Output = D> + Send,
    A: Send,
    B: Send,
    C: Send,
    D: Send,
{
    let mut fut_a = Box::pin(fut_a);
    let mut fut_b = Box::pin(fut_b);
    let mut fut_c = Box::pin(fut_c);
    let mut fut_d = Box::pin(fut_d);
    let mut out_a: Option<A> = None;
    let mut out_b: Option<B> = None;
    let mut out_c: Option<C> = None;
    let mut out_d: Option<D> = None;

    poll_fn(|cx| {
        if out_a.is_none()
            && let Poll::Ready(val) = fut_a.as_mut().poll(cx)
        {
            out_a = Some(val);
        }
        if out_b.is_none()
            && let Poll::Ready(val) = fut_b.as_mut().poll(cx)
        {
            out_b = Some(val);
        }
        if out_c.is_none()
            && let Poll::Ready(val) = fut_c.as_mut().poll(cx)
        {
            out_c = Some(val);
        }
        if out_d.is_none()
            && let Poll::Ready(val) = fut_d.as_mut().poll(cx)
        {
            out_d = Some(val);
        }
        match (out_a.take(), out_b.take(), out_c.take(), out_d.take()) {
            (Some(a), Some(b), Some(c), Some(d)) => Poll::Ready((a, b, c, d)),
            (a, b, c, d) => {
                out_a = a;
                out_b = b;
                out_c = c;
                out_d = d;
                Poll::Pending
            }
        }
    })
    .await
}

/// Builds a minimal EIP-1898 pin header carrying only `(chain, block_number, block_hash)` for
/// concurrent pinned `eth_call` / `eth_getBalance` reads paired with `verify_log_block_canonical`.
const fn snapshot_header_pin(chain: Chain, block_number: u64, block_hash: B256) -> SnapshotHeader {
    SnapshotHeader {
        chain,
        block_number,
        block_hash,
        parent_hash: B256::ZERO,
        state_root: B256::ZERO,
        timestamp: 0,
        base_fee_per_gas: 0,
        excess_blob_gas: None,
        prevrandao: None,
    }
}

/// Fail-closed zero-allocation pre-filter for Circle CCTP v2 `MessageReceived` empty-nonce scans.
///
/// Returns `true` ONLY when `(topics, data)` is a strictly valid canonical ABI encoding of
/// `MessageReceived(address indexed caller, uint32 sourceDomain, bytes32 indexed nonce,
/// bytes32 sender, uint32 indexed finalityThresholdExecuted, bytes messageBody)` AND provably
/// cannot match `(expected_src_domain, expected_recipient)` in
/// [`ArrivalVerifier::match_cctp_message_received_tx`] (wrong `sourceDomain`, zero `nonce`, or a
/// well-formed `BurnMessageV2` whose strict 20-byte `mintRecipient` disagrees with
/// `expected_recipient`).
///
/// Any malformed, truncated, dirty-padded, or non-canonical log MUST return `false` so it falls
/// through to [`decode_cctp_message_received`] and surfaces its fail-closed `AbiDecode` error.
fn cctp_message_received_can_skip(
    topics: &[B256],
    data: &[u8],
    expected_src_domain: u32,
    expected_recipient: Address,
) -> bool {
    let [sig_topic, caller_topic, nonce_topic, finality_topic] = topics else {
        return false;
    };
    if *sig_topic != cctp_message_received_topic() {
        return false;
    }
    if caller_topic
        .as_slice()
        .get(..12)
        .is_none_or(|pad| pad.iter().any(|&b| b != 0))
    {
        return false;
    }
    if finality_topic
        .as_slice()
        .get(..28)
        .is_none_or(|pad| pad.iter().any(|&b| b != 0))
    {
        return false;
    }

    // Non-indexed head: word0 = uint32 sourceDomain, word1 = bytes32 sender,
    // word2 = bytes offset (96), word3 = bytes length.
    if data.len() < 128 || !data.len().is_multiple_of(32) {
        return false;
    }
    let Some(domain_pad) = data.get(..28) else {
        return false;
    };
    if domain_pad.iter().any(|&b| b != 0) {
        return false;
    }
    let Some(domain_bytes) = data.get(28..32) else {
        return false;
    };
    let Ok(domain_arr) = <[u8; 4]>::try_from(domain_bytes) else {
        return false;
    };
    let source_domain = u32::from_be_bytes(domain_arr);

    // Require canonical `messageBody` dynamic offset == 96 (`0x60`).
    let Some(offset_word) = data.get(64..96) else {
        return false;
    };
    if offset_word
        .get(..31)
        .is_none_or(|pad| pad.iter().any(|&b| b != 0))
        || offset_word.get(31).copied() != Some(96u8)
    {
        return false;
    }

    // Validate `messageBody` length word at `[96..128]` and exact zero-padded tail.
    let Some(len_pad) = data.get(96..120) else {
        return false;
    };
    if len_pad.iter().any(|&b| b != 0) {
        return false;
    }
    let Some(len_bytes) = data.get(120..128) else {
        return false;
    };
    let Ok(len_arr) = <[u8; 8]>::try_from(len_bytes) else {
        return false;
    };
    let Ok(body_len) = usize::try_from(u64::from_be_bytes(len_arr)) else {
        return false;
    };
    let Some(body_end) = 128usize.checked_add(body_len) else {
        return false;
    };
    let Some(padded_len) = body_len.checked_add(31).map(|v| v & !31usize) else {
        return false;
    };
    let Some(expected_total_len) = 128usize.checked_add(padded_len) else {
        return false;
    };
    if expected_total_len != data.len() {
        return false;
    }
    let Some(trailing_pad) = data.get(body_end..data.len()) else {
        return false;
    };
    if trailing_pad.iter().any(|&b| b != 0) {
        return false;
    }

    // Structurally valid canonical `MessageReceived` log — safe to evaluate skip predicates.
    if source_domain != expected_src_domain || nonce_topic.is_zero() {
        return true;
    }

    // For `BurnMessageV2` (>= 228 bytes) carrying a strict 20-byte `mintRecipient` at `[36..68]`,
    // both `matches_immutable` and `matches_legacy_full` require matching `expected_recipient`.
    // Short bodies (< 228) or dirty upper 12 bytes (`burn_mint_recipient == None`) MUST NOT skip
    // because `matches_legacy_full` permits `burn_mint_recipient.is_none()`.
    let Some(body) = data.get(128..body_end) else {
        return false;
    };
    if body.len() < crate::abi::CCTP_V2_BURN_MESSAGE_MIN_LEN {
        return false;
    }
    let Some(rcpt_pad) = body.get(36..48) else {
        return false;
    };
    if rcpt_pad.iter().any(|&b| b != 0) {
        return false;
    }
    let Some(rcpt_bytes) = body.get(48..68) else {
        return false;
    };
    rcpt_bytes != expected_recipient.as_slice()
}

#[cfg(test)]
mod arrival_verify_concurrent_tests {
    use std::collections::BTreeMap;
    use std::future::Future;
    use std::sync::Arc;

    use alloy_primitives::{Address, B256, Bytes as AlloyBytes, U256, address, b256};
    use alloy_sol_types::{SolEvent, SolValue, sol};
    use hpm_domain::{AssetId, Chain};
    use hpm_rpc::{ErpcClient, ErpcConfig, ErpcEndpointPolicy, PathValidationMode};
    use serde_json::{Value, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::Mutex as AsyncMutex;
    use url::Url;

    use super::{
        ArrivalCheckOutcome, ArrivalProtocolProbe, ArrivalScanWindow, ArrivalVerificationRequest,
        ArrivalVerifier, ConfirmationPolicy, cctp_message_received_can_skip,
    };
    use crate::abi::{
        CCTP_V2_BURN_MESSAGE_MIN_LEN, compute_cctp_v2_body_correlation,
        decode_cctp_message_received, encode_cctp_v2_used_nonces, encode_erc20_balance_of,
        hash_cctp_v2_immutable_burn_body,
    };
    use crate::adapters::{BridgeProtocol, ccip_chain_selector, cctp_domain};
    use crate::error::BridgeError;

    const TEST_RECIPIENT: Address = address!("2222222222222222222222222222222222222222");
    const OTHER_RECIPIENT: Address = address!("3333333333333333333333333333333333333333");
    const TEST_USDC: Address = address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    const TEST_TRANSMITTER: Address = address!("81D40F21F12A8F0E3252Bccb954D722d4c464B64");
    const TEST_TOKEN_MESSENGER: Address = address!("28b5a0e9C621a5BadaA536219b3a228C8168cf5d");
    const TEST_OFF_RAMP: Address = address!("4444444444444444444444444444444444444444");

    sol! {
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

        event ExecutionStateChanged(
            uint64 indexed sequenceNumber,
            bytes32 indexed messageId,
            uint8 state,
            bytes returnData
        );

        event Transfer(address indexed from, address indexed to, uint256 value);
    }

    #[derive(Default)]
    struct MockState {
        calls: Vec<(String, Vec<Value>)>,
        block_by_hash: BTreeMap<B256, Value>,
        block_by_tag: BTreeMap<String, Result<Value, String>>,
        logs: Vec<Value>,
        eth_calls: BTreeMap<(Address, String), String>,
    }

    fn block_json(number: u64, hash: B256, parent_hash: B256) -> Value {
        json!({
            "number": format!("0x{number:x}"),
            "hash": format!("{hash:#x}"),
            "parentHash": format!("{parent_hash:#x}"),
            "nonce": "0x0000000000000000",
            "sha3Uncles": "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347",
            "logsBloom": format!("0x{}", "00".repeat(256)),
            "transactionsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
            "stateRoot": "0x3333333333333333333333333333333333333333333333333333333333333333",
            "receiptsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
            "miner": "0x0000000000000000000000000000000000000000",
            "difficulty": "0x0",
            "extraData": "0x",
            "size": "0x100",
            "gasLimit": "0x1c9c380",
            "gasUsed": "0x5208",
            "timestamp": "0x692a0000",
            "baseFeePerGas": "0x3b9aca00",
            "mixHash": "0x4444444444444444444444444444444444444444444444444444444444444444",
            "transactions": [],
            "uncles": []
        })
    }

    fn rpc_log_json(
        emitter: Address,
        topics: &[B256],
        data: &[u8],
        block_hash: B256,
        block_number: u64,
        tx_hash: B256,
        log_index: u64,
    ) -> Value {
        json!({
            "address": format!("{emitter:#x}"),
            "topics": topics.iter().map(|t| format!("{t:#x}")).collect::<Vec<String>>(),
            "data": format!("0x{}", hex::encode(data)),
            "blockHash": format!("{block_hash:#x}"),
            "blockNumber": format!("0x{block_number:x}"),
            "transactionHash": format!("{tx_hash:#x}"),
            "transactionIndex": "0x0",
            "logIndex": format!("0x{log_index:x}"),
            "removed": false
        })
    }

    fn filter_logs(logs: &[Value], params: &[Value]) -> Vec<Value> {
        let Some(filter) = params.first() else {
            return Vec::new();
        };
        let want_addrs: Option<Vec<String>> = filter.get("address").and_then(|v| {
            v.as_str()
                .map(|s| vec![s.to_ascii_lowercase()])
                .or_else(|| {
                    v.as_array().map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_ascii_lowercase)
                            .collect()
                    })
                })
        });
        let want_topics = filter
            .get("topics")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        logs.iter()
            .filter(|log| {
                if let Some(ref addrs) = want_addrs {
                    let log_addr = log
                        .get("address")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    if !addrs.iter().any(|a| a == &log_addr) {
                        return false;
                    }
                }
                let log_topics = log
                    .get("topics")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                for (idx, want) in want_topics.iter().enumerate() {
                    if want.is_null() {
                        continue;
                    }
                    let actual = log_topics
                        .get(idx)
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    let matches = want.as_str().map_or_else(
                        || {
                            want.as_array().is_some_and(|arr| {
                                arr.iter()
                                    .filter_map(Value::as_str)
                                    .any(|s| s.eq_ignore_ascii_case(&actual))
                            })
                        },
                        |s| s.eq_ignore_ascii_case(&actual),
                    );
                    if !matches {
                        return false;
                    }
                }
                true
            })
            .cloned()
            .collect()
    }

    fn parse_content_length(header_str: &str) -> usize {
        for line in header_str.lines() {
            if let Some((name, val)) = line.split_once(':')
                && name.trim().eq_ignore_ascii_case("content-length")
            {
                return val.trim().parse::<usize>().unwrap_or(0);
            }
        }
        0
    }

    async fn read_http_body(socket: &mut tokio::net::TcpStream) -> Option<String> {
        let mut buf = Vec::with_capacity(4096);
        let mut chunk = [0u8; 4096];
        let mut header_end: Option<usize> = None;
        let mut content_len = 0usize;
        loop {
            let n = socket.read(&mut chunk).await.ok()?;
            if n == 0 {
                break;
            }
            let slice = chunk.get(..n)?;
            buf.extend_from_slice(slice);
            if header_end.is_none()
                && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
            {
                let h_end = pos.saturating_add(4);
                let header_str = String::from_utf8_lossy(buf.get(..pos)?);
                content_len = parse_content_length(&header_str);
                header_end = Some(h_end);
            }
            if let Some(h_end) = header_end
                && buf.len() >= h_end.saturating_add(content_len)
            {
                break;
            }
        }
        let h_end = header_end?;
        let body_slice = buf.get(h_end..)?;
        Some(String::from_utf8_lossy(body_slice).into_owned())
    }

    fn handle_mock_rpc_request(
        guard: &mut MockState,
        method: &str,
        params: &[Value],
        id: &Value,
    ) -> Value {
        guard.calls.push((method.to_owned(), params.to_vec()));
        match method {
            "eth_getBlockByHash" => {
                let hash = params
                    .first()
                    .and_then(Value::as_str)
                    .and_then(|s| s.parse::<B256>().ok())
                    .unwrap_or(B256::ZERO);
                let blk = guard
                    .block_by_hash
                    .get(&hash)
                    .cloned()
                    .unwrap_or(Value::Null);
                json!({ "jsonrpc": "2.0", "id": id, "result": blk })
            }
            "eth_getBlockByNumber" => {
                let tag = params
                    .first()
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase();
                match guard.block_by_tag.get(&tag) {
                    Some(Ok(blk)) => json!({ "jsonrpc": "2.0", "id": id, "result": blk }),
                    Some(Err(msg)) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32000, "message": msg }
                    }),
                    None => json!({ "jsonrpc": "2.0", "id": id, "result": Value::Null }),
                }
            }
            "eth_getLogs" => {
                let matched = filter_logs(&guard.logs, params);
                json!({ "jsonrpc": "2.0", "id": id, "result": matched })
            }
            "eth_call" => {
                let tx_obj = params.first().cloned().unwrap_or_else(|| json!({}));
                let to = tx_obj
                    .get("to")
                    .and_then(Value::as_str)
                    .and_then(|s| s.parse::<Address>().ok())
                    .unwrap_or(Address::ZERO);
                let input_hex = tx_obj
                    .get("input")
                    .or_else(|| tx_obj.get("data"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let selector = input_hex.get(..10).unwrap_or("").to_owned();
                let out = guard
                    .eth_calls
                    .get(&(to, input_hex))
                    .or_else(|| guard.eth_calls.get(&(to, selector)))
                    .cloned()
                    .unwrap_or_else(|| format!("0x{}", "00".repeat(32)));
                json!({ "jsonrpc": "2.0", "id": id, "result": out })
            }
            _ => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("unsupported {method}") }
            }),
        }
    }

    async fn spawn_mock_rpc(state: Arc<AsyncMutex<MockState>>) -> Result<Url, String> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("bind failed: {e}"))?;
        let addr = listener
            .local_addr()
            .map_err(|e| format!("local_addr failed: {e}"))?;

        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let _ = socket.set_nodelay(true);
                let st = Arc::clone(&state);
                tokio::spawn(async move {
                    let Some(body) = read_http_body(&mut socket).await else {
                        return;
                    };
                    let parsed: Value = serde_json::from_str(&body).unwrap_or_else(|_| json!({}));
                    let id = parsed.get("id").cloned().unwrap_or_else(|| json!(1));
                    let method = parsed.get("method").and_then(Value::as_str).unwrap_or("");
                    let params = parsed
                        .get("params")
                        .and_then(Value::as_array)
                        .cloned()
                        .unwrap_or_default();
                    let resp = {
                        let mut guard = st.lock().await;
                        handle_mock_rpc_request(&mut guard, method, &params, &id)
                    };
                    let payload = resp.to_string();
                    let http_resp = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                        payload.len(),
                        payload
                    );
                    let _ = socket.write_all(http_resp.as_bytes()).await;
                });
            }
        });

        Url::parse(&format!("http://127.0.0.1:{}/", addr.port())).map_err(|e| e.to_string())
    }

    fn build_erpc(chain: Chain, url: Url) -> Result<ErpcClient, String> {
        let mut map = BTreeMap::new();
        map.insert(chain, url);
        let cfg = ErpcConfig::from_endpoints(
            map,
            ErpcEndpointPolicy::LoopbackOrClusterInternal,
            PathValidationMode::AllowLocalForkPath,
        )
        .map_err(|e| format!("erpc config: {e}"))?;
        ErpcClient::new(cfg).map_err(|e| format!("erpc client: {e}"))
    }

    fn build_burn_message_v2(
        recipient: Address,
        amount: U256,
        fee_executed: U256,
        expiration_block: U256,
    ) -> Vec<u8> {
        let mut body = vec![0u8; CCTP_V2_BURN_MESSAGE_MIN_LEN];
        if let Some(rcpt_slot) = body.get_mut(36..68) {
            rcpt_slot.copy_from_slice(recipient.into_word().as_slice());
        }
        if let Some(amt_slot) = body.get_mut(68..100) {
            amt_slot.copy_from_slice(&amount.to_be_bytes::<32>());
        }
        if let Some(fee_slot) = body.get_mut(164..196) {
            fee_slot.copy_from_slice(&fee_executed.to_be_bytes::<32>());
        }
        if let Some(exp_slot) = body.get_mut(196..228) {
            exp_slot.copy_from_slice(&expiration_block.to_be_bytes::<32>());
        }
        body
    }

    fn encode_cctp_message_received_log(
        source_domain: u32,
        nonce: B256,
        body: &[u8],
    ) -> (Vec<B256>, Vec<u8>) {
        let ev = MessageReceived {
            caller: Address::repeat_byte(0xaa),
            sourceDomain: source_domain,
            nonce,
            sender: B256::repeat_byte(0xbb),
            finalityThresholdExecuted: 2000,
            messageBody: AlloyBytes::copy_from_slice(body),
        };
        let log_data = ev.encode_log_data();
        (log_data.topics().to_vec(), log_data.data.to_vec())
    }

    fn encode_mint_and_withdraw_log(
        recipient: Address,
        token: Address,
        amount: U256,
    ) -> (Vec<B256>, Vec<u8>) {
        let ev = MintAndWithdraw {
            mintRecipient: recipient,
            amount,
            mintToken: token,
            feeCollected: U256::ZERO,
        };
        let log_data = ev.encode_log_data();
        (log_data.topics().to_vec(), log_data.data.to_vec())
    }

    fn encode_u256_hex(val: U256) -> String {
        format!("0x{}", hex::encode(val.abi_encode()))
    }

    fn used_nonces_call_hex(nonce: B256) -> String {
        format!("0x{}", hex::encode(encode_cctp_v2_used_nonces(nonce)))
    }

    fn balance_of_call_hex(recipient: Address) -> String {
        format!("0x{}", hex::encode(encode_erc20_balance_of(recipient)))
    }

    macro_rules! check {
        ($cond:expr, $msg:expr) => {
            if !$cond {
                return Err($msg.to_owned());
            }
        };
    }

    fn ensure_eq<T: PartialEq + core::fmt::Debug>(
        lhs: &T,
        rhs: &T,
        msg: &str,
    ) -> Result<(), String> {
        if lhs == rhs {
            Ok(())
        } else {
            Err(format!("{msg}: left={lhs:?}, right={rhs:?}"))
        }
    }

    fn assert_send<F: Future + Send>(_: &F) {}

    fn cctp_request(nonce: B256) -> ArrivalVerificationRequest {
        ArrivalVerificationRequest {
            src_chain: Chain::EthereumMainnet,
            dst_chain: Chain::Base,
            dst_asset: AssetId::erc20(Chain::Base, TEST_USDC),
            recipient: TEST_RECIPIENT,
            min_amount_out: U256::from(1_000_000u64),
            probe: ArrivalProtocolProbe::CctpV2 {
                message_transmitter: TEST_TRANSMITTER,
                token_messenger: TEST_TOKEN_MESSENGER,
                nonce,
            },
        }
    }

    fn seed_canonical_blocks(
        guard: &mut MockState,
        blk_num: u64,
        blk_hash: B256,
        finalized_num: u64,
    ) {
        let parent_hash = b256!("2222222222222222222222222222222222222222222222222222222222222222");
        let blk = block_json(blk_num, blk_hash, parent_hash);
        guard.block_by_hash.insert(blk_hash, blk.clone());
        guard.block_by_tag.insert(format!("0x{blk_num:x}"), Ok(blk));
        guard.block_by_tag.insert(
            "finalized".to_owned(),
            Ok(block_json(
                finalized_num,
                b256!("cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"),
                parent_hash,
            )),
        );
    }

    #[expect(clippy::too_many_arguments, reason = "test log fixture seeding helper")]
    fn seed_cctp_fill_logs(
        guard: &mut MockState,
        nonce: B256,
        delivered: U256,
        blk_hash: B256,
        blk_num: u64,
        tx_hash: B256,
        mint_idx: u64,
        msg_idx: u64,
    ) {
        let body = build_burn_message_v2(TEST_RECIPIENT, delivered, U256::ZERO, U256::ZERO);
        let (msg_t, msg_d) =
            encode_cctp_message_received_log(cctp_domain(Chain::EthereumMainnet), nonce, &body);
        let (mint_t, mint_d) = encode_mint_and_withdraw_log(TEST_RECIPIENT, TEST_USDC, delivered);
        guard.logs.push(rpc_log_json(
            TEST_TOKEN_MESSENGER,
            &mint_t,
            &mint_d,
            blk_hash,
            blk_num,
            tx_hash,
            mint_idx,
        ));
        guard.logs.push(rpc_log_json(
            TEST_TRANSMITTER,
            &msg_t,
            &msg_d,
            blk_hash,
            blk_num,
            tx_hash,
            msg_idx,
        ));
    }

    fn seed_ccip_window_logs(
        guard: &mut MockState,
        message_id: B256,
        in_window_credit: U256,
        blk_hash: B256,
        blk_num: u64,
        tx_hash: B256,
    ) {
        let _src_selector = ccip_chain_selector(Chain::EthereumMainnet);
        let prev_exec = ExecutionStateChanged {
            sequenceNumber: 1,
            messageId: b256!("6666666666666666666666666666666666666666666666666666666666666666"),
            state: 2,
            returnData: AlloyBytes::new(),
        }
        .encode_log_data();
        let target_exec = ExecutionStateChanged {
            sequenceNumber: 2,
            messageId: message_id,
            state: 2,
            returnData: AlloyBytes::new(),
        }
        .encode_log_data();
        let earlier_xfer = Transfer {
            from: TEST_OFF_RAMP,
            to: TEST_RECIPIENT,
            value: U256::from(9_000_000u64),
        }
        .encode_log_data();
        let target_xfer = Transfer {
            from: TEST_OFF_RAMP,
            to: TEST_RECIPIENT,
            value: in_window_credit,
        }
        .encode_log_data();
        for (emitter, ld, idx) in [
            (TEST_USDC, &earlier_xfer, 1u64),
            (TEST_OFF_RAMP, &prev_exec, 2u64),
            (TEST_USDC, &target_xfer, 5u64),
            (TEST_OFF_RAMP, &target_exec, 8u64),
        ] {
            guard.logs.push(rpc_log_json(
                emitter,
                ld.topics(),
                ld.data.as_ref(),
                blk_hash,
                blk_num,
                tx_hash,
                idx,
            ));
        }
    }

    #[tokio::test]
    async fn verify_arrival_future_is_send_and_cctp_pending_skips_anchor_header()
    -> Result<(), String> {
        let state = Arc::new(AsyncMutex::new(MockState::default()));
        let erpc = build_erpc(Chain::Base, spawn_mock_rpc(Arc::clone(&state)).await?)?;
        let verifier = ArrivalVerifier::new(&erpc);

        let iris_nonce = b256!("1111111111111111111111111111111111111111111111111111111111111111");
        let req = cctp_request(iris_nonce);
        let window = ArrivalScanWindow {
            from_block: 100,
            to_block: 120,
            policy: ConfirmationPolicy::Finalized,
        };

        // 1. Pending path: MUST skip anchor_header (`eth_getBlockByNumber`).
        let pending_fut = verifier.verify_arrival(&req, &window);
        assert_send(&pending_fut);
        let outcome = pending_fut
            .await
            .map_err(|e| format!("pending verify_arrival failed: {e}"))?;
        ensure_eq(
            &outcome,
            &ArrivalCheckOutcome::Pending,
            "empty logs must be Pending",
        )?;
        {
            let guard = state.lock().await;
            let block_fetches = guard
                .calls
                .iter()
                .filter(|(m, _)| m == "eth_getBlockByNumber" || m == "eth_getBlockByHash")
                .count();
            ensure_eq(
                &block_fetches,
                &0,
                "Pending CCTP v2 poll must NOT fetch anchor_header or block headers",
            )?;
            ensure_eq(
                &guard.calls.len(),
                &2,
                "Pending CCTP v2 poll should issue exactly 2 eth_getLogs scans",
            )?;
        }

        // 2. Normal finalized path with concurrent scan + 4-way post-candidate checks.
        let blk_num = 105u64;
        let blk_hash = b256!("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        let tx_hash = b256!("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
        let delivered = U256::from(2_500_000u64);
        let body = build_burn_message_v2(TEST_RECIPIENT, delivered, U256::ZERO, U256::ZERO);
        let (msg_t, msg_d) = encode_cctp_message_received_log(
            cctp_domain(Chain::EthereumMainnet),
            iris_nonce,
            &body,
        );
        let (mint_t, mint_d) = encode_mint_and_withdraw_log(TEST_RECIPIENT, TEST_USDC, delivered);
        {
            let mut guard = state.lock().await;
            guard.calls.clear();
            seed_canonical_blocks(&mut guard, blk_num, blk_hash, 120);
            guard.logs.push(rpc_log_json(
                TEST_TOKEN_MESSENGER,
                &mint_t,
                &mint_d,
                blk_hash,
                blk_num,
                tx_hash,
                4,
            ));
            guard.logs.push(rpc_log_json(
                TEST_TRANSMITTER,
                &msg_t,
                &msg_d,
                blk_hash,
                blk_num,
                tx_hash,
                7,
            ));
            guard.eth_calls.insert(
                (TEST_TRANSMITTER, used_nonces_call_hex(iris_nonce)),
                encode_u256_hex(U256::from(1u64)),
            );
            guard.eth_calls.insert(
                (TEST_USDC, balance_of_call_hex(TEST_RECIPIENT)),
                encode_u256_hex(delivered),
            );
        }

        match verifier
            .verify_arrival(&req, &window)
            .await
            .map_err(|e| format!("finalized cctp failed: {e}"))?
        {
            ArrivalCheckOutcome::Finalized(arrival) => {
                ensure_eq(
                    &arrival.delivered_amount,
                    &delivered,
                    "CCTP delivered amount",
                )?;
                ensure_eq(&arrival.dst_block_hash, &blk_hash, "CCTP dst_block_hash")?;
                ensure_eq(&arrival.dst_log_index, &4, "CCTP dst_log_index")?;
                Ok(())
            }
            other => Err(format!("expected Finalized CCTP arrival, got {other:?}")),
        }
    }

    #[tokio::test]
    async fn ccip_normal_and_pending_skip_anchor_header_and_bound_prev_window() -> Result<(), String>
    {
        let state = Arc::new(AsyncMutex::new(MockState::default()));
        let erpc = build_erpc(Chain::Base, spawn_mock_rpc(Arc::clone(&state)).await?)?;
        let verifier = ArrivalVerifier::new(&erpc);

        let message_id = b256!("5555555555555555555555555555555555555555555555555555555555555555");
        let req = ArrivalVerificationRequest {
            src_chain: Chain::EthereumMainnet,
            dst_chain: Chain::Base,
            dst_asset: AssetId::erc20(Chain::Base, TEST_USDC),
            recipient: TEST_RECIPIENT,
            min_amount_out: U256::from(1_000_000u64),
            probe: ArrivalProtocolProbe::ChainlinkCcip {
                off_ramp: TEST_OFF_RAMP,
                message_id,
            },
        };
        let window = ArrivalScanWindow {
            from_block: 200,
            to_block: 220,
            policy: ConfirmationPolicy::Finalized,
        };

        // 1. Pending path MUST skip anchor_header.
        let pending = verifier
            .verify_arrival(&req, &window)
            .await
            .map_err(|e| format!("pending ccip failed: {e}"))?;
        ensure_eq(
            &pending,
            &ArrivalCheckOutcome::Pending,
            "empty CCIP logs must be Pending",
        )?;
        {
            let guard = state.lock().await;
            let block_fetches = guard
                .calls
                .iter()
                .filter(|(m, _)| m == "eth_getBlockByNumber" || m == "eth_getBlockByHash")
                .count();
            ensure_eq(
                &block_fetches,
                &0,
                "Pending CCIP poll must NOT fetch anchor_header",
            )?;
        }

        // 2. Normal finalized path with an earlier batched CCIP exec in the same tx.
        let blk_num = 210u64;
        let blk_hash = b256!("dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd");
        let tx_hash = b256!("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee");
        let in_window_credit = U256::from(1_500_000u64);
        {
            let mut guard = state.lock().await;
            seed_canonical_blocks(&mut guard, blk_num, blk_hash, 220);
            seed_ccip_window_logs(
                &mut guard,
                message_id,
                in_window_credit,
                blk_hash,
                blk_num,
                tx_hash,
            );
            guard.eth_calls.insert(
                (TEST_USDC, balance_of_call_hex(TEST_RECIPIENT)),
                encode_u256_hex(in_window_credit),
            );
        }

        match verifier
            .verify_arrival(&req, &window)
            .await
            .map_err(|e| format!("finalized ccip failed: {e}"))?
        {
            ArrivalCheckOutcome::Finalized(arrival) => {
                ensure_eq(
                    &arrival.delivered_amount,
                    &in_window_credit,
                    "CCIP in-window credit",
                )?;
                ensure_eq(&arrival.dst_log_index, &8, "CCIP dst_log_index")?;
                Ok(())
            }
            other => Err(format!("expected Finalized CCIP arrival, got {other:?}")),
        }
    }

    #[tokio::test]
    async fn verify_arrival_fail_closed_precedence_reorged_before_probe_balance_anchor()
    -> Result<(), String> {
        let state = Arc::new(AsyncMutex::new(MockState::default()));
        let erpc = build_erpc(Chain::Base, spawn_mock_rpc(Arc::clone(&state)).await?)?;
        let verifier = ArrivalVerifier::new(&erpc);

        let iris_nonce = b256!("7777777777777777777777777777777777777777777777777777777777777777");
        let req = cctp_request(iris_nonce);
        let window = ArrivalScanWindow {
            from_block: 300,
            to_block: 320,
            policy: ConfirmationPolicy::Finalized,
        };

        let blk_num = 305u64;
        let evicted_hash =
            b256!("1212121212121212121212121212121212121212121212121212121212121212");
        let canonical_hash =
            b256!("3434343434343434343434343434343434343434343434343434343434343434");
        let parent_hash = b256!("2222222222222222222222222222222222222222222222222222222222222222");
        let tx_hash = b256!("5656565656565656565656565656565656565656565656565656565656565656");

        // Case 1: Reorged + usedNonces=0 + balanceOf=0 + anchor RPC error -> MUST report Reorged!
        {
            let mut guard = state.lock().await;
            guard
                .block_by_hash
                .insert(evicted_hash, block_json(blk_num, evicted_hash, parent_hash));
            guard.block_by_tag.insert(
                format!("0x{blk_num:x}"),
                Ok(block_json(blk_num, canonical_hash, parent_hash)),
            );
            guard.block_by_tag.insert(
                "finalized".to_owned(),
                Err("anchor backend down".to_owned()),
            );
            seed_cctp_fill_logs(
                &mut guard,
                iris_nonce,
                U256::from(1_000_000u64),
                evicted_hash,
                blk_num,
                tx_hash,
                2,
                5,
            );
            guard.eth_calls.insert(
                (TEST_TRANSMITTER, used_nonces_call_hex(iris_nonce)),
                encode_u256_hex(U256::ZERO),
            );
            guard.eth_calls.insert(
                (TEST_USDC, balance_of_call_hex(TEST_RECIPIENT)),
                encode_u256_hex(U256::ZERO),
            );
        }

        let reorg_outcome = verifier
            .verify_arrival(&req, &window)
            .await
            .map_err(|e| format!("reorg case should return Ok(Reorged), got Err({e})"))?;
        ensure_eq(
            &reorg_outcome,
            &ArrivalCheckOutcome::Reorged {
                evicted_block_hash: evicted_hash,
            },
            "Reorged MUST precede concurrent probe/balance/anchor errors",
        )?;

        // Case 2: Canonical block, probe + balance fail + anchor errors -> probe wins!
        state.lock().await.block_by_tag.insert(
            format!("0x{blk_num:x}"),
            Ok(block_json(blk_num, evicted_hash, parent_hash)),
        );
        match verifier.verify_arrival(&req, &window).await {
            Err(BridgeError::ArrivalVerificationFailed {
                protocol: BridgeProtocol::CctpV2,
                detail,
            }) => check!(
                detail.contains("usedNonces"),
                "probe error must precede balance/anchor"
            ),
            other => return Err(format!("expected usedNonces probe failure, got {other:?}")),
        }

        // Case 3: Canonical block + probe OK, balance fails + anchor errors -> balance wins!
        state.lock().await.eth_calls.insert(
            (TEST_TRANSMITTER, used_nonces_call_hex(iris_nonce)),
            encode_u256_hex(U256::from(1u64)),
        );
        match verifier.verify_arrival(&req, &window).await {
            Err(BridgeError::ArrivalVerificationFailed {
                protocol: BridgeProtocol::CctpV2,
                detail,
            }) => check!(
                detail.contains("balanceOf"),
                "balance error must precede anchor"
            ),
            other => return Err(format!("expected balanceOf failure, got {other:?}")),
        }
        Ok(())
    }

    #[test]
    fn cctp_message_received_can_skip_unit_filters_and_rejects_malformed() -> Result<(), String> {
        let src_domain = cctp_domain(Chain::EthereumMainnet);
        let non_zero_nonce =
            b256!("9999999999999999999999999999999999999999999999999999999999999999");
        let match_body =
            build_burn_message_v2(TEST_RECIPIENT, U256::from(1_000u64), U256::ZERO, U256::ZERO);
        let wrong_rcpt_body = build_burn_message_v2(
            OTHER_RECIPIENT,
            U256::from(1_000u64),
            U256::ZERO,
            U256::ZERO,
        );
        let mut dirty_rcpt_body = wrong_rcpt_body.clone();
        if let Some(byte) = dirty_rcpt_body.get_mut(36) {
            *byte = 0x01;
        }
        let (t_dom, d_dom) = encode_cctp_message_received_log(
            src_domain.saturating_add(1),
            non_zero_nonce,
            &match_body,
        );
        let (t_zero, d_zero) =
            encode_cctp_message_received_log(src_domain, B256::ZERO, &match_body);
        let (t_rcpt, d_rcpt) =
            encode_cctp_message_received_log(src_domain, non_zero_nonce, &wrong_rcpt_body);
        let (t_match, d_match) =
            encode_cctp_message_received_log(src_domain, non_zero_nonce, &match_body);
        let (t_short, d_short) =
            encode_cctp_message_received_log(src_domain, non_zero_nonce, &[0x42u8; 64]);
        let (t_dirty, d_dirty) =
            encode_cctp_message_received_log(src_domain, non_zero_nonce, &dirty_rcpt_body);

        check!(
            decode_cctp_message_received(&t_dom, &d_dom).is_ok(),
            "skippable log must decode cleanly"
        );
        for (label, t, d) in [
            ("wrong domain", &t_dom, &d_dom),
            ("zero nonce", &t_zero, &d_zero),
            ("other recipient", &t_rcpt, &d_rcpt),
        ] {
            check!(
                cctp_message_received_can_skip(t, d, src_domain, TEST_RECIPIENT),
                label
            );
        }

        let short_topics = t_dom.get(..3).ok_or("topics slice")?.to_vec();
        let mut dirty_caller = t_dom.clone();
        if let Some(t1) = dirty_caller.get_mut(1) {
            t1.0[0] = 0xff;
        }
        let truncated_data = d_dom.get(..64).ok_or("truncated slice")?.to_vec();
        let mut bad_offset = d_dom.clone();
        if let Some(b) = bad_offset.get_mut(95) {
            *b = 0x80;
        }
        let mut bad_pad = d_dom.clone();
        if let Some(last) = bad_pad.last_mut() {
            *last = 0x01;
        }
        for (label, t, d) in [
            ("matching recipient", t_match.as_slice(), d_match.as_slice()),
            ("short body", t_short.as_slice(), d_short.as_slice()),
            ("dirty recipient", t_dirty.as_slice(), d_dirty.as_slice()),
            ("short topics", short_topics.as_slice(), d_dom.as_slice()),
            ("dirty caller", dirty_caller.as_slice(), d_dom.as_slice()),
            (
                "truncated data",
                t_dom.as_slice(),
                truncated_data.as_slice(),
            ),
            ("bad offset", t_dom.as_slice(), bad_offset.as_slice()),
            ("non-zero pad", t_dom.as_slice(), bad_pad.as_slice()),
        ] {
            check!(
                !cctp_message_received_can_skip(t, d, src_domain, TEST_RECIPIENT),
                label
            );
        }
        Ok(())
    }

    fn seed_noisy_empty_nonce_block(
        guard: &mut MockState,
        src_domain: u32,
        non_zero_nonce: B256,
        burn_body: &[u8],
        delivered: U256,
        blk_hash: B256,
        blk_num: u64,
    ) -> (Vec<B256>, Vec<u8>) {
        let wrong_rcpt = build_burn_message_v2(
            OTHER_RECIPIENT,
            U256::from(1_000u64),
            U256::ZERO,
            U256::ZERO,
        );
        let (t_dom, d_dom) = encode_cctp_message_received_log(
            src_domain.saturating_add(1),
            non_zero_nonce,
            burn_body,
        );
        let (t_zero, d_zero) = encode_cctp_message_received_log(src_domain, B256::ZERO, burn_body);
        let (t_rcpt, d_rcpt) =
            encode_cctp_message_received_log(src_domain, non_zero_nonce, &wrong_rcpt);
        let (t_target, d_target) =
            encode_cctp_message_received_log(src_domain, non_zero_nonce, burn_body);
        let (t_mint, d_mint) = encode_mint_and_withdraw_log(TEST_RECIPIENT, TEST_USDC, delivered);
        let tx_hash = b256!("b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1");

        seed_canonical_blocks(guard, blk_num, blk_hash, 420);
        for idx in 0u64..40u64 {
            let noise_tx = B256::from(U256::from(idx.saturating_add(1)));
            let (nt, nd) = if idx.is_multiple_of(3) {
                (&t_dom, &d_dom)
            } else if idx.is_multiple_of(2) {
                (&t_zero, &d_zero)
            } else {
                (&t_rcpt, &d_rcpt)
            };
            guard.logs.push(rpc_log_json(
                TEST_TRANSMITTER,
                nt,
                nd,
                blk_hash,
                blk_num,
                noise_tx,
                idx,
            ));
        }
        guard.logs.push(rpc_log_json(
            TEST_TOKEN_MESSENGER,
            &t_mint,
            &d_mint,
            blk_hash,
            blk_num,
            tx_hash,
            50,
        ));
        guard.logs.push(rpc_log_json(
            TEST_TRANSMITTER,
            &t_target,
            &d_target,
            blk_hash,
            blk_num,
            tx_hash,
            55,
        ));
        guard.eth_calls.insert(
            (TEST_TRANSMITTER, used_nonces_call_hex(non_zero_nonce)),
            encode_u256_hex(U256::from(1u64)),
        );
        guard.eth_calls.insert(
            (TEST_USDC, balance_of_call_hex(TEST_RECIPIENT)),
            encode_u256_hex(delivered),
        );
        (t_dom, d_dom)
    }

    #[tokio::test]
    async fn cctp_empty_nonce_end_to_end_noisy_and_malformed_fallback() -> Result<(), String> {
        let src_domain = cctp_domain(Chain::EthereumMainnet);
        let dst_domain = cctp_domain(Chain::Base);
        let non_zero_nonce =
            b256!("9999999999999999999999999999999999999999999999999999999999999999");
        let delivered = U256::from(3_000_000u64);
        let burn_body = build_burn_message_v2(
            TEST_RECIPIENT,
            delivered,
            U256::from(500u64),
            U256::from(999_999u64),
        );
        let imm_hash = hash_cctp_v2_immutable_burn_body(&burn_body).ok_or("immutable burn hash")?;
        let correlation_nonce = compute_cctp_v2_body_correlation(src_domain, dst_domain, imm_hash);

        let state = Arc::new(AsyncMutex::new(MockState::default()));
        let erpc = build_erpc(Chain::Base, spawn_mock_rpc(Arc::clone(&state)).await?)?;
        let verifier = ArrivalVerifier::new(&erpc);
        let blk_num = 410u64;
        let blk_hash = b256!("a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1");
        let (t_dom, d_dom) = {
            let mut guard = state.lock().await;
            seed_noisy_empty_nonce_block(
                &mut guard,
                src_domain,
                non_zero_nonce,
                &burn_body,
                delivered,
                blk_hash,
                blk_num,
            )
        };

        let req = cctp_request(correlation_nonce);
        let window = ArrivalScanWindow {
            from_block: 400,
            to_block: 420,
            policy: ConfirmationPolicy::Finalized,
        };
        let ok_res = verifier
            .verify_arrival(&req, &window)
            .await
            .map_err(|e| format!("noisy empty-nonce verify_arrival failed: {e}"))?;
        check!(
            matches!(ok_res, ArrivalCheckOutcome::Finalized(_)),
            "noisy empty-nonce scan must finalize matching BurnMessageV2"
        );

        let truncated = d_dom.get(..64).ok_or("truncated slice")?.to_vec();
        state.lock().await.logs.insert(
            0,
            rpc_log_json(
                TEST_TRANSMITTER,
                &t_dom,
                &truncated,
                blk_hash,
                blk_num,
                B256::repeat_byte(0xfe),
                0,
            ),
        );
        let err_res = verifier.verify_arrival(&req, &window).await;
        check!(
            matches!(
                err_res,
                Err(BridgeError::AbiDecode {
                    protocol: BridgeProtocol::CctpV2,
                    ..
                })
            ),
            "malformed MessageReceived log MUST fall through pre-filter to AbiDecode"
        );
        Ok(())
    }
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

        // Overlap canonicality, storage probes, EIP-1898 recipient balance, and finality anchor
        // in one concurrent wave, then check outcomes in strict fail-closed order
        // (`Reorged` -> probes -> balance -> finality).
        let candidate_pin =
            snapshot_header_pin(req.dst_chain, candidate.block_number, candidate.block_hash);
        let (canonical_res, probe_res, balance_res, anchor_res) = join4_infallible(
            self.verify_log_block_canonical(
                req.dst_chain,
                candidate.block_hash,
                candidate.block_number,
            ),
            self.verify_protocol_storage_probes(req, &candidate_pin, resolved_cctp_nonce),
            self.verify_recipient_balance(
                protocol,
                &candidate_pin,
                req.dst_asset,
                req.recipient,
                candidate.delivered_amount,
            ),
            self.erpc.fetch_snapshot_header(req.dst_chain, anchor_tag),
        )
        .await;

        let Some(_log_header) = canonical_res? else {
            return Ok(ArrivalCheckOutcome::Reorged {
                evicted_block_hash: candidate.block_hash,
            });
        };
        probe_res?;
        balance_res?;
        let anchor_header = anchor_res?;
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
        let (anchor_header, logs) = if req.protocol == BridgeProtocol::AcrossV3 {
            let Some(fetched) = self
                .fetch_across_v3_refund_logs_and_anchor(req, window, anchor_tag)
                .await?
            else {
                return Ok(RefundCheckOutcome::Pending);
            };
            fetched
        } else {
            try_join2(
                self.erpc.fetch_snapshot_header(req.src_chain, anchor_tag),
                self.erpc.get_logs_adaptive(&scan),
            )
            .await?
        };
        if let Some(request_id) = relay_request_id {
            return self
                .verify_relay_source_refund(req, request_id, &anchor_header, required_depth, &logs)
                .await;
        }
        for log in &logs {
            if log.removed {
                continue;
            }
            let Some((block_hash, block_number, tx_hash, _log_idx)) = extract_log_meta(log) else {
                continue;
            };
            let Some(refunded_amount) = decode_source_refund_amount(req, log)? else {
                continue;
            };
            if refunded_amount < req.min_refund_amount {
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

    async fn fetch_across_v3_refund_logs_and_anchor(
        &self,
        req: &RefundVerificationRequest,
        window: &ArrivalScanWindow,
        anchor_tag: BlockNumberOrTag,
    ) -> Result<Option<(SnapshotHeader, Vec<Log>)>, BridgeError> {
        let expected_token = match req.src_asset.kind {
            AssetKind::Erc20(tok) => tok,
            AssetKind::Native => {
                let weth = canonical_wrapped_native(req.src_chain);
                if weth.is_zero() {
                    return Ok(None);
                }
                weth
            }
        };
        let claimed_topic = across_claimed_relayer_refund_topic();
        let root_topic = across_executed_relayer_refund_root_topic();

        let mut claimed_scan =
            LogScanRequest::new(req.src_chain, window.from_block, window.to_block);
        claimed_scan.addresses.push(req.src_contract);
        claimed_scan.topics[0] = Some(vec![claimed_topic]);
        claimed_scan.topics[1] = Some(vec![expected_token.into_word()]);
        claimed_scan.topics[2] = Some(vec![req.refund_recipient.into_word()]);

        let mut root_scan = LogScanRequest::new(req.src_chain, window.from_block, window.to_block);
        root_scan.addresses.push(req.src_contract);
        root_scan.topics[0] = Some(vec![root_topic]);

        let scans = [claimed_scan, root_scan];
        let logs_fut = async {
            let futs: Vec<_> = scans
                .iter()
                .map(|scan| self.erpc.get_logs_adaptive(scan))
                .collect();
            let mut results = join_homogeneous_wave(futs).await.into_iter();
            let claimed_logs = results.next().transpose()?.unwrap_or_default();
            let root_logs = results.next().transpose()?.unwrap_or_default();
            Ok::<(Vec<Log>, Vec<Log>), RpcError>((claimed_logs, root_logs))
        };

        let (anchor_header, (mut claimed_logs, mut root_logs)) = try_join2(
            self.erpc.fetch_snapshot_header(req.src_chain, anchor_tag),
            logs_fut,
        )
        .await?;

        claimed_logs.retain(|l| l.topics().first() == Some(&claimed_topic));
        root_logs.retain(|l| l.topics().first() == Some(&root_topic));
        let merged = if claimed_logs.is_empty() {
            root_logs
        } else if root_logs.is_empty() {
            claimed_logs
        } else {
            let mut combined =
                Vec::with_capacity(claimed_logs.len().saturating_add(root_logs.len()));
            combined.extend(claimed_logs);
            combined.extend(root_logs);
            combined.sort_by_key(|l| {
                (
                    l.block_number.unwrap_or(u64::MAX),
                    l.log_index.unwrap_or(u64::MAX),
                )
            });
            combined
        };
        Ok(Some((anchor_header, merged)))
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

    #[expect(
        clippy::too_many_lines,
        reason = "Wave-1 concurrent exact-nonce + indexed MintAndWithdraw scan with inverted candidate-block MessageReceived waves, in-memory prev_msg_log_index, and fail-closed ambiguity checks"
    )]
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
        let msg_topic = cctp_message_received_topic();
        let mint_topic = cctp_mint_and_withdraw_topic();

        // Wave 1 (1 concurrent RTT): issue strictly indexed exact-nonce `MessageReceived` scan
        // AND strictly indexed `(mintRecipient, mintToken)` `MintAndWithdraw` scan simultaneously.
        // On 100% of live Circle CCTP v2 empty-nonce burns, Pending polls complete in 1 RTT with
        // zero global unfiltered `MessageReceived` scans; filled arrivals discover exact candidate
        // block(s) from `mint_logs` and avoid re-fetching `MintAndWithdraw` on exact-nonce hits.
        let mut msg_scan = LogScanRequest::new(req.dst_chain, window.from_block, window.to_block);
        msg_scan.addresses.push(message_transmitter);
        msg_scan.topics[0] = Some(vec![msg_topic]);
        msg_scan.topics[2] = Some(vec![nonce]);

        let mut mint_scan = LogScanRequest::new(req.dst_chain, window.from_block, window.to_block);
        mint_scan.addresses.push(token_messenger);
        mint_scan.topics[0] = Some(vec![mint_topic]);
        mint_scan.topics[1] = Some(vec![req.recipient.into_word()]);
        mint_scan.topics[2] = Some(vec![expected_usdc.into_word()]);

        let (msg_logs, mint_logs) = try_join2(
            self.erpc.get_logs_adaptive(&msg_scan),
            self.erpc.get_logs_adaptive(&mint_scan),
        )
        .await?;

        let mut exact_match: Option<MatchedCctpMessageReceived> = None;
        for log in &msg_logs {
            if log.removed || log.address() != message_transmitter {
                continue;
            }
            let Some((block_hash, block_number, tx_hash, log_index)) = extract_log_meta(log) else {
                continue;
            };
            let decoded = decode_cctp_message_received_raw(log.topics(), log.data().data.as_ref())?;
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

        let (matched, prev_msg_log_index) = if let Some(exact) = exact_match {
            let prev = self
                .find_previous_cctp_message_received_log_index(
                    req.dst_chain,
                    message_transmitter,
                    exact.block_hash,
                    exact.block_number,
                    exact.tx_hash,
                    exact.log_index,
                )
                .await?;
            (exact, prev)
        } else {
            // Fallback for live Circle CCTP v2 source burns where `MessageSent` carried
            // `EMPTY_NONCE = bytes32(0)` and `nonce` holds either the canonical immutable
            // `BurnMessageV2` body correlation digest or the legacy pre-upgrade full-body digest.
            // Circle's `TokenMessengerV2` atomically emits `MintAndWithdraw` inside
            // `MessageTransmitterV2.receiveMessage`, so any live fill MUST appear in a block from
            // Wave 1's indexed `mint_logs`.
            let mut candidate_blocks: BTreeSet<u64> = BTreeSet::new();
            let mut mint_txs: HashSet<(B256, u64, B256)> = HashSet::new();
            for log in &mint_logs {
                if log.removed
                    || log.address() != token_messenger
                    || log.topics().first() != Some(&mint_topic)
                {
                    continue;
                }
                let Some((block_hash, block_number, tx_hash, _log_index)) = extract_log_meta(log)
                else {
                    continue;
                };
                if block_number < window.from_block || block_number > window.to_block {
                    continue;
                }
                let _ = candidate_blocks.insert(block_number);
                let _ = mint_txs.insert((block_hash, block_number, tx_hash));
            }
            if candidate_blocks.is_empty() {
                return Ok(FillScanResult::Pending);
            }

            let Some((body_matched, prev_idx)) = self
                .match_cctp_empty_nonce_in_candidate_blocks(
                    req.dst_chain,
                    message_transmitter,
                    expected_src_domain,
                    expected_dst_domain,
                    req.recipient,
                    nonce,
                    &candidate_blocks,
                    &mint_txs,
                )
                .await?
            else {
                return Ok(FillScanResult::Pending);
            };
            (body_matched, prev_idx)
        };

        // In Circle's `MessageTransmitterV2.receiveMessage()`, `TokenMessengerV2` emits
        // `MintAndWithdraw` inside `handleReceive*Message()` strictly BEFORE `MessageTransmitterV2`
        // emits `MessageReceived`. Bound the pairing strictly to `(prev_msg_log_index, matched.log_index)`
        // so batched receives to the same `(recipient, token)` in one tx NEVER cross-credit!
        let mut paired_mint: Option<(u64, U256)> = None;
        for log in &mint_logs {
            if log.removed
                || log.address() != token_messenger
                || log.topics().first() != Some(&mint_topic)
            {
                continue;
            }
            let Some((block_hash, block_number, tx_hash, log_index)) = extract_log_meta(log) else {
                continue;
            };
            if tx_hash != matched.tx_hash
                || block_hash != matched.block_hash
                || block_number != matched.block_number
                || log_index >= matched.log_index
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
        reason = "bounded coalesced candidate-block CCTP v2 empty-nonce scan with fail-safe single-block fallback, in-memory prev_msg_log_index tracking, and full cross-block ambiguity detection"
    )]
    async fn match_cctp_empty_nonce_in_candidate_blocks(
        &self,
        dst_chain: Chain,
        message_transmitter: Address,
        expected_src_domain: u32,
        expected_dst_domain: u32,
        expected_recipient: Address,
        nonce: B256,
        candidate_blocks: &BTreeSet<u64>,
        mint_txs: &HashSet<(B256, u64, B256)>,
    ) -> Result<Option<(MatchedCctpMessageReceived, Option<u64>)>, BridgeError> {
        enum CctpSpanFetchOutcome {
            Ready(Vec<Log>),
            FallbackSingleBlocks,
            Error(RpcError),
        }

        let msg_topic = cctp_message_received_topic();
        let spans = coalesce_relay_candidate_spans(candidate_blocks);
        let wave_limit = if spans.len() <= 2 {
            1
        } else {
            MAX_RELAY_REFUND_CONCURRENT_SPANS
        };

        let mut body_match: Option<MatchedCctpMessageReceived> = None;
        let mut msg_indices_by_tx: HashMap<(B256, u64, B256), Vec<u64>> = HashMap::new();

        let eval_logs = |logs: &[Log],
                         body_match: &mut Option<MatchedCctpMessageReceived>,
                         msg_indices_by_tx: &mut HashMap<(B256, u64, B256), Vec<u64>>|
         -> Result<(), BridgeError> {
            for log in logs {
                if log.removed || log.address() != message_transmitter {
                    continue;
                }
                let Some((block_hash, block_number, tx_hash, log_index)) = extract_log_meta(log)
                else {
                    continue;
                };
                if !candidate_blocks.contains(&block_number) {
                    continue;
                }
                // Record every `MessageReceived` log index in candidate mint txs BEFORE pre-filtering
                // so preceding receives to other users in a batched tx still bound the pairing window!
                let tx_key = (block_hash, block_number, tx_hash);
                if mint_txs.contains(&tx_key) {
                    msg_indices_by_tx.entry(tx_key).or_default().push(log_index);
                }
                if cctp_message_received_can_skip(
                    log.topics(),
                    log.data().data.as_ref(),
                    expected_src_domain,
                    expected_recipient,
                ) {
                    continue;
                }
                let decoded =
                    decode_cctp_message_received_raw(log.topics(), log.data().data.as_ref())?;
                if decoded.source_domain != expected_src_domain || decoded.nonce.is_zero() {
                    continue;
                }
                if cctp_message_received_body_matches_correlation(
                    decoded.source_domain,
                    expected_dst_domain,
                    expected_recipient,
                    nonce,
                    decoded.body.as_ref(),
                ) {
                    if body_match.is_some() {
                        return Err(BridgeError::ArrivalVerificationFailed {
                            protocol: BridgeProtocol::CctpV2,
                            detail: Cow::Borrowed(
                                "ambiguous CCTP v2 empty-nonce arrival: multiple destination MessageReceived events match the same immutable burn fields without distinct nonce identity",
                            ),
                        });
                    }
                    *body_match = Some(MatchedCctpMessageReceived {
                        block_hash,
                        block_number,
                        tx_hash,
                        log_index,
                        resolved_iris_nonce: decoded.nonce,
                    });
                }
            }
            Ok(())
        };

        let fetch_span = |range: (u64, u64)| async move {
            let mut scan = LogScanRequest::new(dst_chain, range.0, range.1);
            scan.addresses.push(message_transmitter);
            scan.topics[0] = Some(vec![msg_topic]);
            match self.erpc.get_logs_adaptive(&scan).await {
                Ok(logs) => CctpSpanFetchOutcome::Ready(logs),
                Err(_) if range.0 < range.1 => CctpSpanFetchOutcome::FallbackSingleBlocks,
                Err(err) => CctpSpanFetchOutcome::Error(err),
            }
        };

        for wave in spans.chunks(wave_limit) {
            let outcomes: Vec<CctpSpanFetchOutcome> = match wave {
                [] => Vec::new(),
                [s0] => vec![fetch_span(*s0).await],
                [s0, s1] => {
                    let (r0, r1) = join2_infallible(fetch_span(*s0), fetch_span(*s1)).await;
                    vec![r0, r1]
                }
                many => {
                    let futs: Vec<_> = many.iter().map(|&span| fetch_span(span)).collect();
                    join_homogeneous_wave(futs).await
                }
            };

            for (&span_range, outcome) in wave.iter().zip(outcomes) {
                match outcome {
                    CctpSpanFetchOutcome::Ready(logs) => {
                        eval_logs(&logs, &mut body_match, &mut msg_indices_by_tx)?;
                    }
                    CctpSpanFetchOutcome::Error(err) => return Err(BridgeError::Rpc(err)),
                    CctpSpanFetchOutcome::FallbackSingleBlocks => {
                        let span_blocks: Vec<u64> = candidate_blocks
                            .range(span_range.0..=span_range.1)
                            .copied()
                            .collect();
                        for blk_chunk in span_blocks.chunks(MAX_RELAY_REFUND_CONCURRENT_SPANS) {
                            let fetch_blk = |blk: u64| async move {
                                let mut scan = LogScanRequest::new(dst_chain, blk, blk);
                                scan.addresses.push(message_transmitter);
                                scan.topics[0] = Some(vec![msg_topic]);
                                self.erpc.get_logs_adaptive(&scan).await
                            };
                            let blk_results: Vec<Result<Vec<Log>, RpcError>> = match blk_chunk {
                                [] => Vec::new(),
                                [b0] => vec![fetch_blk(*b0).await],
                                [b0, b1] => {
                                    let (r0, r1) =
                                        join2_infallible(fetch_blk(*b0), fetch_blk(*b1)).await;
                                    vec![r0, r1]
                                }
                                many => {
                                    let futs: Vec<_> =
                                        many.iter().map(|&blk| fetch_blk(blk)).collect();
                                    join_homogeneous_wave(futs).await
                                }
                            };
                            for blk_res in blk_results {
                                let logs = blk_res?;
                                eval_logs(&logs, &mut body_match, &mut msg_indices_by_tx)?;
                            }
                        }
                    }
                }
            }
        }

        let Some(matched) = body_match else {
            return Ok(None);
        };
        let prev_msg_log_index = msg_indices_by_tx
            .get(&(matched.block_hash, matched.block_number, matched.tx_hash))
            .and_then(|indices| {
                indices
                    .iter()
                    .copied()
                    .filter(|&idx| idx < matched.log_index)
                    .max()
            });
        Ok(Some((matched, prev_msg_log_index)))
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
        let AssetKind::Erc20(token) = req.dst_asset.kind else {
            return Err(BridgeError::ArrivalVerificationFailed {
                protocol: BridgeProtocol::ChainlinkCcip,
                detail: Cow::Borrowed(
                    "Chainlink CCIP arrival verification requires an ERC-20 destination asset",
                ),
            });
        };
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
            let mut transfer_scan = LogScanRequest::new(req.dst_chain, block_number, block_number);
            transfer_scan.addresses.push(token);
            transfer_scan.topics[0] = Some(vec![erc20_transfer_topic()]);
            transfer_scan.topics[2] = Some(vec![req.recipient.into_word()]);

            let (prev_exec_log_index, transfer_logs) = try_join2(
                self.find_previous_ccip_exec_log_index(
                    req.dst_chain,
                    off_ramp,
                    block_hash,
                    block_number,
                    tx_hash,
                    log_index,
                ),
                async {
                    self.erpc
                        .get_logs_adaptive(&transfer_scan)
                        .await
                        .map_err(BridgeError::from)
                },
            )
            .await?;
            let delivered = Self::sum_same_tx_erc20_credit_logs(
                BridgeProtocol::ChainlinkCcip,
                &transfer_logs,
                token,
                block_hash,
                block_number,
                tx_hash,
                prev_exec_log_index,
                log_index,
                req.recipient,
            )?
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
        let expected_v3_hash = alloy_primitives::keccak256(request_id.as_slice());
        for log in &router_logs {
            if log.removed || log.address() != dst_router {
                continue;
            }
            let Some((block_hash, block_number, tx_hash, log_index)) = extract_log_meta(log) else {
                continue;
            };
            let Some(delivered_amount) = match_relay_native_solver_call_prehashed(
                log.topics(),
                log.data().data.as_ref(),
                req.recipient,
                request_id,
                expected_v3_hash,
            ) else {
                continue;
            };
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

    #[expect(
        clippy::too_many_lines,
        reason = "coalesces dense Relay ERC-20 candidate blocks with sparse-gap guard, bounded concurrent span waves, and fail-safe single-block fallback while preserving ascending block/log order"
    )]
    async fn scan_relay_erc20_fill(
        &self,
        req: &ArrivalVerificationRequest,
        window: &ArrivalScanWindow,
        dst_router: Address,
        expected_tok: Address,
        request_id: B256,
    ) -> Result<FillScanResult, BridgeError> {
        // #16 + R3-M2 + Wave 27: Invert the Relay ERC-20 arrival scan to eliminate N+1
        // `eth_getLogs` storms AND sparse-gap log amplification. Issue ONE strictly filtered
        // `Transfer(dst_router, recipient, _)` query across `[window.from_block, window.to_block]`,
        // pre-decoding `(xfer_idx, amount)` once per matching transfer. Coalesce dense candidate
        // blocks under the gap (`<= 128`) and width (`<= 1_000`) bounds, fetch multi-span workloads
        // (`spans.len() > 2`) in bounded concurrent waves (`<= 8`), pre-filter router logs strictly
        // to `needed_txs`, fall back to concurrent single-block queries if any multi-block span is
        // rejected by upstream RPC, and evaluate strictly in ascending `(block_number, rpc_seq)`
        // order with exact V2/V3 `(prev_solver_idx, solver_idx)` windowing and FC-08 block-hash
        // binding.
        let mut xfer_scan = LogScanRequest::new(req.dst_chain, window.from_block, window.to_block);
        xfer_scan.addresses.push(expected_tok);
        xfer_scan.topics[0] = Some(vec![erc20_transfer_topic()]);
        xfer_scan.topics[1] = Some(vec![dst_router.into_word()]);
        xfer_scan.topics[2] = Some(vec![req.recipient.into_word()]);

        let xfer_logs = self.erpc.get_logs_adaptive(&xfer_scan).await?;
        let mut xfers_by_tx: RelayErc20TransfersByTx = BTreeMap::new();
        let mut candidate_blocks: BTreeSet<u64> = BTreeSet::new();
        let mut needed_txs: HashSet<(B256, B256, u64)> = HashSet::new();
        for xl in &xfer_logs {
            if xl.removed || xl.address() != expected_tok {
                continue;
            }
            let Some((block_hash, block_number, tx_hash, xfer_idx)) = extract_log_meta(xl) else {
                continue;
            };
            if block_hash.is_zero()
                || block_number < window.from_block
                || block_number > window.to_block
            {
                continue;
            }
            let Ok((from, to, amount)) =
                decode_erc20_transfer(BridgeProtocol::Relay, xl.topics(), xl.data().data.as_ref())
            else {
                continue;
            };
            if from != dst_router || to != req.recipient {
                continue;
            }
            let _ = candidate_blocks.insert(block_number);
            let _ = needed_txs.insert((tx_hash, block_hash, block_number));
            xfers_by_tx
                .entry((block_number, block_hash, tx_hash))
                .or_default()
                .push((xfer_idx, amount));
        }

        if candidate_blocks.is_empty() {
            return Ok(FillScanResult::Pending);
        }

        let spans = coalesce_relay_candidate_spans(&candidate_blocks);
        // Preserve exact deterministic sequential scanning for 1-2 spans (avoiding any speculative
        // second RPC when span 0 matches); fan out >= 3 spans in bounded concurrent waves.
        let wave_limit = if spans.len() <= 2 {
            1
        } else {
            MAX_RELAY_REFUND_CONCURRENT_SPANS
        };
        let mut span_results: Vec<Option<RelaySpanOutcome>> =
            (0..spans.len()).map(|_| None).collect();

        for wave_start in (0..spans.len()).step_by(wave_limit) {
            let wave_end = wave_start.saturating_add(wave_limit).min(spans.len());
            let mut wave = [(0usize, (0u64, 0u64)); MAX_RELAY_REFUND_CONCURRENT_SPANS];
            let mut wave_len = 0usize;
            for (offset, &span) in spans
                .get(wave_start..wave_end)
                .unwrap_or(&[])
                .iter()
                .enumerate()
            {
                if let Some(slot) = wave.get_mut(wave_len) {
                    *slot = (wave_start.saturating_add(offset), span);
                    wave_len = wave_len.saturating_add(1);
                }
            }
            self.fetch_relay_router_span_wave(
                req.dst_chain,
                dst_router,
                wave.get(..wave_len).unwrap_or(&[]),
                &needed_txs,
                RelayWindowIndexing::WithSortedIndices,
                &mut span_results,
            )
            .await;

            for sidx in wave_start..wave_end {
                match span_results.get_mut(sidx).and_then(Option::take) {
                    Some(RelaySpanOutcome::Ready(by_tx)) => {
                        if let Some(fill) = eval_relay_erc20_fill_span(
                            &by_tx,
                            req,
                            expected_tok,
                            request_id,
                            &xfers_by_tx,
                        ) {
                            return Ok(FillScanResult::Found(fill));
                        }
                    }
                    Some(RelaySpanOutcome::Error(err)) => {
                        return Err(BridgeError::Rpc(err));
                    }
                    Some(RelaySpanOutcome::FallbackSingleBlocks) => {
                        if let Some(&span_range) = spans.get(sidx)
                            && let Some(fill) = self
                                .eval_relay_erc20_fill_fallback_blocks(
                                    req,
                                    dst_router,
                                    expected_tok,
                                    request_id,
                                    span_range,
                                    &candidate_blocks,
                                    &needed_txs,
                                    &xfers_by_tx,
                                )
                                .await?
                        {
                            return Ok(FillScanResult::Found(fill));
                        }
                    }
                    None => {}
                }
            }
        }
        Ok(FillScanResult::Pending)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "fail-safe concurrent single-block fallback strictly for candidate blocks inside a rejected coalesced Relay router span"
    )]
    async fn eval_relay_erc20_fill_fallback_blocks(
        &self,
        req: &ArrivalVerificationRequest,
        dst_router: Address,
        expected_tok: Address,
        request_id: B256,
        span_range: (u64, u64),
        candidate_blocks: &BTreeSet<u64>,
        needed_txs: &HashSet<(B256, B256, u64)>,
        xfers_by_tx: &RelayErc20TransfersByTx,
    ) -> Result<Option<CandidateFill>, BridgeError> {
        let span_blocks: Vec<u64> = candidate_blocks
            .range(span_range.0..=span_range.1)
            .copied()
            .collect();
        for chunk in span_blocks.chunks(MAX_RELAY_REFUND_CONCURRENT_SPANS) {
            let mut fallback_blocks: BTreeMap<u64, Result<RelaySpanIndex, RpcError>> =
                BTreeMap::new();
            self.fetch_relay_fallback_block_wave(
                req.dst_chain,
                dst_router,
                chunk,
                needed_txs,
                RelayWindowIndexing::WithSortedIndices,
                &mut fallback_blocks,
            )
            .await;
            for &blk in chunk {
                match fallback_blocks.remove(&blk) {
                    Some(Ok(by_tx)) => {
                        if let Some(fill) = eval_relay_erc20_fill_span(
                            &by_tx,
                            req,
                            expected_tok,
                            request_id,
                            xfers_by_tx,
                        ) {
                            return Ok(Some(fill));
                        }
                    }
                    Some(Err(err)) => return Err(BridgeError::Rpc(err)),
                    None => {}
                }
            }
        }
        Ok(None)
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
        let mut processed_txs: HashSet<(u64, B256, B256)> = HashSet::new();
        let mut block_bounds: Option<(u64, u64)> = None;
        for mlog in &mailbox_logs {
            if mlog.removed
                || mlog.address() != dst_mailbox
                || mlog.topics().first() != Some(&hyperlane_process_id_topic())
            {
                continue;
            }
            let Some((m_hash, m_blk, m_tx, _)) = extract_log_meta(mlog) else {
                continue;
            };
            if m_hash.is_zero() || m_blk < window.from_block || m_blk > window.to_block {
                continue;
            }
            if decode_hyperlane_process_id(mlog.topics(), mlog.data().data.as_ref())? == message_id
            {
                let _ = processed_txs.insert((m_blk, m_hash, m_tx));
                block_bounds = Some(match block_bounds {
                    Some((lo, hi)) => (lo.min(m_blk), hi.max(m_blk)),
                    None => (m_blk, m_blk),
                });
            }
        }
        let Some((min_blk, max_blk)) = block_bounds else {
            return Ok(FillScanResult::Pending);
        };

        let mut scan = LogScanRequest::new(req.dst_chain, min_blk, max_blk);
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
            if !processed_txs.contains(&(block_number, block_hash, tx_hash)) {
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

        // M6: Query canonical L2ToL2CrossDomainMessenger.RelayedMessage(
        //   uint256 indexed source, uint256 indexed nonce, bytes32 indexed messageHash,
        //   bytes32 returnDataHash) FIRST using all three indexed correlation topics!
        // When zero matching messages exist, return `Pending` immediately (1 RPC total, 0 token
        // bridge scans); otherwise bound `RelayERC20` strictly to the matched block span and
        // correlate in O(1).
        let expected_source = req.src_chain.chain_id().0;
        let mut mscan = LogScanRequest::new(req.dst_chain, window.from_block, window.to_block);
        mscan.addresses.push(messenger);
        mscan.topics[0] = Some(vec![superchain_relayed_message_topic()]);
        mscan.topics[1] = Some(vec![B256::from(U256::from(expected_source))]);
        mscan.topics[2] = Some(vec![B256::from(expected_nonce)]);
        mscan.topics[3] = Some(vec![expected_msg_hash]);

        let mlogs = self.erpc.get_logs_adaptive(&mscan).await?;
        let mut relayed_txs: HashSet<(u64, B256, B256)> = HashSet::new();
        let mut block_bounds: Option<(u64, u64)> = None;
        for ml in &mlogs {
            if ml.removed
                || ml.address() != messenger
                || ml.topics().first() != Some(&superchain_relayed_message_topic())
            {
                continue;
            }
            let Some((m_hash, m_blk, m_tx, _)) = extract_log_meta(ml) else {
                continue;
            };
            if m_hash.is_zero() || m_blk < window.from_block || m_blk > window.to_block {
                continue;
            }
            if decode_superchain_relayed_message(ml.topics(), ml.data().data.as_ref()).is_ok_and(
                |ev| {
                    ev.source_chain_id == expected_source
                        && ev.nonce == expected_nonce
                        && ev.message_hash == expected_msg_hash
                },
            ) {
                let _ = relayed_txs.insert((m_blk, m_hash, m_tx));
                block_bounds = Some(match block_bounds {
                    Some((lo, hi)) => (lo.min(m_blk), hi.max(m_blk)),
                    None => (m_blk, m_blk),
                });
            }
        }
        let Some((min_blk, max_blk)) = block_bounds else {
            return Ok(FillScanResult::Pending);
        };

        let mut scan = LogScanRequest::new(req.dst_chain, min_blk, max_blk);
        scan.addresses.push(token_bridge);
        scan.topics[0] = Some(vec![superchain_relay_erc20_topic()]);
        scan.topics[1] = Some(vec![expected_tok.into_word()]);
        scan.topics[3] = Some(vec![req.recipient.into_word()]);

        let logs = self.erpc.get_logs_adaptive(&scan).await?;
        for log in &logs {
            if log.removed || log.address() != token_bridge {
                continue;
            }
            let Some((block_hash, block_number, tx_hash, log_index)) = extract_log_meta(log) else {
                continue;
            };
            if !relayed_txs.contains(&(block_number, block_hash, tx_hash)) {
                continue;
            }
            let (token, to, amount, source) =
                decode_superchain_relay_erc20(log.topics(), log.data().data.as_ref())?;
            if token != expected_tok || to != req.recipient || source != expected_source {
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
        let (relayed_txs, Some((min_blk, max_blk))) = self
            .scan_relayed_message_txs(req.dst_chain, window, messenger, expected_msg_hash)
            .await?
        else {
            return Ok(FillScanResult::Pending);
        };

        let mut scan = LogScanRequest::new(req.dst_chain, min_blk, max_blk);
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
            if !relayed_txs.contains(&(block_number, block_hash, tx_hash)) {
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
    ) -> Result<(HashSet<(u64, B256, B256)>, Option<(u64, u64)>), BridgeError> {
        let mut msg_scan = LogScanRequest::new(dst_chain, window.from_block, window.to_block);
        msg_scan.addresses.push(messenger);
        msg_scan.topics[0] = Some(vec![op_relayed_message_topic()]);
        msg_scan.topics[1] = Some(vec![expected_msg_hash]);

        let logs = self.erpc.get_logs_adaptive(&msg_scan).await?;
        let mut matched: HashSet<(u64, B256, B256)> = HashSet::new();
        let mut block_bounds: Option<(u64, u64)> = None;
        for log in &logs {
            if log.removed
                || log.address() != messenger
                || log.topics().first() != Some(&op_relayed_message_topic())
            {
                continue;
            }
            let Some((blk_hash, blk_num, tx_hash, _)) = extract_log_meta(log) else {
                continue;
            };
            if blk_hash.is_zero() || blk_num < window.from_block || blk_num > window.to_block {
                continue;
            }
            if decode_op_relayed_message(
                BridgeProtocol::NativeOpStack,
                log.topics(),
                log.data().data.as_ref(),
            )? == expected_msg_hash
            {
                let _ = matched.insert((blk_num, blk_hash, tx_hash));
                block_bounds = Some(match block_bounds {
                    Some((lo, hi)) => (lo.min(blk_num), hi.max(blk_num)),
                    None => (blk_num, blk_num),
                });
            }
        }
        Ok((matched, block_bounds))
    }

    /// Verifies Relay source-chain refunds (both ERC-20 and native ETH) without an N+1 serial
    /// `eth_getLogs` storm or sparse-gap payload amplification:
    /// - deduplicates candidate blocks and preserves exact single-block scans for `<= 2` blocks;
    /// - coalesces consecutive candidate blocks ONLY when their gap is
    ///   `<= MAX_RELAY_REFUND_COALESCE_BLOCK_GAP` (`128` blocks) and total span is
    ///   `<= MAX_RELAY_REFUND_ROUTER_SPAN_BLOCKS` (`1_000` blocks), leaving sparse candidates as
    ///   tight single-block scans with zero empty-gap log amplification;
    /// - fetches up to `MAX_RELAY_REFUND_CONCURRENT_SPANS` (`8`) spans concurrently per wave;
    /// - falls back fail-safely to concurrent single-block queries strictly for the candidate
    ///   blocks in a span if any multi-block span is rejected by the upstream RPC; and
    /// - evaluates candidates in exact original log order while preserving fail-closed
    ///   decode-error, RPC-error, and canonicality semantics.
    async fn verify_relay_source_refund(
        &self,
        req: &RefundVerificationRequest,
        request_id: B256,
        anchor_header: &SnapshotHeader,
        required_depth: u64,
        logs: &[Log],
    ) -> Result<RefundCheckOutcome, BridgeError> {
        let RelayRefundCandidateBatch {
            candidates,
            spans,
            needed_txs,
            trailing_decode_err,
        } = collect_relay_refund_candidates(req, logs);

        if candidates.is_empty() {
            if let Some(err) = trailing_decode_err {
                return Err(err);
            }
            return Ok(RefundCheckOutcome::Pending);
        }

        let indexing = match req.src_asset.kind {
            AssetKind::Erc20(_) => RelayWindowIndexing::WithSortedIndices,
            AssetKind::Native => RelayWindowIndexing::NativeOnly,
        };
        let mut span_results: Vec<Option<RelaySpanOutcome>> =
            (0..spans.len()).map(|_| None).collect();
        let mut fallback_blocks: BTreeMap<u64, Result<RelaySpanIndex, RpcError>> = BTreeMap::new();

        let expected_v3_hash = if matches!(req.src_asset.kind, AssetKind::Native) {
            alloy_primitives::keccak256(request_id.as_slice())
        } else {
            B256::ZERO
        };

        for (cand_pos, cand) in candidates.iter().enumerate() {
            if span_results.get(cand.span_idx).is_some_and(Option::is_none) {
                let (wave, wave_len) = collect_next_span_wave(
                    candidates.get(cand_pos..).unwrap_or(&[]),
                    &spans,
                    &span_results,
                );
                self.fetch_relay_router_span_wave(
                    req.src_chain,
                    req.src_contract,
                    wave.get(..wave_len).unwrap_or(&[]),
                    &needed_txs,
                    indexing,
                    &mut span_results,
                )
                .await;
            }

            let needs_fallback = matches!(
                span_results.get(cand.span_idx),
                Some(Some(RelaySpanOutcome::FallbackSingleBlocks))
            );
            if needs_fallback && !fallback_blocks.contains_key(&cand.block_number) {
                let (block_wave, block_wave_len) = collect_next_fallback_block_wave(
                    candidates.get(cand_pos..).unwrap_or(&[]),
                    cand.span_idx,
                    &fallback_blocks,
                );
                self.fetch_relay_fallback_block_wave(
                    req.src_chain,
                    req.src_contract,
                    block_wave.get(..block_wave_len).unwrap_or(&[]),
                    &needed_txs,
                    indexing,
                    &mut fallback_blocks,
                )
                .await;
            }

            let matched = eval_relay_refund_candidate(
                cand,
                req,
                request_id,
                expected_v3_hash,
                &mut span_results,
                &mut fallback_blocks,
            )?;
            if !matched {
                continue;
            }
            if self
                .verify_log_block_canonical(req.src_chain, cand.block_hash, cand.block_number)
                .await?
                .is_none()
            {
                continue;
            }
            if anchor_header.block_number < cand.block_number.saturating_add(required_depth) {
                return Ok(RefundCheckOutcome::Pending);
            }
            return Ok(RefundCheckOutcome::Refunded {
                src_tx_hash: cand.tx_hash,
                src_block_hash: cand.block_hash,
                src_block_number: cand.block_number,
                refunded_amount: cand.refunded_amount,
            });
        }

        if let Some(err) = trailing_decode_err {
            return Err(err);
        }
        Ok(RefundCheckOutcome::Pending)
    }

    async fn fetch_relay_router_range_raw(
        &self,
        chain: Chain,
        router: Address,
        block_range: (u64, u64),
        needed_txs: &HashSet<(B256, B256, u64)>,
        indexing: RelayWindowIndexing,
    ) -> Result<RelaySpanIndex, RpcError> {
        let mut scan = LogScanRequest::new(chain, block_range.0, block_range.1);
        scan.addresses.push(router);
        scan.topics[0] = Some(relay_solver_call_executed_topics().to_vec());
        let logs = self.erpc.get_logs_adaptive(&scan).await?;
        Ok(index_relay_router_span_logs(
            logs,
            router,
            block_range,
            needed_txs,
            indexing,
        ))
    }

    async fn fetch_relay_router_span(
        &self,
        chain: Chain,
        router: Address,
        block_range: (u64, u64),
        needed_txs: &HashSet<(B256, B256, u64)>,
        indexing: RelayWindowIndexing,
    ) -> RelaySpanOutcome {
        match self
            .fetch_relay_router_range_raw(chain, router, block_range, needed_txs, indexing)
            .await
        {
            Ok(index) => RelaySpanOutcome::Ready(index),
            Err(_) if block_range.0 < block_range.1 => RelaySpanOutcome::FallbackSingleBlocks,
            Err(err) => RelaySpanOutcome::Error(err),
        }
    }

    async fn fetch_relay_router_span_wave(
        &self,
        chain: Chain,
        router: Address,
        wave_spans: &[(usize, (u64, u64))],
        needed_txs: &HashSet<(B256, B256, u64)>,
        indexing: RelayWindowIndexing,
        span_results: &mut [Option<RelaySpanOutcome>],
    ) {
        let fetch =
            |range| self.fetch_relay_router_span(chain, router, range, needed_txs, indexing);
        match wave_spans {
            [] => {}
            [(i0, s0)] => {
                store_span_outcome(span_results, *i0, fetch(*s0).await);
            }
            [(i0, s0), (i1, s1)] => {
                let (r0, r1) = join2_infallible(fetch(*s0), fetch(*s1)).await;
                store_span_outcome(span_results, *i0, r0);
                store_span_outcome(span_results, *i1, r1);
            }
            many => {
                let futs: Vec<_> = many.iter().map(|&(_, span)| fetch(span)).collect();
                let outcomes = join_homogeneous_wave(futs).await;
                for (&(idx, _), outcome) in many.iter().zip(outcomes) {
                    store_span_outcome(span_results, idx, outcome);
                }
            }
        }
    }

    async fn fetch_relay_fallback_block_wave(
        &self,
        chain: Chain,
        router: Address,
        wave_blocks: &[u64],
        needed_txs: &HashSet<(B256, B256, u64)>,
        indexing: RelayWindowIndexing,
        fallback_blocks: &mut BTreeMap<u64, Result<RelaySpanIndex, RpcError>>,
    ) {
        let fetch = |blk| {
            self.fetch_relay_router_range_raw(chain, router, (blk, blk), needed_txs, indexing)
        };
        match wave_blocks {
            [] => {}
            [b0] => {
                let _ = fallback_blocks.insert(*b0, fetch(*b0).await);
            }
            [b0, b1] => {
                let (r0, r1) = join2_infallible(fetch(*b0), fetch(*b1)).await;
                let _ = fallback_blocks.insert(*b0, r0);
                let _ = fallback_blocks.insert(*b1, r1);
            }
            many => {
                let futs: Vec<_> = many.iter().map(|&blk| fetch(blk)).collect();
                let outcomes = join_homogeneous_wave(futs).await;
                for (&blk, outcome) in many.iter().zip(outcomes) {
                    let _ = fallback_blocks.insert(blk, outcome);
                }
            }
        }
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
        reason = "strict CCIP same-tx ERC-20 credit fold pinned to block_hash, token address, and exclusive message log-index window"
    )]
    fn sum_same_tx_erc20_credit_logs(
        protocol: BridgeProtocol,
        logs: &[Log],
        token: Address,
        block_hash: B256,
        block_number: u64,
        tx_hash: B256,
        prev_exec_log_index: Option<u64>,
        exec_log_index: u64,
        recipient: Address,
    ) -> Result<Option<U256>, BridgeError> {
        let mut total = U256::ZERO;
        let mut found = false;
        for log in logs {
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
        let (by_hash_res, by_num_res) = join2_infallible(
            self.erpc.fetch_block_by_hash(chain, expected_hash),
            self.erpc
                .fetch_snapshot_header(chain, BlockNumberOrTag::Number(expected_number)),
        )
        .await;
        let header = match by_hash_res {
            Ok(hdr) => hdr,
            Err(RpcError::ReorgDetected { .. } | RpcError::BlockNotFound { .. }) => {
                self.erpc.invalidate_block_cache(chain, expected_hash).await;
                return Ok(None);
            }
            Err(other) => return Err(BridgeError::Rpc(other)),
        };
        if header.block_number != expected_number {
            self.erpc.invalidate_block_cache(chain, expected_hash).await;
            return Ok(None);
        }
        let live = match by_num_res {
            Ok(live) => live,
            Err(RpcError::ReorgDetected { .. } | RpcError::BlockNotFound { .. }) => {
                self.erpc.invalidate_block_cache(chain, expected_hash).await;
                return Ok(None);
            }
            Err(other) => return Err(BridgeError::Rpc(other)),
        };
        if live.block_hash != header.block_hash
            || live.block_number != header.block_number
            || live.timestamp != header.timestamp
            || live.parent_hash != header.parent_hash
            || live.state_root != header.state_root
            || header
                .prevrandao
                .is_some_and(|expected| live.prevrandao != Some(expected))
        {
            self.erpc
                .invalidate_block_cache(chain, header.block_hash)
                .await;
            return Ok(None);
        }
        Ok(Some(header))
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

type RelayErc20TransfersByTx = BTreeMap<(u64, B256, B256), Vec<(u64, U256)>>;

#[derive(Clone, Copy)]
enum RelayWindowAmounts<'a> {
    Transfers(&'a [(u64, U256)]),
    Range(usize, usize),
}

struct ActiveRelaySolverCandidate<'a> {
    block_number: u64,
    rpc_seq: usize,
    tx_key: &'a (B256, B256, u64),
    log_index: u64,
    log: &'a Log,
    amounts: RelayWindowAmounts<'a>,
}

fn eval_relay_erc20_fill_span(
    by_tx: &RelaySpanIndex,
    req: &ArrivalVerificationRequest,
    expected_tok: Address,
    request_id: B256,
    xfers_by_tx: &RelayErc20TransfersByTx,
) -> Option<CandidateFill> {
    if by_tx.is_empty() {
        return None;
    }

    let mut active: Vec<ActiveRelaySolverCandidate<'_>>;
    let mut active_order = RelayTxIndexOrder::Sorted;
    let mut window_amounts: Vec<U256> = Vec::new();
    let mut ranked_xfers: Vec<(usize, usize)> = Vec::new();

    if by_tx.len() == 1
        && let Some((tx_key, tx_logs)) = by_tx.iter().next()
    {
        return eval_relay_erc20_single_tx_fill_span(
            tx_key,
            tx_logs,
            req,
            expected_tok,
            request_id,
            xfers_by_tx,
        );
    }

    let total_xfers: usize = xfers_by_tx.values().map(Vec::len).sum();
    if total_xfers == 0 {
        return None;
    }
    let total_logs: usize = by_tx.values().map(|entry| entry.logs.len()).sum();
    active = Vec::with_capacity(total_xfers.min(total_logs));

    for (tx_key, tx_logs) in by_tx {
        let &(tx_hash, block_hash, block_number) = tx_key;
        if block_hash.is_zero() || tx_logs.sorted_indices.is_empty() {
            continue;
        }
        let Some(tx_xfers) = xfers_by_tx.get(&(block_number, block_hash, tx_hash)) else {
            continue;
        };
        if tx_xfers.is_empty() {
            continue;
        }
        collect_relay_tx_active_candidates(
            tx_key,
            tx_logs,
            tx_xfers.as_slice(),
            &mut active,
            &mut active_order,
            &mut window_amounts,
            &mut ranked_xfers,
        );
    }

    resolve_active_relay_erc20_fill(
        active,
        active_order,
        window_amounts.as_slice(),
        req,
        expected_tok,
        request_id,
    )
}

fn eval_relay_erc20_single_tx_fill_span(
    tx_key: &(B256, B256, u64),
    tx_logs: &RelayTxSolverLogs,
    req: &ArrivalVerificationRequest,
    expected_tok: Address,
    request_id: B256,
    xfers_by_tx: &RelayErc20TransfersByTx,
) -> Option<CandidateFill> {
    let &(tx_hash, block_hash, block_number) = tx_key;
    if block_hash.is_zero() || tx_logs.sorted_indices.is_empty() {
        return None;
    }
    let tx_xfers = xfers_by_tx.get(&(block_number, block_hash, tx_hash))?;
    if tx_xfers.is_empty() {
        return None;
    }
    // Zero-allocation fast path for the dominant single-tx, single-transfer span:
    // jump directly to the unique closing solver log via O(log M) binary search.
    if let &[(xfer_idx, _)] = tx_xfers.as_slice() {
        let (rank, closing_idx) = closing_solver_rank(&tx_logs.sorted_indices, xfer_idx)?;
        let closing_logs = tx_logs.closing_solver_logs_at(rank, closing_idx);
        let amounts = RelayWindowAmounts::Transfers(tx_xfers.as_slice());
        for &(log_index, _, ref log) in closing_logs {
            if let Some(delivered_amount) = match_relay_erc20_solver_log_amounts(
                req,
                expected_tok,
                request_id,
                amounts,
                &[],
                log,
            ) {
                let receipt_key = SourceBridgeCorrelationId::RelayRequestId(request_id)
                    .canonical_receipt_key(req.src_chain, req.dst_chain);
                return Some(CandidateFill {
                    receipt_key,
                    tx_hash,
                    log_index,
                    block_hash,
                    block_number,
                    delivered_amount,
                });
            }
        }
        return None;
    }

    let active_cap = if tx_logs.logs.len() == tx_logs.sorted_indices.len() {
        tx_xfers.len().min(tx_logs.logs.len())
    } else {
        tx_logs.logs.len()
    };
    let mut active = Vec::with_capacity(active_cap);
    let mut active_order = RelayTxIndexOrder::Sorted;
    let mut window_amounts = Vec::new();
    let mut ranked_xfers = Vec::new();
    collect_relay_tx_active_candidates(
        tx_key,
        tx_logs,
        tx_xfers.as_slice(),
        &mut active,
        &mut active_order,
        &mut window_amounts,
        &mut ranked_xfers,
    );
    resolve_active_relay_erc20_fill(
        active,
        active_order,
        window_amounts.as_slice(),
        req,
        expected_tok,
        request_id,
    )
}

fn resolve_active_relay_erc20_fill(
    mut active: Vec<ActiveRelaySolverCandidate<'_>>,
    active_order: RelayTxIndexOrder,
    window_amounts: &[U256],
    req: &ArrivalVerificationRequest,
    expected_tok: Address,
    request_id: B256,
) -> Option<CandidateFill> {
    if active.is_empty() {
        return None;
    }
    if matches!(active_order, RelayTxIndexOrder::NeedsSort) {
        // Preserve exact ascending block order and RPC arrival order within each block.
        active.sort_unstable_by_key(|entry| (entry.block_number, entry.rpc_seq));
    }
    for entry in active {
        let Some(delivered_amount) = match_relay_erc20_solver_log_amounts(
            req,
            expected_tok,
            request_id,
            entry.amounts,
            window_amounts,
            entry.log,
        ) else {
            continue;
        };
        let receipt_key = SourceBridgeCorrelationId::RelayRequestId(request_id)
            .canonical_receipt_key(req.src_chain, req.dst_chain);
        return Some(CandidateFill {
            receipt_key,
            tx_hash: entry.tx_key.0,
            log_index: entry.log_index,
            block_hash: entry.tx_key.1,
            block_number: entry.block_number,
            delivered_amount,
        });
    }
    None
}

#[inline]
fn xfers_sorted_by_log_index(tx_xfers: &[(u64, U256)]) -> bool {
    let Some((&(mut prev, _), rest)) = tx_xfers.split_first() else {
        return true;
    };
    for &(idx, _) in rest {
        if idx < prev {
            return false;
        }
        prev = idx;
    }
    true
}

fn collect_relay_tx_active_candidates<'a>(
    tx_key: &'a (B256, B256, u64),
    tx_logs: &'a RelayTxSolverLogs,
    tx_xfers: &'a [(u64, U256)],
    active: &mut Vec<ActiveRelaySolverCandidate<'a>>,
    active_order: &mut RelayTxIndexOrder,
    window_amounts: &mut Vec<U256>,
    ranked_xfers: &mut Vec<(usize, usize)>,
) {
    if let &[(xfer_idx, _)] = tx_xfers {
        if let Some((rank, closing_idx)) = closing_solver_rank(&tx_logs.sorted_indices, xfer_idx) {
            push_active_closing_candidates(
                tx_logs,
                rank,
                closing_idx,
                tx_key,
                RelayWindowAmounts::Transfers(tx_xfers),
                active,
                active_order,
            );
        }
        return;
    }

    let sorted_indices = tx_logs.sorted_indices.as_slice();
    if !xfers_sorted_by_log_index(tx_xfers) {
        collect_relay_tx_unsorted_candidates(
            tx_key,
            tx_logs,
            tx_xfers,
            active,
            active_order,
            window_amounts,
            ranked_xfers,
        );
        return;
    }

    // Monotonic cursor over `sorted_indices` groups transfers sharing a closing solver window
    // directly as contiguous slices of `tx_xfers` with zero auxiliary allocations.
    let mut cursor = 0usize;
    let mut pending: Option<(usize, u64, usize, usize)> = None;
    for (pos, &(xfer_idx, _)) in tx_xfers.iter().enumerate() {
        let tail = sorted_indices.get(cursor..).unwrap_or(&[]);
        let rel = tail.partition_point(|&idx| idx <= xfer_idx);
        let rank = cursor.saturating_add(rel);
        cursor = rank;
        let Some(&closing_idx) = sorted_indices.get(rank) else {
            break;
        };
        if rank > 0
            && sorted_indices
                .get(rank.saturating_sub(1))
                .is_some_and(|&prev| prev >= xfer_idx)
        {
            continue;
        }
        if let Some((p_rank, p_closing, p_start, p_end)) = pending {
            if p_rank == rank {
                pending = Some((p_rank, p_closing, p_start, pos.saturating_add(1)));
            } else {
                push_active_closing_candidates(
                    tx_logs,
                    p_rank,
                    p_closing,
                    tx_key,
                    RelayWindowAmounts::Transfers(tx_xfers.get(p_start..p_end).unwrap_or(&[])),
                    active,
                    active_order,
                );
                pending = Some((rank, closing_idx, pos, pos.saturating_add(1)));
            }
        } else {
            pending = Some((rank, closing_idx, pos, pos.saturating_add(1)));
        }
    }
    if let Some((p_rank, p_closing, p_start, p_end)) = pending {
        push_active_closing_candidates(
            tx_logs,
            p_rank,
            p_closing,
            tx_key,
            RelayWindowAmounts::Transfers(tx_xfers.get(p_start..p_end).unwrap_or(&[])),
            active,
            active_order,
        );
    }
}

fn collect_relay_tx_unsorted_candidates<'a>(
    tx_key: &'a (B256, B256, u64),
    tx_logs: &'a RelayTxSolverLogs,
    tx_xfers: &'a [(u64, U256)],
    active: &mut Vec<ActiveRelaySolverCandidate<'a>>,
    active_order: &mut RelayTxIndexOrder,
    window_amounts: &mut Vec<U256>,
    ranked_xfers: &mut Vec<(usize, usize)>,
) {
    let sorted_indices = tx_logs.sorted_indices.as_slice();
    ranked_xfers.clear();
    if ranked_xfers.capacity() < tx_xfers.len() {
        ranked_xfers.reserve(tx_xfers.len().saturating_sub(ranked_xfers.len()));
    }
    for (pos, &(xfer_idx, _)) in tx_xfers.iter().enumerate() {
        if let Some((rank, _)) = closing_solver_rank(sorted_indices, xfer_idx) {
            ranked_xfers.push((rank, pos));
        }
    }
    ranked_xfers.sort_unstable_by_key(|&(rank, pos)| (rank, pos));

    let mut i = 0usize;
    while let Some(&(rank, first_pos)) = ranked_xfers.get(i) {
        let mut end = i.saturating_add(1);
        while ranked_xfers.get(end).is_some_and(|&(r, _)| r == rank) {
            end = end.saturating_add(1);
        }
        if let Some(&closing_idx) = sorted_indices.get(rank) {
            let amounts = if end == i.saturating_add(1) {
                RelayWindowAmounts::Transfers(
                    tx_xfers
                        .get(first_pos..first_pos.saturating_add(1))
                        .unwrap_or(&[]),
                )
            } else {
                let start = window_amounts.len();
                for &(_, pos) in ranked_xfers.get(i..end).unwrap_or(&[]) {
                    if let Some(&(_, amt)) = tx_xfers.get(pos) {
                        window_amounts.push(amt);
                    }
                }
                RelayWindowAmounts::Range(start, window_amounts.len())
            };
            push_active_closing_candidates(
                tx_logs,
                rank,
                closing_idx,
                tx_key,
                amounts,
                active,
                active_order,
            );
        }
        i = end;
    }
}

#[inline]
fn closing_solver_rank(sorted_indices: &[u64], xfer_idx: u64) -> Option<(usize, u64)> {
    let rank = sorted_indices.partition_point(|&idx| idx <= xfer_idx);
    let &closing_idx = sorted_indices.get(rank)?;
    if rank > 0
        && sorted_indices
            .get(rank.saturating_sub(1))
            .is_some_and(|&prev| prev >= xfer_idx)
    {
        return None;
    }
    Some((rank, closing_idx))
}

#[inline]
fn push_active_closing_candidates<'a>(
    tx_logs: &'a RelayTxSolverLogs,
    rank: usize,
    closing_idx: u64,
    tx_key: &'a (B256, B256, u64),
    amounts: RelayWindowAmounts<'a>,
    out: &mut Vec<ActiveRelaySolverCandidate<'a>>,
    out_order: &mut RelayTxIndexOrder,
) {
    let block_number = tx_key.2;
    for &(log_index, rpc_seq, ref log) in tx_logs.closing_solver_logs_at(rank, closing_idx) {
        if matches!(*out_order, RelayTxIndexOrder::Sorted)
            && let Some(prev) = out.last()
            && (block_number, rpc_seq) < (prev.block_number, prev.rpc_seq)
        {
            *out_order = RelayTxIndexOrder::NeedsSort;
        }
        out.push(ActiveRelaySolverCandidate {
            block_number,
            rpc_seq,
            tx_key,
            log_index,
            log,
            amounts,
        });
    }
}

fn match_relay_erc20_solver_log_amounts(
    req: &ArrivalVerificationRequest,
    expected_tok: Address,
    request_id: B256,
    amounts: RelayWindowAmounts<'_>,
    window_amounts: &[U256],
    solver_log: &Log,
) -> Option<U256> {
    let [v2_sig, v3_sig] = relay_solver_call_executed_topics();
    let topics = solver_log.topics();
    let first_topic = topics.first()?;
    let data = solver_log.data().data.as_ref();

    if *first_topic == v2_sig {
        let v2 = decode_relay_erc20_solver_call_v2(topics, data)?;
        if v2.token != expected_tok || v2.recipient != req.recipient || v2.request_id != request_id
        {
            return None;
        }
        let matched = match amounts {
            RelayWindowAmounts::Transfers(slice) => slice.iter().any(|&(_, amt)| amt == v2.amount),
            RelayWindowAmounts::Range(start, end) => window_amounts
                .get(start..end)
                .unwrap_or(&[])
                .contains(&v2.amount),
        };
        return matched.then_some(v2.amount);
    }

    if *first_topic == v3_sig {
        // V3 path: verify exact Keccak-256 `dataHash == keccak256(transfer(recipient, amt) || request_id)`
        // strictly against transfers inside `(prev_solver_idx, solver_idx)`.
        match amounts {
            RelayWindowAmounts::Transfers(slice) => {
                for &(_, amt) in slice {
                    if verify_relay_erc20_solver_call_v3(
                        topics,
                        data,
                        expected_tok,
                        req.recipient,
                        amt,
                        request_id,
                    ) {
                        return Some(amt);
                    }
                }
            }
            RelayWindowAmounts::Range(start, end) => {
                for &amt in window_amounts.get(start..end).unwrap_or(&[]) {
                    if verify_relay_erc20_solver_call_v3(
                        topics,
                        data,
                        expected_tok,
                        req.recipient,
                        amt,
                        request_id,
                    ) {
                        return Some(amt);
                    }
                }
            }
        }
    }
    None
}

fn previous_solver_log_index(sorted_indices: &[u64], solver_idx: u64) -> Option<u64> {
    let pos = sorted_indices.partition_point(|&idx| idx < solver_idx);
    pos.checked_sub(1)
        .and_then(|prev_pos| sorted_indices.get(prev_pos).copied())
}

/// Concurrently polls a bounded wave of homogeneous infallible futures to completion with zero
/// `dyn`, zero `unsafe`, and exact input-order result preservation.
async fn join_homogeneous_wave<T, F>(futs: Vec<F>) -> Vec<T>
where
    F: Future<Output = T> + Send,
    T: Send,
{
    let count = futs.len();
    let mut pending: Vec<Option<std::pin::Pin<Box<F>>>> =
        futs.into_iter().map(|f| Some(Box::pin(f))).collect();
    let mut results: Vec<Option<T>> = (0..count).map(|_| None).collect();
    let mut remaining = count;

    poll_fn(|cx| {
        for (slot, out) in pending.iter_mut().zip(results.iter_mut()) {
            if let Some(fut) = slot.as_mut()
                && let Poll::Ready(val) = fut.as_mut().poll(cx)
            {
                *slot = None;
                *out = Some(val);
                remaining = remaining.saturating_sub(1);
            }
        }
        if remaining == 0 {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;

    results.into_iter().flatten().collect()
}

/// Maximum block gap between two consecutive sorted candidate blocks that may be merged into a
/// shared Relay router `eth_getLogs` span. Prevents sparse candidates (e.g., blocks `1_000`,
/// `5_000`, `9_000`) from pulling unrelated router logs across empty gaps.
const MAX_RELAY_REFUND_COALESCE_BLOCK_GAP: u64 = 128;

/// Maximum inclusive block width of a single coalesced Relay router `eth_getLogs` span, aligned
/// with [`hpm_rpc::DEFAULT_PUBLIC_LOG_CHUNK_BLOCKS`] (`1_000` blocks) so each span fits in one
/// bounded `eth_getLogs` call without sequential chunking inside `get_logs_adaptive`.
const MAX_RELAY_REFUND_ROUTER_SPAN_BLOCKS: u64 = hpm_rpc::DEFAULT_PUBLIC_LOG_CHUNK_BLOCKS;

/// Maximum number of Relay router `eth_getLogs` spans (or single-block fallback queries) fetched
/// concurrently in one wave.
const MAX_RELAY_REFUND_CONCURRENT_SPANS: usize = 8;

/// Whether per-tx sorted solver log indices must be maintained (required for ERC-20 windowing,
/// skipped for native ETH Relay fulfillments).
#[derive(Clone, Copy)]
enum RelayWindowIndexing {
    WithSortedIndices,
    NativeOnly,
}

/// Outcome of fetching one coalesced or single-block Relay router span.
enum RelaySpanOutcome {
    /// Span fetched cleanly and indexed strictly for `needed_txs`.
    Ready(RelaySpanIndex),
    /// Single-block span failed; fail-closed when candidate evaluation reaches it.
    Error(RpcError),
    /// Multi-block span (`from < to`) failed (e.g., `max_block_range` / `too many logs` /
    /// intervening dense block); fall back cleanly to concurrent single-block queries strictly for
    /// the candidate blocks inside this span.
    FallbackSingleBlocks,
}

/// Pre-filtered Relay source-refund transfer candidate preserving original log order.
#[derive(Clone, Copy)]
struct RelayRefundCandidate {
    block_hash: B256,
    block_number: u64,
    tx_hash: B256,
    log_idx: u64,
    refunded_amount: U256,
    span_idx: usize,
}

/// Output of pre-scanning initial source-refund logs for `BridgeProtocol::Relay`.
struct RelayRefundCandidateBatch {
    candidates: Vec<RelayRefundCandidate>,
    spans: Vec<(u64, u64)>,
    needed_txs: HashSet<(B256, B256, u64)>,
    trailing_decode_err: Option<BridgeError>,
}

/// Indexed Relay router `SolverCallExecuted` logs for one `(tx_hash, block_hash, block_number)`.
struct RelayTxSolverLogs {
    /// Sorted, deduplicated solver log indices in this transaction (populated for ERC-20 windowing).
    sorted_indices: Vec<u64>,
    /// `(solver_log_index, rpc_seq, log)` pairs belonging strictly to this
    /// `(tx_hash, block_hash, block_number)`.
    logs: Vec<(u64, usize, Log)>,
}

impl RelayTxSolverLogs {
    #[inline]
    fn closing_solver_logs_at(&self, rank: usize, closing_idx: u64) -> &[(u64, usize, Log)] {
        if self.logs.len() == self.sorted_indices.len()
            && let Some(entry) = self.logs.get(rank)
            && entry.0 == closing_idx
        {
            return std::slice::from_ref(entry);
        }
        let lo = self.logs.partition_point(|e| e.0 < closing_idx);
        let tail = self.logs.get(lo..).unwrap_or(&[]);
        let count = tail.partition_point(|e| e.0 == closing_idx);
        tail.get(..count).unwrap_or(&[])
    }

    fn refund_logs(&self, kind: AssetKind, transfer_idx: u64) -> &[(u64, usize, Log)] {
        // Only the first solver index at or after an ERC-20 transfer could
        // close its window. The matcher still checks both strict bounds.
        // Equal lengths prove uniqueness after deduplication. RPC order can
        // differ, so only use the indexed log when its rank agrees.
        if matches!(kind, AssetKind::Erc20(_)) && !self.sorted_indices.is_empty() {
            let rank = self
                .sorted_indices
                .partition_point(|&idx| idx < transfer_idx);
            if rank == self.sorted_indices.len() {
                return &[];
            }
            if self.logs.len() > 1
                && self.logs.len() == self.sorted_indices.len()
                && let Some(log) = self.logs.get(rank)
                && self.sorted_indices.get(rank) == Some(&log.0)
            {
                return std::slice::from_ref(log);
            }
        }
        &self.logs
    }
}

type RelaySpanIndex = BTreeMap<(B256, B256, u64), RelayTxSolverLogs>;
type RelaySpanWave = (
    [(usize, (u64, u64)); MAX_RELAY_REFUND_CONCURRENT_SPANS],
    usize,
);
type RelayBlockWave = ([u64; MAX_RELAY_REFUND_CONCURRENT_SPANS], usize);

fn store_span_outcome(
    span_results: &mut [Option<RelaySpanOutcome>],
    idx: usize,
    outcome: RelaySpanOutcome,
) {
    if let Some(slot) = span_results.get_mut(idx) {
        *slot = Some(outcome);
    }
}

fn eval_relay_refund_candidate(
    cand: &RelayRefundCandidate,
    req: &RefundVerificationRequest,
    request_id: B256,
    expected_v3_hash: B256,
    span_results: &mut [Option<RelaySpanOutcome>],
    fallback_blocks: &mut BTreeMap<u64, Result<RelaySpanIndex, RpcError>>,
) -> Result<bool, BridgeError> {
    match span_results.get(cand.span_idx).and_then(Option::as_ref) {
        Some(RelaySpanOutcome::Ready(by_tx)) => Ok(relay_span_matches_candidate(
            by_tx,
            cand,
            req.src_asset,
            req.refund_recipient,
            request_id,
            expected_v3_hash,
        )),
        Some(RelaySpanOutcome::Error(_)) => {
            if let Some(Some(RelaySpanOutcome::Error(err))) =
                span_results.get_mut(cand.span_idx).map(Option::take)
            {
                return Err(BridgeError::Rpc(err));
            }
            Ok(false)
        }
        Some(RelaySpanOutcome::FallbackSingleBlocks) => {
            match fallback_blocks.get(&cand.block_number) {
                Some(Ok(by_tx)) => Ok(relay_span_matches_candidate(
                    by_tx,
                    cand,
                    req.src_asset,
                    req.refund_recipient,
                    request_id,
                    expected_v3_hash,
                )),
                Some(Err(_)) => {
                    if let Some(Err(err)) = fallback_blocks.remove(&cand.block_number) {
                        return Err(BridgeError::Rpc(err));
                    }
                    Ok(false)
                }
                None => Ok(false),
            }
        }
        None => Ok(false),
    }
}

fn relay_span_matches_candidate(
    by_tx: &RelaySpanIndex,
    cand: &RelayRefundCandidate,
    asset: AssetId,
    recipient: Address,
    request_id: B256,
    expected_v3_hash: B256,
) -> bool {
    by_tx
        .get(&(cand.tx_hash, cand.block_hash, cand.block_number))
        .is_some_and(|tx_logs| {
            relay_tx_matches_strict_fulfillment_prehashed(
                tx_logs,
                cand.log_idx,
                asset,
                recipient,
                cand.refunded_amount,
                request_id,
                expected_v3_hash,
            )
        })
}

fn collect_relay_refund_candidates(
    req: &RefundVerificationRequest,
    logs: &[Log],
) -> RelayRefundCandidateBatch {
    let mut candidates: Vec<RelayRefundCandidate> = Vec::new();
    let mut candidate_blocks: BTreeSet<u64> = BTreeSet::new();
    let mut needed_txs: HashSet<(B256, B256, u64)> = HashSet::new();
    let mut trailing_decode_err: Option<BridgeError> = None;

    for log in logs {
        if log.removed {
            continue;
        }
        let Some((block_hash, block_number, tx_hash, log_idx)) = extract_log_meta(log) else {
            continue;
        };
        let refunded_amount = match decode_source_refund_amount(req, log) {
            Ok(Some(amount)) => amount,
            Ok(None) => continue,
            Err(err) => {
                trailing_decode_err = Some(err);
                break;
            }
        };
        if refunded_amount < req.min_refund_amount || block_hash.is_zero() || tx_hash.is_zero() {
            continue;
        }
        let _ = candidate_blocks.insert(block_number);
        let _ = needed_txs.insert((tx_hash, block_hash, block_number));
        candidates.push(RelayRefundCandidate {
            block_hash,
            block_number,
            tx_hash,
            log_idx,
            refunded_amount,
            span_idx: 0,
        });
    }

    let spans = coalesce_relay_candidate_spans(&candidate_blocks);
    for cand in &mut candidates {
        cand.span_idx = spans.partition_point(|&(_, end)| end < cand.block_number);
    }

    RelayRefundCandidateBatch {
        candidates,
        spans,
        needed_txs,
        trailing_decode_err,
    }
}

fn collect_next_span_wave(
    remaining_candidates: &[RelayRefundCandidate],
    spans: &[(u64, u64)],
    span_results: &[Option<RelaySpanOutcome>],
) -> RelaySpanWave {
    let mut wave = [(0usize, (0u64, 0u64)); MAX_RELAY_REFUND_CONCURRENT_SPANS];
    let mut wave_len = 0usize;
    for next_cand in remaining_candidates {
        let sidx = next_cand.span_idx;
        if span_results.get(sidx).is_some_and(Option::is_none)
            && !wave
                .get(..wave_len)
                .unwrap_or(&[])
                .iter()
                .any(|&(existing, _)| existing == sidx)
            && let Some(&span) = spans.get(sidx)
            && let Some(slot) = wave.get_mut(wave_len)
        {
            *slot = (sidx, span);
            wave_len = wave_len.saturating_add(1);
            if wave_len == MAX_RELAY_REFUND_CONCURRENT_SPANS {
                break;
            }
        }
    }
    (wave, wave_len)
}

fn collect_next_fallback_block_wave(
    remaining_candidates: &[RelayRefundCandidate],
    failing_span_idx: usize,
    fallback_blocks: &BTreeMap<u64, Result<RelaySpanIndex, RpcError>>,
) -> RelayBlockWave {
    let mut wave = [0u64; MAX_RELAY_REFUND_CONCURRENT_SPANS];
    let mut wave_len = 0usize;
    for next_cand in remaining_candidates {
        if next_cand.span_idx != failing_span_idx {
            continue;
        }
        let blk = next_cand.block_number;
        if !fallback_blocks.contains_key(&blk)
            && !wave.get(..wave_len).unwrap_or(&[]).contains(&blk)
            && let Some(slot) = wave.get_mut(wave_len)
        {
            *slot = blk;
            wave_len = wave_len.saturating_add(1);
            if wave_len == MAX_RELAY_REFUND_CONCURRENT_SPANS {
                break;
            }
        }
    }
    (wave, wave_len)
}

fn coalesce_relay_candidate_spans(candidate_blocks: &BTreeSet<u64>) -> Vec<(u64, u64)> {
    let mut spans: Vec<(u64, u64)> = Vec::new();
    if candidate_blocks.len() <= 2 {
        for &blk in candidate_blocks {
            spans.push((blk, blk));
        }
    } else {
        for &blk in candidate_blocks {
            if let Some((start, end)) = spans.last_mut()
                && blk.saturating_sub(*end) <= MAX_RELAY_REFUND_COALESCE_BLOCK_GAP
                && blk.saturating_sub(*start) < MAX_RELAY_REFUND_ROUTER_SPAN_BLOCKS
            {
                *end = blk;
            } else {
                spans.push((blk, blk));
            }
        }
    }
    spans
}

#[derive(Clone, Copy)]
enum RelayTxIndexOrder {
    Sorted,
    NeedsSort,
}

fn flush_relay_tx_logs(
    by_tx: &mut RelaySpanIndex,
    key: (B256, B256, u64),
    mut entry: RelayTxSolverLogs,
    order: RelayTxIndexOrder,
    indexing: RelayWindowIndexing,
) {
    if matches!(indexing, RelayWindowIndexing::WithSortedIndices)
        && matches!(order, RelayTxIndexOrder::NeedsSort)
    {
        entry.sorted_indices.sort_unstable();
        entry.sorted_indices.dedup();
        entry
            .logs
            .sort_unstable_by_key(|&(idx, rpc_seq, _)| (idx, rpc_seq));
    }
    let _ = by_tx.insert(key, entry);
}

fn index_relay_router_span_logs(
    router_logs: Vec<Log>,
    router: Address,
    block_range: (u64, u64),
    needed_txs: &HashSet<(B256, B256, u64)>,
    indexing: RelayWindowIndexing,
) -> RelaySpanIndex {
    let mut by_tx: RelaySpanIndex = BTreeMap::new();
    if needed_txs.is_empty() {
        return by_tx;
    }
    let track_indices = matches!(indexing, RelayWindowIndexing::WithSortedIndices);
    let single_needed = (needed_txs.len() == 1)
        .then(|| needed_txs.iter().next().copied())
        .flatten();
    let mut cur: Option<((B256, B256, u64), RelayTxSolverLogs, RelayTxIndexOrder)> = None;
    let mut last_miss: Option<(B256, B256, u64)> = None;

    for (rpc_seq, log) in router_logs.into_iter().enumerate() {
        if log.removed || log.address() != router {
            continue;
        }
        let Some((blk_hash, blk_num, tx_hash, solver_idx)) = extract_log_meta(&log) else {
            continue;
        };
        if blk_num < block_range.0 || blk_num > block_range.1 {
            continue;
        }
        let key = (tx_hash, blk_hash, blk_num);

        if let Some((cur_key, ref mut cur_entry, ref mut cur_order)) = cur
            && cur_key == key
        {
            if track_indices {
                if cur_entry
                    .sorted_indices
                    .last()
                    .is_some_and(|&prev| solver_idx <= prev)
                {
                    *cur_order = RelayTxIndexOrder::NeedsSort;
                }
                cur_entry.sorted_indices.push(solver_idx);
            }
            cur_entry.logs.push((solver_idx, rpc_seq, log));
            continue;
        }

        if let Some(target) = single_needed {
            if key != target {
                continue;
            }
        } else {
            if last_miss == Some(key) {
                continue;
            }
            if !needed_txs.contains(&key) {
                last_miss = Some(key);
                continue;
            }
        }

        if let Some((prev_key, prev_entry, prev_order)) = cur.take() {
            flush_relay_tx_logs(&mut by_tx, prev_key, prev_entry, prev_order, indexing);
        }

        let (mut next_entry, next_order) = by_tx.remove(&key).map_or_else(
            || {
                (
                    RelayTxSolverLogs {
                        sorted_indices: Vec::new(),
                        logs: Vec::new(),
                    },
                    RelayTxIndexOrder::Sorted,
                )
            },
            |existing| (existing, RelayTxIndexOrder::NeedsSort),
        );
        if track_indices {
            next_entry.sorted_indices.push(solver_idx);
        }
        next_entry.logs.push((solver_idx, rpc_seq, log));
        cur = Some((key, next_entry, next_order));
    }

    if let Some((prev_key, prev_entry, prev_order)) = cur {
        flush_relay_tx_logs(&mut by_tx, prev_key, prev_entry, prev_order, indexing);
    }
    by_tx
}

#[cfg(test)]
fn relay_tx_matches_strict_fulfillment(
    tx_logs: &RelayTxSolverLogs,
    transfer_log_index: u64,
    asset: AssetId,
    recipient: Address,
    amount: U256,
    request_id: B256,
) -> bool {
    let expected_v3_hash = if matches!(asset.kind, AssetKind::Native) {
        alloy_primitives::keccak256(request_id.as_slice())
    } else {
        B256::ZERO
    };
    relay_tx_matches_strict_fulfillment_prehashed(
        tx_logs,
        transfer_log_index,
        asset,
        recipient,
        amount,
        request_id,
        expected_v3_hash,
    )
}

fn relay_tx_matches_strict_fulfillment_prehashed(
    tx_logs: &RelayTxSolverLogs,
    transfer_log_index: u64,
    asset: AssetId,
    recipient: Address,
    amount: U256,
    request_id: B256,
    expected_v3_hash: B256,
) -> bool {
    let [v2_sig, v3_sig] = relay_solver_call_executed_topics();
    tx_logs
        .refund_logs(asset.kind, transfer_log_index)
        .iter()
        .any(|(solver_idx, _, l)| match asset.kind {
            AssetKind::Native => match_relay_native_solver_call_prehashed(
                l.topics(),
                l.data().data.as_ref(),
                recipient,
                request_id,
                expected_v3_hash,
            )
            .is_some_and(|amt| amt == amount),
            AssetKind::Erc20(token) => {
                let prev_idx = previous_solver_log_index(&tx_logs.sorted_indices, *solver_idx);
                let in_window = prev_idx.is_none_or(|p| transfer_log_index > p)
                    && transfer_log_index < *solver_idx;
                if !in_window {
                    return false;
                }
                let topics = l.topics();
                let Some(first_topic) = topics.first() else {
                    return false;
                };
                let data = l.data().data.as_ref();
                if *first_topic == v2_sig {
                    decode_relay_erc20_solver_call_v2(topics, data).is_some_and(|ev| {
                        ev.token == token
                            && ev.recipient == recipient
                            && ev.amount == amount
                            && ev.request_id == request_id
                    })
                } else if *first_topic == v3_sig {
                    verify_relay_erc20_solver_call_v3(
                        topics, data, token, recipient, amount, request_id,
                    )
                } else {
                    false
                }
            }
        })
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

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use alloy_primitives::{Address, B256, Bytes as AlloyBytes, U256, address};
    use alloy_sol_types::{SolCall, SolEvent};
    use hpm_domain::{AssetId, Chain};
    use hpm_rpc::{ErpcClient, ErpcConfig, ErpcEndpointPolicy, PathValidationMode};
    use serde_json::{Value, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::{Barrier, Mutex as AsyncMutex};
    use url::Url;

    use super::{
        ArrivalCheckOutcome, ArrivalProtocolProbe, ArrivalScanWindow, ArrivalVerificationRequest,
        ArrivalVerifier, ConfirmationPolicy, MAX_RELAY_REFUND_COALESCE_BLOCK_GAP,
        MAX_RELAY_REFUND_ROUTER_SPAN_BLOCKS, RefundCheckOutcome, RefundVerificationRequest,
        coalesce_relay_candidate_spans,
    };
    use crate::adapters::{BridgeProtocol, hyperlane_domain};
    use crate::error::BridgeError;

    mod ev_sol {
        alloy_sol_types::sol! {
            event Transfer(address indexed from, address indexed to, uint256 value);
            function transfer(address to, uint256 amount) external returns (bool);
            event SolverCallExecuted(address to, bytes data, uint256 amount);
            event SolverNativeTransfer(address to, uint256 amount);
            event RelayERC20(
                address indexed token,
                address indexed from,
                address indexed to,
                uint256 amount,
                uint256 source
            );
            event ProcessId(bytes32 indexed messageId);
            event ReceivedTransferRemote(
                uint32 indexed origin,
                bytes32 indexed recipient,
                uint256 amount
            );
            event RelayedMessage(bytes32 indexed msgHash);
            event ERC20BridgeFinalized(
                address indexed localToken,
                address indexed remoteToken,
                address indexed from,
                address to,
                uint256 amount,
                bytes extraData
            );
            event Settled(
                bytes32 indexed _intentId,
                address _account,
                address _asset,
                uint256 _amount
            );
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
            event ClaimedRelayerRefund(
                bytes32 indexed l2TokenAddress,
                bytes32 indexed refundAddress,
                uint256 amount,
                address indexed caller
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
            event SolverCallExecutedV3(address to, bytes32 dataHash, uint256 amount);
        }
    }

    mod l2_l2_ev_sol {
        alloy_sol_types::sol! {
            event RelayedMessage(
                uint256 indexed source,
                uint256 indexed nonce,
                bytes32 indexed messageHash,
                bytes32 returnDataHash
            );
        }
    }

    struct StoredLog {
        block_number: u64,
        address: Address,
        topics: Vec<B256>,
        json: Value,
    }

    struct MockRpcState {
        finalized_block: u64,
        balance_return: U256,
        logs: Vec<StoredLog>,
        get_logs_calls: Vec<(String, u64, u64)>,
        fail_get_logs: bool,
        fail_anchor_header: bool,
        barrier_on_refund: Option<Arc<Barrier>>,
        in_flight: Arc<AtomicUsize>,
        max_in_flight: Arc<AtomicUsize>,
        reject_multi_block_logs_for: Option<(String, &'static str)>,
        fail_single_block_logs_at: Option<(String, u64)>,
        single_block_logs_barrier: Option<(String, Arc<Barrier>)>,
        single_block_in_flight: Arc<AtomicUsize>,
        max_single_block_in_flight: Arc<AtomicUsize>,
    }

    impl MockRpcState {
        fn new(finalized_block: u64, balance_return: U256) -> Self {
            Self {
                finalized_block,
                balance_return,
                logs: Vec::new(),
                get_logs_calls: Vec::new(),
                fail_get_logs: false,
                fail_anchor_header: false,
                barrier_on_refund: None,
                in_flight: Arc::new(AtomicUsize::new(0)),
                max_in_flight: Arc::new(AtomicUsize::new(0)),
                reject_multi_block_logs_for: None,
                fail_single_block_logs_at: None,
                single_block_logs_barrier: None,
                single_block_in_flight: Arc::new(AtomicUsize::new(0)),
                max_single_block_in_flight: Arc::new(AtomicUsize::new(0)),
            }
        }
    }

    fn det_hash(salt: u8, n: u64) -> B256 {
        let mut bytes = [0u8; 32];
        bytes[0] = salt;
        bytes[24..32].copy_from_slice(&n.to_be_bytes());
        B256::from(bytes)
    }

    fn parse_hex_u64(v: Option<&Value>) -> Option<u64> {
        let s = v?.as_str()?;
        let hex_part = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))?;
        u64::from_str_radix(hex_part, 16).ok()
    }

    fn make_block_json(num: u64, salt: u8) -> Value {
        let hash = det_hash(salt, num);
        let parent = det_hash(salt, num.saturating_sub(1));
        json!({
            "number": format!("{num:#x}"),
            "hash": format!("{hash:#x}"),
            "parentHash": format!("{parent:#x}"),
            "nonce": "0x0000000000000000",
            "sha3Uncles": "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347",
            "logsBloom": format!("0x{}", "00".repeat(256)),
            "transactionsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
            "stateRoot": format!("{:#x}", det_hash(0xaa, num)),
            "receiptsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
            "miner": "0x4200000000000000000000000000000000000011",
            "mixHash": format!("{:#x}", det_hash(0xbb, num)),
            "difficulty": "0x0",
            "extraData": "0x",
            "gasLimit": "0x1c9c380",
            "gasUsed": "0x5208",
            "timestamp": format!("{:#x}", 1_750_000_000u64.saturating_add(num.saturating_mul(2))),
            "baseFeePerGas": "0x3b9aca00",
            "excessBlobGas": "0x0",
            "transactions": [],
            "uncles": []
        })
    }

    const TEST_USDC: Address = address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    const TEST_RELAY_ROUTER: Address = address!("0xf70da97812CB96acDF810712Aa562db8dfA3dbEF");
    const TEST_RECIPIENT: Address = address!("0x1111111111111111111111111111111111111111");
    const TEST_SENDER: Address = address!("0x2222222222222222222222222222222222222222");

    #[derive(Clone, Copy)]
    struct LogLoc {
        blk_salt: u8,
        blk_num: u64,
        tx_hash: B256,
        log_idx: u64,
    }

    fn ensure_eq<T: PartialEq + core::fmt::Debug>(
        actual: &T,
        expected: &T,
        msg: &str,
    ) -> Result<(), String> {
        if actual == expected {
            Ok(())
        } else {
            Err(format!("{msg}: actual={actual:?}, expected={expected:?}"))
        }
    }

    fn push_raw_log(
        state: &mut MockRpcState,
        addr: Address,
        log_data: &alloy_primitives::LogData,
        loc: LogLoc,
    ) {
        let blk_hash = det_hash(loc.blk_salt, loc.blk_num);
        let topics = log_data.topics();
        let topics_json: Vec<String> = topics.iter().map(|t| format!("{t:#x}")).collect();
        let entry = json!({
            "address": format!("{addr:#x}"),
            "topics": topics_json,
            "data": format!("0x{}", hex::encode(log_data.data.as_ref())),
            "blockHash": format!("{blk_hash:#x}"),
            "blockNumber": format!("{:#x}", loc.blk_num),
            "transactionHash": format!("{:#x}", loc.tx_hash),
            "transactionIndex": "0x0",
            "logIndex": format!("{:#x}", loc.log_idx),
            "removed": false
        });
        state.logs.push(StoredLog {
            block_number: loc.blk_num,
            address: addr,
            topics: topics.to_vec(),
            json: entry,
        });
    }

    fn log_matches_filter(log: &StoredLog, filter: &Value) -> bool {
        let from_b = parse_hex_u64(filter.get("fromBlock")).unwrap_or(0);
        let to_b = parse_hex_u64(filter.get("toBlock")).unwrap_or(u64::MAX);
        if log.block_number < from_b || log.block_number > to_b {
            return false;
        }
        let log_addr = format!("{:#x}", log.address).to_ascii_lowercase();
        match filter.get("address") {
            Some(Value::String(s)) if !s.eq_ignore_ascii_case(&log_addr) => return false,
            Some(Value::Array(arr))
                if !arr.is_empty()
                    && !arr.iter().any(|v| {
                        v.as_str()
                            .is_some_and(|s| s.eq_ignore_ascii_case(&log_addr))
                    }) =>
            {
                return false;
            }
            _ => {}
        }
        if let Some(tf) = filter.get("topics").and_then(Value::as_array) {
            for (idx, slot) in tf.iter().enumerate() {
                if slot.is_null() {
                    continue;
                }
                let Some(actual) = log.topics.get(idx) else {
                    return false;
                };
                let actual_s = format!("{actual:#x}");
                let matched = match slot {
                    Value::String(s) => s.eq_ignore_ascii_case(&actual_s),
                    Value::Array(arr) => arr.iter().any(|v| {
                        v.as_str()
                            .is_some_and(|s| s.eq_ignore_ascii_case(&actual_s))
                    }),
                    _ => true,
                };
                if !matched {
                    return false;
                }
            }
        }
        true
    }

    async fn read_http_body(sock: &mut tokio::net::TcpStream) -> Option<Vec<u8>> {
        let mut buf = vec![0u8; 32 * 1024];
        let mut total = 0usize;
        let header_end = loop {
            if total == buf.len() {
                buf.resize(buf.len().saturating_mul(2), 0);
            }
            let slice = buf.get_mut(total..)?;
            let n = sock.read(slice).await.ok()?;
            if n == 0 {
                return None;
            }
            total = total.saturating_add(n);
            if let Some(pos) = buf.get(..total)?.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos.saturating_add(4);
            }
        };
        let hdr_str = String::from_utf8_lossy(buf.get(..header_end)?);
        let content_len: usize = hdr_str
            .lines()
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                k.eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse().ok())
                    .flatten()
            })
            .unwrap_or(0);
        let need = header_end.saturating_add(content_len);
        while total < need {
            if total == buf.len() {
                buf.resize(need.max(buf.len().saturating_mul(2)), 0);
            }
            let slice = buf.get_mut(total..)?;
            let n = sock.read(slice).await.ok()?;
            if n == 0 {
                return None;
            }
            total = total.saturating_add(n);
        }
        Some(buf.get(header_end..need)?.to_vec())
    }

    async fn handle_mock_rpc_request(
        state: &Arc<AsyncMutex<MockRpcState>>,
        req: &Value,
        blk_salt: u8,
    ) -> Value {
        let id = req.get("id").cloned().unwrap_or_else(|| json!(1));
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        let params = req.get("params").and_then(Value::as_array);

        let (barrier, in_flight, max_in_flight, single_blk_barrier, sb_in_flight, max_sb_in_flight) = {
            let g = state.lock().await;
            (
                g.barrier_on_refund.as_ref().map(Arc::clone),
                Arc::clone(&g.in_flight),
                Arc::clone(&g.max_in_flight),
                g.single_block_logs_barrier
                    .as_ref()
                    .map(|(a, b)| (a.clone(), Arc::clone(b))),
                Arc::clone(&g.single_block_in_flight),
                Arc::clone(&g.max_single_block_in_flight),
            )
        };
        let is_refund_pair = method == "eth_getLogs"
            || (method == "eth_getBlockByNumber"
                && params
                    .and_then(|p| p.first())
                    .and_then(Value::as_str)
                    .is_some_and(|tag| tag == "finalized" || tag == "safe"));
        if is_refund_pair && let Some(b) = barrier {
            let active = in_flight.fetch_add(1, Ordering::SeqCst).saturating_add(1);
            let _ = max_in_flight.fetch_max(active, Ordering::SeqCst);
            let _ = b.wait().await;
            let _ = in_flight.fetch_sub(1, Ordering::SeqCst);
        }
        if method == "eth_getLogs"
            && let Some((target_addr, b)) = single_blk_barrier
            && let Some(filter) = params.and_then(|p| p.first())
        {
            let from_b = parse_hex_u64(filter.get("fromBlock")).unwrap_or(0);
            let to_b = parse_hex_u64(filter.get("toBlock")).unwrap_or(u64::MAX);
            let req_addr = extract_filter_addr(filter);
            if from_b == to_b && req_addr == target_addr {
                let active = sb_in_flight
                    .fetch_add(1, Ordering::SeqCst)
                    .saturating_add(1);
                let _ = max_sb_in_flight.fetch_max(active, Ordering::SeqCst);
                let _ = b.wait().await;
                let _ = sb_in_flight.fetch_sub(1, Ordering::SeqCst);
            }
        }

        let mut g = state.lock().await;
        match method {
            "eth_getBlockByNumber" => {
                let tag = params
                    .and_then(|p| p.first())
                    .and_then(Value::as_str)
                    .unwrap_or("finalized");
                if (tag == "finalized" || tag == "safe") && g.fail_anchor_header {
                    return json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": {"code": -32000, "message": "injected anchor header error"}
                    });
                }
                let num = match tag {
                    "finalized" | "safe" | "latest" => g.finalized_block,
                    other => u64::from_str_radix(other.trim_start_matches("0x"), 16)
                        .unwrap_or(g.finalized_block),
                };
                json!({"jsonrpc": "2.0", "id": id, "result": make_block_json(num, blk_salt)})
            }
            "eth_getBlockByHash" => {
                let hash_hex = params
                    .and_then(|p| p.first())
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim_start_matches("0x");
                let num = hash_hex
                    .get(hash_hex.len().saturating_sub(16)..)
                    .and_then(|tail| u64::from_str_radix(tail, 16).ok())
                    .unwrap_or(g.finalized_block);
                json!({"jsonrpc": "2.0", "id": id, "result": make_block_json(num, blk_salt)})
            }
            "eth_call" => {
                let data = params
                    .and_then(|p| p.first())
                    .and_then(|tx| tx.get("input").or_else(|| tx.get("data")))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let hex_word = if data.starts_with("0x70a08231") {
                    format!("0x{:064x}", g.balance_return)
                } else {
                    format!("0x{:064x}", 1u64)
                };
                json!({"jsonrpc": "2.0", "id": id, "result": hex_word})
            }
            "eth_getLogs" => handle_mock_get_logs(&mut g, &id, params),
            _ => json!({"jsonrpc": "2.0", "id": id, "result": Value::Null}),
        }
    }

    fn extract_filter_addr(filter: &Value) -> String {
        match filter.get("address") {
            Some(Value::String(s)) => s.to_ascii_lowercase(),
            Some(Value::Array(arr)) => arr
                .first()
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase(),
            _ => String::new(),
        }
    }

    fn handle_mock_get_logs(
        g: &mut MockRpcState,
        id: &Value,
        params: Option<&Vec<Value>>,
    ) -> Value {
        if g.fail_get_logs {
            return json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {"code": -32000, "message": "injected eth_getLogs error"}
            });
        }
        let filter = params
            .and_then(|p| p.first())
            .cloned()
            .unwrap_or(Value::Null);
        let from_b = parse_hex_u64(filter.get("fromBlock")).unwrap_or(0);
        let to_b = parse_hex_u64(filter.get("toBlock")).unwrap_or(u64::MAX);
        let addr_str = extract_filter_addr(&filter);
        g.get_logs_calls.push((addr_str.clone(), from_b, to_b));
        if from_b < to_b
            && let Some((ref target_addr, msg)) = g.reject_multi_block_logs_for
            && addr_str == *target_addr
        {
            return json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {"code": -32000, "message": msg}
            });
        }
        if from_b == to_b
            && let Some((ref target_addr, fail_blk)) = g.fail_single_block_logs_at
            && addr_str == *target_addr
            && from_b == fail_blk
        {
            return json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {"code": -32000, "message": "injected single-block eth_getLogs error"}
            });
        }
        let matched: Vec<Value> = g
            .logs
            .iter()
            .filter(|l| log_matches_filter(l, &filter))
            .map(|l| l.json.clone())
            .collect();
        json!({"jsonrpc": "2.0", "id": id, "result": Value::Array(matched)})
    }

    async fn spawn_mock_rpc(
        state: Arc<AsyncMutex<MockRpcState>>,
        blk_salt: u8,
    ) -> Result<(Url, tokio::task::JoinHandle<()>), String> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("bind failed: {e}"))?;
        let addr = listener
            .local_addr()
            .map_err(|e| format!("local_addr failed: {e}"))?;
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let _ = sock.set_nodelay(true);
                let state = Arc::clone(&state);
                tokio::spawn(async move {
                    while let Some(body) = read_http_body(&mut sock).await {
                        let req = serde_json::from_slice::<Value>(&body).unwrap_or(Value::Null);
                        let resp_val = match req {
                            Value::Array(items) => {
                                let mut out = Vec::with_capacity(items.len());
                                for item in &items {
                                    out.push(handle_mock_rpc_request(&state, item, blk_salt).await);
                                }
                                Value::Array(out)
                            }
                            other => handle_mock_rpc_request(&state, &other, blk_salt).await,
                        };
                        let resp_body = serde_json::to_vec(&resp_val).unwrap_or_default();
                        let resp_hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                            resp_body.len()
                        );
                        let mut resp =
                            Vec::with_capacity(resp_hdr.len().saturating_add(resp_body.len()));
                        resp.extend_from_slice(resp_hdr.as_bytes());
                        resp.extend_from_slice(&resp_body);
                        if sock.write_all(&resp).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        let url = Url::parse(&format!("http://{addr}")).map_err(|e| format!("url parse: {e}"))?;
        Ok((url, handle))
    }

    fn build_test_erpc(chain: Chain, url: Url) -> Result<ErpcClient, String> {
        let mut endpoints = BTreeMap::new();
        let _ = endpoints.insert(chain, url);
        let cfg = ErpcConfig::from_endpoints(
            endpoints,
            ErpcEndpointPolicy::LoopbackOrClusterInternal,
            PathValidationMode::AllowLocalForkPath,
        )
        .map_err(|e| format!("erpc config: {e}"))?;
        ErpcClient::new(cfg).map_err(|e| format!("erpc client: {e}"))
    }

    fn make_relay_solver_log(
        usdc: Address,
        recipient: Address,
        amount: U256,
        request_id: B256,
    ) -> alloy_primitives::LogData {
        let mut payload = ev_sol::transferCall {
            to: recipient,
            amount,
        }
        .abi_encode();
        payload.extend_from_slice(request_id.as_slice());
        ev_sol::SolverCallExecuted {
            to: usdc,
            data: AlloyBytes::from(payload),
            amount: U256::ZERO,
        }
        .encode_log_data()
    }

    fn seed_relay_transfer_and_solver(
        state: &mut MockRpcState,
        usdc: Address,
        dst_router: Address,
        recipient: Address,
        delivered: U256,
        req_id: B256,
        loc: LogLoc,
    ) {
        let xfer = ev_sol::Transfer {
            from: dst_router,
            to: recipient,
            value: delivered,
        }
        .encode_log_data();
        push_raw_log(state, usdc, &xfer, loc);
        let solver = make_relay_solver_log(usdc, recipient, delivered, req_id);
        push_raw_log(
            state,
            dst_router,
            &solver,
            LogLoc {
                log_idx: loc.log_idx.saturating_add(1),
                ..loc
            },
        );
    }

    fn make_relay_req(delivered: U256, request_id: B256) -> ArrivalVerificationRequest {
        ArrivalVerificationRequest {
            src_chain: Chain::EthereumMainnet,
            dst_chain: Chain::Base,
            dst_asset: AssetId::erc20(Chain::Base, TEST_USDC),
            recipient: TEST_RECIPIENT,
            min_amount_out: delivered,
            probe: ArrivalProtocolProbe::Relay {
                dst_router: TEST_RELAY_ROUTER,
                request_id,
            },
        }
    }

    #[tokio::test]
    async fn relay_erc20_coalesced_span_filters_intervening_non_candidate_blocks()
    -> Result<(), String> {
        let delivered = U256::from(2_500_000u64);
        let target_req_id = det_hash(0x41, 999);
        let base_blk = 25_000_000u64;
        let salt = 0x11u8;

        let state = Arc::new(AsyncMutex::new(MockRpcState::new(
            base_blk.saturating_add(20_000),
            delivered,
        )));
        {
            let mut g = state.lock().await;
            let cand_offsets = [2u64, 6, 10, 14, 18];
            for (idx, off) in cand_offsets.iter().copied().enumerate() {
                let blk = base_blk.saturating_add(off);
                let tx = det_hash(0x21, off);
                let loc = LogLoc {
                    blk_salt: salt,
                    blk_num: blk,
                    tx_hash: tx,
                    log_idx: 1,
                };
                let earlier = make_relay_solver_log(
                    TEST_USDC,
                    TEST_RECIPIENT,
                    delivered,
                    det_hash(0x22, off),
                );
                push_raw_log(&mut g, TEST_RELAY_ROUTER, &earlier, loc);
                let req_here = if idx.saturating_add(1) == cand_offsets.len() {
                    target_req_id
                } else {
                    det_hash(0x23, off)
                };
                seed_relay_transfer_and_solver(
                    &mut g,
                    TEST_USDC,
                    TEST_RELAY_ROUTER,
                    TEST_RECIPIENT,
                    delivered,
                    req_here,
                    LogLoc { log_idx: 2, ..loc },
                );
            }
            // Intervening NON-candidate block carrying spoofed SolverCallExecuted for target_req_id.
            let decoy = make_relay_solver_log(TEST_USDC, TEST_RECIPIENT, delivered, target_req_id);
            push_raw_log(
                &mut g,
                TEST_RELAY_ROUTER,
                &decoy,
                LogLoc {
                    blk_salt: salt,
                    blk_num: base_blk.saturating_add(4),
                    tx_hash: det_hash(0x29, 4),
                    log_idx: 3,
                },
            );
        }

        let (url, srv) = spawn_mock_rpc(Arc::clone(&state), salt).await?;
        let erpc = build_test_erpc(Chain::Base, url)?;
        let verifier = ArrivalVerifier::new(&erpc);
        let req = make_relay_req(delivered, target_req_id);
        let window = ArrivalScanWindow {
            from_block: base_blk,
            to_block: base_blk.saturating_add(20),
            policy: ConfirmationPolicy::Finalized,
        };
        let outcome = verifier
            .verify_arrival(&req, &window)
            .await
            .map_err(|e| format!("verify_arrival coalesced failed: {e}"))?;
        let ArrivalCheckOutcome::Finalized(arrival) = outcome else {
            return Err(format!("expected Finalized, got {outcome:?}"));
        };
        ensure_eq(
            &arrival.dst_block_number(),
            &base_blk.saturating_add(18),
            "coalesced Relay scan must ignore intervening non-candidate decoy block",
        )?;
        ensure_eq(&arrival.delivered_amount(), &delivered, "delivered amount")?;
        {
            let g = state.lock().await;
            ensure_eq(
                &g.get_logs_calls.len(),
                &2,
                "5 candidate blocks must coalesce into 1 token + 1 router eth_getLogs",
            )?;
            let router_call = g
                .get_logs_calls
                .get(1)
                .ok_or_else(|| "missing router call".to_owned())?;
            ensure_eq(
                &(router_call.1, router_call.2),
                &(base_blk.saturating_add(2), base_blk.saturating_add(18)),
                "coalesced router span bounds",
            )?;
        }
        srv.abort();
        Ok(())
    }

    #[tokio::test]
    async fn relay_erc20_preserves_small_single_block_scans() -> Result<(), String> {
        let delivered = U256::from(2_500_000u64);
        let target_req_id = det_hash(0x42, 777);
        let base_blk = 26_000_000u64;
        let salt = 0x12u8;

        let state = Arc::new(AsyncMutex::new(MockRpcState::new(
            base_blk.saturating_add(20_000),
            delivered,
        )));
        {
            let mut g = state.lock().await;
            for (off, req_here) in [(3u64, det_hash(0x31, 3)), (7u64, target_req_id)] {
                seed_relay_transfer_and_solver(
                    &mut g,
                    TEST_USDC,
                    TEST_RELAY_ROUTER,
                    TEST_RECIPIENT,
                    delivered,
                    req_here,
                    LogLoc {
                        blk_salt: salt,
                        blk_num: base_blk.saturating_add(off),
                        tx_hash: det_hash(0x32, off),
                        log_idx: 1,
                    },
                );
            }
        }
        let (url, srv) = spawn_mock_rpc(Arc::clone(&state), salt).await?;
        let erpc = build_test_erpc(Chain::Base, url)?;
        let verifier = ArrivalVerifier::new(&erpc);
        let req = make_relay_req(delivered, target_req_id);
        let window = ArrivalScanWindow {
            from_block: base_blk,
            to_block: base_blk.saturating_add(20),
            policy: ConfirmationPolicy::Finalized,
        };
        let ArrivalCheckOutcome::Finalized(arr) = verifier
            .verify_arrival(&req, &window)
            .await
            .map_err(|e| format!("small relay failed: {e}"))?
        else {
            return Err("expected Finalized for 2-candidate scan".to_owned());
        };
        ensure_eq(
            &arr.dst_block_number(),
            &base_blk.saturating_add(7),
            "2-cand hit",
        )?;
        let router_addr = format!("{TEST_RELAY_ROUTER:#x}").to_ascii_lowercase();
        {
            let g = state.lock().await;
            let calls: Vec<(u64, u64)> = g
                .get_logs_calls
                .iter()
                .filter(|(a, _, _)| *a == router_addr)
                .map(|(_, lo, hi)| (*lo, *hi))
                .collect();
            ensure_eq(
                &calls,
                &vec![
                    (base_blk.saturating_add(3), base_blk.saturating_add(3)),
                    (base_blk.saturating_add(7), base_blk.saturating_add(7)),
                ],
                "<=2 candidate blocks must preserve exact single-block router scans",
            )?;
        }
        srv.abort();
        Ok(())
    }

    #[tokio::test]
    async fn relay_erc20_splits_coalesced_spans_beyond_10_000_blocks() -> Result<(), String> {
        let delivered = U256::from(2_500_000u64);
        let target_req_id = det_hash(0x43, 888);
        let base_blk = 27_000_000u64;
        let salt = 0x13u8;

        let state = Arc::new(AsyncMutex::new(MockRpcState::new(
            base_blk.saturating_add(20_000),
            delivered,
        )));
        {
            let mut g = state.lock().await;
            for (off, req_here) in [
                (1u64, det_hash(0x33, 1)),
                (2u64, det_hash(0x33, 2)),
                (12_005u64, target_req_id),
            ] {
                seed_relay_transfer_and_solver(
                    &mut g,
                    TEST_USDC,
                    TEST_RELAY_ROUTER,
                    TEST_RECIPIENT,
                    delivered,
                    req_here,
                    LogLoc {
                        blk_salt: salt,
                        blk_num: base_blk.saturating_add(off),
                        tx_hash: det_hash(0x34, off),
                        log_idx: 1,
                    },
                );
            }
        }
        let (url, srv) = spawn_mock_rpc(Arc::clone(&state), salt).await?;
        let erpc = build_test_erpc(Chain::Base, url)?;
        let verifier = ArrivalVerifier::new(&erpc);
        let req = make_relay_req(delivered, target_req_id);
        let wide_window = ArrivalScanWindow {
            from_block: base_blk,
            to_block: base_blk.saturating_add(13_000),
            policy: ConfirmationPolicy::Finalized,
        };
        let ArrivalCheckOutcome::Finalized(arr) = verifier
            .verify_arrival(&req, &wide_window)
            .await
            .map_err(|e| format!("wide relay failed: {e}"))?
        else {
            return Err("expected Finalized for wide split scan".to_owned());
        };
        ensure_eq(
            &arr.dst_block_number(),
            &base_blk.saturating_add(12_005),
            "wide gap hit",
        )?;
        let router_addr = format!("{TEST_RELAY_ROUTER:#x}").to_ascii_lowercase();
        {
            let g = state.lock().await;
            let calls: Vec<(u64, u64)> = g
                .get_logs_calls
                .iter()
                .filter(|(a, _, _)| *a == router_addr)
                .map(|(_, lo, hi)| (*lo, *hi))
                .collect();
            ensure_eq(
                &calls,
                &vec![
                    (base_blk.saturating_add(1), base_blk.saturating_add(2)),
                    (
                        base_blk.saturating_add(12_005),
                        base_blk.saturating_add(12_005),
                    ),
                ],
                "spans must split when width exceeds 10_000 blocks",
            )?;
        }
        srv.abort();
        Ok(())
    }

    fn seed_superchain_background_fills(
        state: &mut MockRpcState,
        token_bridge: Address,
        base_blk: u64,
        delivered: U256,
        salt: u8,
        count: u64,
    ) {
        for i in 0u64..count {
            let raw = ev_sol::RelayERC20 {
                token: TEST_USDC,
                from: TEST_SENDER,
                to: TEST_RECIPIENT,
                amount: delivered,
                source: U256::from(Chain::Optimism.chain_id().0),
            }
            .encode_log_data();
            push_raw_log(
                state,
                token_bridge,
                &raw,
                LogLoc {
                    blk_salt: salt,
                    blk_num: base_blk.saturating_add(i),
                    tx_hash: det_hash(0x52, i),
                    log_idx: 1,
                },
            );
        }
    }

    #[tokio::test]
    async fn superchain_inverted_scan_returns_pending_in_one_rpc() -> Result<(), String> {
        let token_bridge = address!("0x4200000000000000000000000000000000000028");
        let messenger = address!("0x4200000000000000000000000000000000000023");
        let delivered = U256::from(5_000_000u64);
        let base_blk = 30_000_000u64;
        let salt = 0x51u8;

        let state = Arc::new(AsyncMutex::new(MockRpcState::new(
            base_blk.saturating_add(50),
            delivered,
        )));
        {
            let mut g = state.lock().await;
            seed_superchain_background_fills(&mut g, token_bridge, base_blk, delivered, salt, 20);
        }
        let (url, srv) = spawn_mock_rpc(Arc::clone(&state), salt).await?;
        let erpc = build_test_erpc(Chain::Base, url)?;
        let verifier = ArrivalVerifier::new(&erpc);
        let req = ArrivalVerificationRequest {
            src_chain: Chain::Optimism,
            dst_chain: Chain::Base,
            dst_asset: AssetId::erc20(Chain::Base, TEST_USDC),
            recipient: TEST_RECIPIENT,
            min_amount_out: delivered,
            probe: ArrivalProtocolProbe::SuperchainErc20 {
                token_bridge,
                messenger,
                expected_nonce: U256::from(77u64),
                expected_msg_hash: det_hash(0x55, 77),
            },
        };
        let window = ArrivalScanWindow {
            from_block: base_blk,
            to_block: base_blk.saturating_add(25),
            policy: ConfirmationPolicy::Finalized,
        };
        let pending = verifier
            .verify_arrival(&req, &window)
            .await
            .map_err(|e| format!("superchain pending failed: {e}"))?;
        ensure_eq(&pending, &ArrivalCheckOutcome::Pending, "absent message")?;
        {
            let g = state.lock().await;
            ensure_eq(
                &g.get_logs_calls.len(),
                &1,
                "zero-match Superchain scan must issue strictly 1 messenger eth_getLogs",
            )?;
            let only = g
                .get_logs_calls
                .first()
                .ok_or_else(|| "missing messenger call".to_owned())?;
            ensure_eq(
                &only.0,
                &format!("{messenger:#x}").to_ascii_lowercase(),
                "first Superchain call must target messenger",
            )?;
        }
        srv.abort();
        Ok(())
    }

    #[tokio::test]
    async fn superchain_inverted_scan_matches_among_background_fills_in_two_rpcs()
    -> Result<(), String> {
        let token_bridge = address!("0x4200000000000000000000000000000000000028");
        let messenger = address!("0x4200000000000000000000000000000000000023");
        let delivered = U256::from(5_000_000u64);
        let expected_nonce = U256::from(77u64);
        let expected_msg_hash = det_hash(0x55, 77);
        let base_blk = 30_000_000u64;
        let salt = 0x51u8;

        let state = Arc::new(AsyncMutex::new(MockRpcState::new(
            base_blk.saturating_add(50),
            delivered,
        )));
        {
            let mut g = state.lock().await;
            seed_superchain_background_fills(&mut g, token_bridge, base_blk, delivered, salt, 20);
            let rm = l2_l2_ev_sol::RelayedMessage {
                source: U256::from(Chain::Optimism.chain_id().0),
                nonce: expected_nonce,
                messageHash: expected_msg_hash,
                returnDataHash: B256::ZERO,
            }
            .encode_log_data();
            push_raw_log(
                &mut g,
                messenger,
                &rm,
                LogLoc {
                    blk_salt: salt,
                    blk_num: base_blk.saturating_add(19),
                    tx_hash: det_hash(0x52, 19),
                    log_idx: 2,
                },
            );
        }
        let (url, srv) = spawn_mock_rpc(Arc::clone(&state), salt).await?;
        let erpc = build_test_erpc(Chain::Base, url)?;
        let verifier = ArrivalVerifier::new(&erpc);
        let req = ArrivalVerificationRequest {
            src_chain: Chain::Optimism,
            dst_chain: Chain::Base,
            dst_asset: AssetId::erc20(Chain::Base, TEST_USDC),
            recipient: TEST_RECIPIENT,
            min_amount_out: delivered,
            probe: ArrivalProtocolProbe::SuperchainErc20 {
                token_bridge,
                messenger,
                expected_nonce,
                expected_msg_hash,
            },
        };
        let window = ArrivalScanWindow {
            from_block: base_blk,
            to_block: base_blk.saturating_add(25),
            policy: ConfirmationPolicy::Finalized,
        };
        let ArrivalCheckOutcome::Finalized(arr) = verifier
            .verify_arrival(&req, &window)
            .await
            .map_err(|e| format!("superchain finalized failed: {e}"))?
        else {
            return Err("expected Finalized for matched Superchain fill".to_owned());
        };
        ensure_eq(
            &arr.dst_block_number(),
            &base_blk.saturating_add(19),
            "hit blk",
        )?;
        ensure_eq(&arr.dst_tx_hash(), &det_hash(0x52, 19), "hit tx")?;
        {
            let g = state.lock().await;
            ensure_eq(
                &g.get_logs_calls.len(),
                &2,
                "matched Superchain scan must issue strictly 2 eth_getLogs calls",
            )?;
            let bridge_call = g
                .get_logs_calls
                .get(1)
                .ok_or_else(|| "missing token_bridge call".to_owned())?;
            ensure_eq(
                &(bridge_call.1, bridge_call.2),
                &(base_blk.saturating_add(19), base_blk.saturating_add(19)),
                "token_bridge scan must narrow to matched RelayedMessage span",
            )?;
        }
        srv.abort();
        Ok(())
    }

    #[tokio::test]
    async fn hyperlane_narrows_secondary_warp_route_scan_bounds() -> Result<(), String> {
        let dst_warp_route = address!("0x3333333333333333333333333333333333333333");
        let dst_mailbox = address!("0x4444444444444444444444444444444444444444");
        let delivered = U256::from(1_250_000u64);
        let base_blk = 40_000_000u64;
        let hit_blk = base_blk.saturating_add(312);
        let hit_tx = det_hash(0x63, 312);
        let message_id = det_hash(0x62, 312);
        let salt = 0x61u8;

        let state = Arc::new(AsyncMutex::new(MockRpcState::new(
            base_blk.saturating_add(6_000),
            delivered,
        )));
        {
            let mut g = state.lock().await;
            let hit_loc = LogLoc {
                blk_salt: salt,
                blk_num: hit_blk,
                tx_hash: hit_tx,
                log_idx: 1,
            };
            let proc_ev = ev_sol::ProcessId {
                messageId: message_id,
            }
            .encode_log_data();
            push_raw_log(&mut g, dst_mailbox, &proc_ev, hit_loc);
            let recv_ev = ev_sol::ReceivedTransferRemote {
                origin: hyperlane_domain(Chain::EthereumMainnet),
                recipient: TEST_RECIPIENT.into_word(),
                amount: delivered,
            }
            .encode_log_data();
            push_raw_log(
                &mut g,
                dst_warp_route,
                &recv_ev,
                LogLoc {
                    log_idx: 2,
                    ..hit_loc
                },
            );
            push_raw_log(
                &mut g,
                dst_warp_route,
                &recv_ev,
                LogLoc {
                    blk_salt: salt,
                    blk_num: base_blk.saturating_add(10),
                    tx_hash: det_hash(0x63, 10),
                    log_idx: 2,
                },
            );
        }
        let (url, srv) = spawn_mock_rpc(Arc::clone(&state), salt).await?;
        let erpc = build_test_erpc(Chain::Base, url)?;
        let verifier = ArrivalVerifier::new(&erpc);
        let req = ArrivalVerificationRequest {
            src_chain: Chain::EthereumMainnet,
            dst_chain: Chain::Base,
            dst_asset: AssetId::erc20(Chain::Base, TEST_USDC),
            recipient: TEST_RECIPIENT,
            min_amount_out: delivered,
            probe: ArrivalProtocolProbe::Hyperlane {
                dst_warp_route,
                dst_mailbox,
                message_id,
            },
        };
        let window = ArrivalScanWindow {
            from_block: base_blk,
            to_block: base_blk.saturating_add(5_000),
            policy: ConfirmationPolicy::Finalized,
        };
        let ArrivalCheckOutcome::Finalized(arr) = verifier
            .verify_arrival(&req, &window)
            .await
            .map_err(|e| format!("hyperlane failed: {e}"))?
        else {
            return Err("expected Finalized for Hyperlane".to_owned());
        };
        ensure_eq(&arr.dst_block_number(), &hit_blk, "Hyperlane hit block")?;
        let warp_addr = format!("{dst_warp_route:#x}").to_ascii_lowercase();
        {
            let g = state.lock().await;
            let warp_calls: Vec<(u64, u64)> = g
                .get_logs_calls
                .iter()
                .filter(|(a, _, _)| *a == warp_addr)
                .map(|(_, lo, hi)| (*lo, *hi))
                .collect();
            ensure_eq(
                &warp_calls,
                &vec![(hit_blk, hit_blk)],
                "Hyperlane warp route scan must issue 1 narrowed call on matched ProcessId span",
            )?;
        }
        srv.abort();
        Ok(())
    }

    #[tokio::test]
    async fn native_op_stack_narrows_secondary_bridge_scan_bounds() -> Result<(), String> {
        let dst_bridge = address!("0x4200000000000000000000000000000000000010");
        let messenger = address!("0x4200000000000000000000000000000000000007");
        let delivered = U256::from(1_250_000u64);
        let base_blk = 41_000_000u64;
        let hit_blk = base_blk.saturating_add(415);
        let hit_tx = det_hash(0x65, 415);
        let msg_hash = det_hash(0x64, 415);
        let salt = 0x62u8;

        let state = Arc::new(AsyncMutex::new(MockRpcState::new(
            base_blk.saturating_add(6_000),
            delivered,
        )));
        {
            let mut g = state.lock().await;
            let hit_loc = LogLoc {
                blk_salt: salt,
                blk_num: hit_blk,
                tx_hash: hit_tx,
                log_idx: 1,
            };
            let rm_ev = ev_sol::RelayedMessage { msgHash: msg_hash }.encode_log_data();
            push_raw_log(&mut g, messenger, &rm_ev, hit_loc);
            let fin_ev = ev_sol::ERC20BridgeFinalized {
                localToken: TEST_USDC,
                remoteToken: address!("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"),
                from: TEST_RECIPIENT,
                to: TEST_RECIPIENT,
                amount: delivered,
                extraData: AlloyBytes::new(),
            }
            .encode_log_data();
            push_raw_log(
                &mut g,
                dst_bridge,
                &fin_ev,
                LogLoc {
                    log_idx: 2,
                    ..hit_loc
                },
            );
        }
        let (url, srv) = spawn_mock_rpc(Arc::clone(&state), salt).await?;
        let erpc = build_test_erpc(Chain::Base, url)?;
        let verifier = ArrivalVerifier::new(&erpc);
        let req = ArrivalVerificationRequest {
            src_chain: Chain::EthereumMainnet,
            dst_chain: Chain::Base,
            dst_asset: AssetId::erc20(Chain::Base, TEST_USDC),
            recipient: TEST_RECIPIENT,
            min_amount_out: delivered,
            probe: ArrivalProtocolProbe::NativeOpStack {
                dst_bridge,
                messenger,
                expected_msg_hash: msg_hash,
            },
        };
        let window = ArrivalScanWindow {
            from_block: base_blk,
            to_block: base_blk.saturating_add(5_000),
            policy: ConfirmationPolicy::Finalized,
        };
        let ArrivalCheckOutcome::Finalized(arr) = verifier
            .verify_arrival(&req, &window)
            .await
            .map_err(|e| format!("op stack failed: {e}"))?
        else {
            return Err("expected Finalized for Native OP Stack".to_owned());
        };
        ensure_eq(&arr.dst_block_number(), &hit_blk, "OP Stack hit block")?;
        let bridge_addr = format!("{dst_bridge:#x}").to_ascii_lowercase();
        {
            let g = state.lock().await;
            let bridge_calls: Vec<(u64, u64)> = g
                .get_logs_calls
                .iter()
                .filter(|(a, _, _)| *a == bridge_addr)
                .map(|(_, lo, hi)| (*lo, *hi))
                .collect();
            ensure_eq(
                &bridge_calls,
                &vec![(hit_blk, hit_blk)],
                "Native OP Stack bridge scan must issue 1 narrowed call on matched RelayedMessage span",
            )?;
        }
        srv.abort();
        Ok(())
    }

    #[tokio::test]
    async fn verify_source_refund_overlaps_anchor_and_log_scan_and_propagates_errors()
    -> Result<(), String> {
        let spoke = address!("0x5555555555555555555555555555555555555555");
        let intent_id = det_hash(0x71, 42);
        let refund_amount = U256::from(3_000_000u64);
        let base_blk = 50_000_000u64;
        let hit_blk = base_blk.saturating_add(5);
        let salt = 0x72u8;

        let state = Arc::new(AsyncMutex::new(MockRpcState::new(
            base_blk.saturating_add(100),
            refund_amount,
        )));
        {
            let mut g = state.lock().await;
            g.barrier_on_refund = Some(Arc::new(Barrier::new(2)));
            let settled = ev_sol::Settled {
                _intentId: intent_id,
                _account: TEST_RECIPIENT,
                _asset: TEST_USDC,
                _amount: refund_amount,
            }
            .encode_log_data();
            push_raw_log(
                &mut g,
                spoke,
                &settled,
                LogLoc {
                    blk_salt: salt,
                    blk_num: hit_blk,
                    tx_hash: det_hash(0x73, 5),
                    log_idx: 1,
                },
            );
        }
        let (url, srv) = spawn_mock_rpc(Arc::clone(&state), salt).await?;
        let erpc = build_test_erpc(Chain::Base, url)?;
        let verifier = ArrivalVerifier::new(&erpc);
        let req = RefundVerificationRequest {
            protocol: BridgeProtocol::Everclear,
            src_chain: Chain::Base,
            src_contract: spoke,
            src_asset: AssetId::erc20(Chain::Base, TEST_USDC),
            refund_recipient: TEST_RECIPIENT,
            intent_id: Some(intent_id),
            min_refund_amount: refund_amount,
        };
        let window = ArrivalScanWindow {
            from_block: base_blk,
            to_block: base_blk.saturating_add(20),
            policy: ConfirmationPolicy::Finalized,
        };

        let out = verifier
            .verify_source_refund(&req, &window)
            .await
            .map_err(|e| format!("verify_source_refund failed: {e}"))?;
        ensure_eq(
            &out,
            &RefundCheckOutcome::Refunded {
                src_tx_hash: det_hash(0x73, 5),
                src_block_hash: det_hash(salt, hit_blk),
                src_block_number: hit_blk,
                refunded_amount: refund_amount,
            },
            "concurrent verify_source_refund outcome",
        )?;
        {
            let g = state.lock().await;
            if g.max_in_flight.load(Ordering::SeqCst) < 2 {
                return Err("anchor fetch and eth_getLogs must overlap concurrently".to_owned());
            }
        }

        {
            let mut g = state.lock().await;
            g.barrier_on_refund = None;
            g.fail_get_logs = true;
        }
        if !matches!(
            verifier.verify_source_refund(&req, &window).await,
            Err(BridgeError::Rpc(_))
        ) {
            return Err("eth_getLogs failure must propagate as BridgeError::Rpc".to_owned());
        }

        {
            let mut g = state.lock().await;
            g.fail_get_logs = false;
            g.fail_anchor_header = true;
        }
        if !matches!(
            verifier.verify_source_refund(&req, &window).await,
            Err(BridgeError::Rpc(_))
        ) {
            return Err("anchor header failure must propagate as BridgeError::Rpc".to_owned());
        }

        srv.abort();
        Ok(())
    }

    #[test]
    fn relay_refund_matches_unique_and_reordered_solver_windows() {
        let amount = U256::from(23);
        let request = det_hash(1, 1);
        let other = det_hash(1, 2);
        let row = |idx, seq, id| {
            let data = make_relay_solver_log(TEST_USDC, TEST_RECIPIENT, amount, id);
            let log = super::Log {
                inner: alloy_primitives::Log {
                    address: TEST_RELAY_ROUTER,
                    data,
                },
                ..super::Log::default()
            };
            (idx, seq, log)
        };
        let asset = AssetId::erc20(Chain::Base, TEST_USDC);
        let mut tx = super::RelayTxSolverLogs {
            sorted_indices: vec![2, 5],
            logs: vec![row(2, 0, other), row(5, 1, request)],
        };
        let matches = |tx: &super::RelayTxSolverLogs, idx| {
            super::relay_tx_matches_strict_fulfillment(
                tx,
                idx,
                asset,
                TEST_RECIPIENT,
                amount,
                request,
            )
        };
        assert_eq!(tx.refund_logs(asset.kind, 3).len(), 1);
        for idx in 0..=6 {
            assert_eq!(matches(&tx, idx), (3..=4).contains(&idx));
        }
        tx.logs.reverse();
        assert!(matches(&tx, 3));
        tx.logs.insert(0, row(5, 2, other));
        assert!(matches(&tx, 3));
        assert!(!matches(&tx, 2));
    }

    fn make_relay_refund_req(
        asset: AssetId,
        request_id: B256,
        min_refund_amount: U256,
    ) -> RefundVerificationRequest {
        RefundVerificationRequest {
            protocol: BridgeProtocol::Relay,
            src_chain: Chain::Base,
            src_contract: TEST_RELAY_ROUTER,
            src_asset: asset,
            refund_recipient: TEST_RECIPIENT,
            intent_id: Some(request_id),
            min_refund_amount,
        }
    }

    #[tokio::test]
    async fn relay_source_refund_coalesces_erc20_and_filters_intervening_decoy_blocks()
    -> Result<(), String> {
        let refund_amount = U256::from(2_500_000u64);
        let target_req_id = det_hash(0x81, 999);
        let base_blk = 51_000_000u64;
        let salt = 0x82u8;

        let state = Arc::new(AsyncMutex::new(MockRpcState::new(
            base_blk.saturating_add(500),
            refund_amount,
        )));
        {
            let mut g = state.lock().await;
            let cand_offsets = [2u64, 6, 10, 14, 18, 22, 26, 30];
            for (idx, off) in cand_offsets.iter().copied().enumerate() {
                let blk = base_blk.saturating_add(off);
                let loc = LogLoc {
                    blk_salt: salt,
                    blk_num: blk,
                    tx_hash: det_hash(0x83, off),
                    log_idx: 1,
                };
                let earlier = make_relay_solver_log(
                    TEST_USDC,
                    TEST_RECIPIENT,
                    refund_amount,
                    det_hash(0x84, off),
                );
                push_raw_log(&mut g, TEST_RELAY_ROUTER, &earlier, loc);
                let req_here = if idx.saturating_add(1) == cand_offsets.len() {
                    target_req_id
                } else {
                    det_hash(0x85, off)
                };
                seed_relay_transfer_and_solver(
                    &mut g,
                    TEST_USDC,
                    TEST_RELAY_ROUTER,
                    TEST_RECIPIENT,
                    refund_amount,
                    req_here,
                    LogLoc { log_idx: 2, ..loc },
                );
            }
            let decoy =
                make_relay_solver_log(TEST_USDC, TEST_RECIPIENT, refund_amount, target_req_id);
            push_raw_log(
                &mut g,
                TEST_RELAY_ROUTER,
                &decoy,
                LogLoc {
                    blk_salt: salt,
                    blk_num: base_blk.saturating_add(4),
                    tx_hash: det_hash(0x86, 4),
                    log_idx: 3,
                },
            );
        }

        let (url, srv) = spawn_mock_rpc(Arc::clone(&state), salt).await?;
        let erpc = build_test_erpc(Chain::Base, url)?;
        let verifier = ArrivalVerifier::new(&erpc);
        let req = make_relay_refund_req(
            AssetId::erc20(Chain::Base, TEST_USDC),
            target_req_id,
            refund_amount,
        );
        let window = ArrivalScanWindow {
            from_block: base_blk,
            to_block: base_blk.saturating_add(40),
            policy: ConfirmationPolicy::Finalized,
        };
        let out = verifier
            .verify_source_refund(&req, &window)
            .await
            .map_err(|e| format!("coalesced Relay ERC-20 refund failed: {e}"))?;
        let expected_blk = base_blk.saturating_add(30);
        ensure_eq(
            &out,
            &RefundCheckOutcome::Refunded {
                src_tx_hash: det_hash(0x83, 30),
                src_block_hash: det_hash(salt, expected_blk),
                src_block_number: expected_blk,
                refunded_amount: refund_amount,
            },
            "coalesced Relay ERC-20 refund outcome",
        )?;
        let router_addr = format!("{TEST_RELAY_ROUTER:#x}").to_ascii_lowercase();
        let router_calls: Vec<(u64, u64)> = state
            .lock()
            .await
            .get_logs_calls
            .iter()
            .filter(|(a, _, _)| *a == router_addr)
            .map(|(_, lo, hi)| (*lo, *hi))
            .collect();
        ensure_eq(
            &router_calls,
            &vec![(base_blk.saturating_add(2), base_blk.saturating_add(30))],
            "8 candidate blocks must coalesce into 1 bounded router eth_getLogs call",
        )?;
        srv.abort();
        Ok(())
    }

    #[tokio::test]
    async fn relay_source_refund_coalesces_native_eth_and_splits_wide_spans() -> Result<(), String>
    {
        let refund_amount = U256::from(1_000_000_000_000_000_000u64);
        let target_req_id = det_hash(0x87, 888);
        let base_blk = 52_000_000u64;
        let salt = 0x88u8;

        let state = Arc::new(AsyncMutex::new(MockRpcState::new(
            base_blk.saturating_add(30_000),
            refund_amount,
        )));
        {
            let mut g = state.lock().await;
            let offsets = [1u64, 5, 9, 12_005, 12_010, 12_015];
            for (idx, off) in offsets.iter().copied().enumerate() {
                let loc = LogLoc {
                    blk_salt: salt,
                    blk_num: base_blk.saturating_add(off),
                    tx_hash: det_hash(0x89, off),
                    log_idx: 2,
                };
                let native_xfer = ev_sol::SolverNativeTransfer {
                    to: TEST_RECIPIENT,
                    amount: refund_amount,
                }
                .encode_log_data();
                push_raw_log(&mut g, TEST_RELAY_ROUTER, &native_xfer, loc);
                let req_here = if idx.saturating_add(1) == offsets.len() {
                    target_req_id
                } else {
                    det_hash(0x8a, off)
                };
                let solver = ev_sol::SolverCallExecuted {
                    to: TEST_RECIPIENT,
                    data: AlloyBytes::copy_from_slice(req_here.as_slice()),
                    amount: refund_amount,
                }
                .encode_log_data();
                push_raw_log(
                    &mut g,
                    TEST_RELAY_ROUTER,
                    &solver,
                    LogLoc { log_idx: 3, ..loc },
                );
            }
        }

        let (url, srv) = spawn_mock_rpc(Arc::clone(&state), salt).await?;
        let erpc = build_test_erpc(Chain::Base, url)?;
        let verifier = ArrivalVerifier::new(&erpc);
        let req = make_relay_refund_req(AssetId::native(Chain::Base), target_req_id, refund_amount);
        let window = ArrivalScanWindow {
            from_block: base_blk,
            to_block: base_blk.saturating_add(13_000),
            policy: ConfirmationPolicy::Finalized,
        };
        let out = verifier
            .verify_source_refund(&req, &window)
            .await
            .map_err(|e| format!("coalesced Relay native refund failed: {e}"))?;
        let expected_blk = base_blk.saturating_add(12_015);
        ensure_eq(
            &out,
            &RefundCheckOutcome::Refunded {
                src_tx_hash: det_hash(0x89, 12_015),
                src_block_hash: det_hash(salt, expected_blk),
                src_block_number: expected_blk,
                refunded_amount: refund_amount,
            },
            "coalesced Relay native refund outcome",
        )?;
        let mut solver_spans: Vec<(u64, u64)> = state
            .lock()
            .await
            .get_logs_calls
            .iter()
            .filter(|(_, lo, hi)| {
                (*lo == base_blk.saturating_add(1) && *hi == base_blk.saturating_add(9))
                    || (*lo == base_blk.saturating_add(12_005)
                        && *hi == base_blk.saturating_add(12_015))
            })
            .map(|(_, lo, hi)| (*lo, *hi))
            .collect();
        solver_spans.sort_unstable();
        ensure_eq(
            &solver_spans,
            &vec![
                (base_blk.saturating_add(1), base_blk.saturating_add(9)),
                (
                    base_blk.saturating_add(12_005),
                    base_blk.saturating_add(12_015),
                ),
            ],
            "wide Relay native refund must split into 2 bounded coalesced spans",
        )?;
        srv.abort();
        Ok(())
    }

    fn push_malformed_transfer_log(g: &mut MockRpcState, refund_amount: U256, loc: LogLoc) {
        let xfer_topics = ev_sol::Transfer {
            from: TEST_RELAY_ROUTER,
            to: TEST_RECIPIENT,
            value: refund_amount,
        }
        .encode_log_data()
        .topics()
        .to_vec();
        let bad_log = alloy_primitives::LogData::new_unchecked(
            xfer_topics,
            AlloyBytes::from_static(&[0x01, 0x02]),
        );
        push_raw_log(g, TEST_USDC, &bad_log, loc);
    }

    #[tokio::test]
    async fn relay_source_refund_preserves_small_scans_and_malformed_log_order()
    -> Result<(), String> {
        let refund_amount = U256::from(2_500_000u64);
        let target_req_id = det_hash(0x91, 777);
        let base_blk = 53_000_000u64;
        let salt = 0x92u8;
        let state = Arc::new(AsyncMutex::new(MockRpcState::new(
            base_blk.saturating_add(500),
            refund_amount,
        )));
        {
            let mut g = state.lock().await;
            for (off, req_here) in [(3u64, det_hash(0x93, 3)), (9u64, target_req_id)] {
                let loc = LogLoc {
                    blk_salt: salt,
                    blk_num: base_blk.saturating_add(off),
                    tx_hash: det_hash(0x94, off),
                    log_idx: 2,
                };
                seed_relay_transfer_and_solver(
                    &mut g,
                    TEST_USDC,
                    TEST_RELAY_ROUTER,
                    TEST_RECIPIENT,
                    refund_amount,
                    req_here,
                    loc,
                );
            }
            push_malformed_transfer_log(
                &mut g,
                refund_amount,
                LogLoc {
                    blk_salt: salt,
                    blk_num: base_blk.saturating_add(12),
                    tx_hash: det_hash(0x95, 12),
                    log_idx: 2,
                },
            );
        }

        let (url, srv) = spawn_mock_rpc(Arc::clone(&state), salt).await?;
        let erpc = build_test_erpc(Chain::Base, url)?;
        let verifier = ArrivalVerifier::new(&erpc);
        let req = make_relay_refund_req(
            AssetId::erc20(Chain::Base, TEST_USDC),
            target_req_id,
            refund_amount,
        );
        let window = ArrivalScanWindow {
            from_block: base_blk,
            to_block: base_blk.saturating_add(20),
            policy: ConfirmationPolicy::Finalized,
        };
        let out = verifier
            .verify_source_refund(&req, &window)
            .await
            .map_err(|e| format!("small Relay refund failed: {e}"))?;
        let hit_blk = base_blk.saturating_add(9);
        ensure_eq(
            &out,
            &RefundCheckOutcome::Refunded {
                src_tx_hash: det_hash(0x94, 9),
                src_block_hash: det_hash(salt, hit_blk),
                src_block_number: hit_blk,
                refunded_amount: refund_amount,
            },
            "earlier match must precede trailing malformed log",
        )?;
        let router_addr = format!("{TEST_RELAY_ROUTER:#x}").to_ascii_lowercase();
        let mut router_calls: Vec<(u64, u64)> = state
            .lock()
            .await
            .get_logs_calls
            .iter()
            .filter(|(a, _, _)| *a == router_addr)
            .map(|(_, lo, hi)| (*lo, *hi))
            .collect();
        router_calls.sort_unstable();
        ensure_eq(
            &router_calls,
            &vec![
                (base_blk.saturating_add(3), base_blk.saturating_add(3)),
                (base_blk.saturating_add(9), base_blk.saturating_add(9)),
            ],
            "<= 2 candidate blocks must preserve exact single-block router scans",
        )?;
        let missing_req = RefundVerificationRequest {
            intent_id: Some(det_hash(0x99, 1234)),
            ..req
        };
        let err_out = verifier.verify_source_refund(&missing_req, &window).await;
        if !matches!(
            err_out,
            Err(BridgeError::AbiDecode {
                protocol: BridgeProtocol::Relay,
                ..
            })
        ) {
            return Err(format!("expected Relay AbiDecode, got {err_out:?}"));
        }
        srv.abort();
        Ok(())
    }

    #[test]
    fn coalesce_relay_candidate_spans_respects_gap_and_span_bounds() -> Result<(), String> {
        let empty = BTreeSet::new();
        ensure_eq(
            &coalesce_relay_candidate_spans(&empty),
            &Vec::new(),
            "empty",
        )?;

        let two: BTreeSet<u64> = [100, 105].into_iter().collect();
        ensure_eq(
            &coalesce_relay_candidate_spans(&two),
            &vec![(100, 100), (105, 105)],
            "<= 2 blocks stay single-block",
        )?;

        let sparse: BTreeSet<u64> = [1_000, 5_000, 9_000].into_iter().collect();
        ensure_eq(
            &coalesce_relay_candidate_spans(&sparse),
            &vec![(1_000, 1_000), (5_000, 5_000), (9_000, 9_000)],
            "sparse blocks > gap must never coalesce across empty gaps",
        )?;

        let exact_gap_edge: BTreeSet<u64> = [
            1_000,
            1_000u64.saturating_add(MAX_RELAY_REFUND_COALESCE_BLOCK_GAP),
            1_000u64
                .saturating_add(MAX_RELAY_REFUND_COALESCE_BLOCK_GAP.saturating_mul(2))
                .saturating_add(1),
        ]
        .into_iter()
        .collect();
        ensure_eq(
            &coalesce_relay_candidate_spans(&exact_gap_edge),
            &vec![
                (
                    1_000,
                    1_000u64.saturating_add(MAX_RELAY_REFUND_COALESCE_BLOCK_GAP),
                ),
                (
                    1_000u64
                        .saturating_add(MAX_RELAY_REFUND_COALESCE_BLOCK_GAP.saturating_mul(2))
                        .saturating_add(1),
                    1_000u64
                        .saturating_add(MAX_RELAY_REFUND_COALESCE_BLOCK_GAP.saturating_mul(2))
                        .saturating_add(1),
                ),
            ],
            "gap == MAX merges while gap == MAX + 1 starts a new span",
        )?;

        let dense_over_span_cap: BTreeSet<u64> = (0u64..15)
            .map(|i| 10_000u64.saturating_add(i.saturating_mul(100)))
            .collect();
        let spans = coalesce_relay_candidate_spans(&dense_over_span_cap);
        ensure_eq(
            &spans,
            &vec![(10_000, 10_900), (11_000, 11_400)],
            "dense cluster splits cleanly at MAX_RELAY_REFUND_ROUTER_SPAN_BLOCKS",
        )?;
        for (lo, hi) in spans {
            if hi.saturating_sub(lo).saturating_add(1) > MAX_RELAY_REFUND_ROUTER_SPAN_BLOCKS {
                return Err(format!("span ({lo}, {hi}) exceeded inclusive span cap"));
            }
        }
        Ok(())
    }

    async fn router_calls_and_max_single_conc(
        state: &Arc<AsyncMutex<MockRpcState>>,
        router_addr: &str,
    ) -> (Vec<(u64, u64)>, usize) {
        let g = state.lock().await;
        let calls = g
            .get_logs_calls
            .iter()
            .filter(|(a, _, _)| a == router_addr)
            .map(|(_, lo, hi)| (*lo, *hi))
            .collect();
        (calls, g.max_single_block_in_flight.load(Ordering::SeqCst))
    }

    fn seed_relay_refund_offsets(
        g: &mut MockRpcState,
        base_blk: u64,
        salts: [u8; 3],
        refund_amount: U256,
        offsets: &[u64],
        target_req_id: B256,
    ) {
        let [blk_salt, tx_salt, req_salt] = salts;
        for (idx, off) in offsets.iter().copied().enumerate() {
            let req_here = if idx.saturating_add(1) == offsets.len() {
                target_req_id
            } else {
                det_hash(req_salt, off)
            };
            seed_relay_transfer_and_solver(
                g,
                TEST_USDC,
                TEST_RELAY_ROUTER,
                TEST_RECIPIENT,
                refund_amount,
                req_here,
                LogLoc {
                    blk_salt,
                    blk_num: base_blk.saturating_add(off),
                    tx_hash: det_hash(tx_salt, off),
                    log_idx: 2,
                },
            );
        }
    }

    #[tokio::test]
    async fn relay_source_refund_sparse_blocks_stay_single_block_and_run_concurrently()
    -> Result<(), String> {
        let refund_amount = U256::from(2_500_000u64);
        let target_req_id = det_hash(0x9a, 555);
        let base_blk = 54_000_000u64;
        let salt = 0x9bu8;
        let offsets = [1_000u64, 5_000, 9_000];
        let router_addr = format!("{TEST_RELAY_ROUTER:#x}").to_ascii_lowercase();
        let state = Arc::new(AsyncMutex::new(MockRpcState::new(
            base_blk.saturating_add(20_000),
            refund_amount,
        )));
        {
            let mut g = state.lock().await;
            g.single_block_logs_barrier = Some((router_addr.clone(), Arc::new(Barrier::new(3))));
            seed_relay_refund_offsets(
                &mut g,
                base_blk,
                [salt, 0x9d, 0x9c],
                refund_amount,
                &offsets,
                target_req_id,
            );
            for decoy_off in [3_000u64, 7_000] {
                let decoy =
                    make_relay_solver_log(TEST_USDC, TEST_RECIPIENT, refund_amount, target_req_id);
                push_raw_log(
                    &mut g,
                    TEST_RELAY_ROUTER,
                    &decoy,
                    LogLoc {
                        blk_salt: salt,
                        blk_num: base_blk.saturating_add(decoy_off),
                        tx_hash: det_hash(0x9e, decoy_off),
                        log_idx: 3,
                    },
                );
            }
        }
        let (url, srv) = spawn_mock_rpc(Arc::clone(&state), salt).await?;
        let erpc = build_test_erpc(Chain::Base, url)?;
        let req = make_relay_refund_req(
            AssetId::erc20(Chain::Base, TEST_USDC),
            target_req_id,
            refund_amount,
        );
        let window = ArrivalScanWindow {
            from_block: base_blk,
            to_block: base_blk.saturating_add(10_000),
            policy: ConfirmationPolicy::Finalized,
        };
        let out = tokio::time::timeout(
            Duration::from_secs(5),
            ArrivalVerifier::new(&erpc).verify_source_refund(&req, &window),
        )
        .await
        .map_err(|_| "timed out waiting for 3 concurrent sparse router scans".to_owned())?
        .map_err(|e| format!("sparse Relay refund failed: {e}"))?;
        let hit_blk = base_blk.saturating_add(9_000);
        ensure_eq(
            &out,
            &RefundCheckOutcome::Refunded {
                src_tx_hash: det_hash(0x9d, 9_000),
                src_block_hash: det_hash(salt, hit_blk),
                src_block_number: hit_blk,
                refunded_amount: refund_amount,
            },
            "sparse Relay refund outcome",
        )?;
        let (mut router_calls, max_conc) =
            router_calls_and_max_single_conc(&state, &router_addr).await;
        router_calls.sort_unstable();
        let expected: Vec<(u64, u64)> = offsets
            .iter()
            .map(|&off| (base_blk.saturating_add(off), base_blk.saturating_add(off)))
            .collect();
        ensure_eq(
            &router_calls,
            &expected,
            "sparse blocks 1_000/5_000/9_000 must stay tight single-block router scans",
        )?;
        if max_conc < 3 {
            return Err(format!(
                "expected >= 3 concurrent sparse router scans, observed {max_conc}"
            ));
        }
        srv.abort();
        Ok(())
    }

    #[tokio::test]
    async fn relay_source_refund_multi_block_rejection_falls_back_to_single_blocks()
    -> Result<(), String> {
        let refund_amount = U256::from(2_500_000u64);
        let target_req_id = det_hash(0xa1, 666);
        let base_blk = 55_000_000u64;
        let salt = 0xa2u8;
        let router_addr = format!("{TEST_RELAY_ROUTER:#x}").to_ascii_lowercase();
        let offsets = [2u64, 6, 10, 14, 18, 22];
        let state = Arc::new(AsyncMutex::new(MockRpcState::new(
            base_blk.saturating_add(500),
            refund_amount,
        )));
        {
            let mut g = state.lock().await;
            g.reject_multi_block_logs_for = Some((
                router_addr.clone(),
                "too many logs: max_block_range exceeded",
            ));
            g.single_block_logs_barrier =
                Some((router_addr.clone(), Arc::new(Barrier::new(offsets.len()))));
            seed_relay_refund_offsets(
                &mut g,
                base_blk,
                [salt, 0xa3, 0xa4],
                refund_amount,
                &offsets,
                target_req_id,
            );
        }
        let (url, srv) = spawn_mock_rpc(Arc::clone(&state), salt).await?;
        let erpc = build_test_erpc(Chain::Base, url)?;
        let verifier = ArrivalVerifier::new(&erpc);
        let req = make_relay_refund_req(
            AssetId::erc20(Chain::Base, TEST_USDC),
            target_req_id,
            refund_amount,
        );
        let window = ArrivalScanWindow {
            from_block: base_blk,
            to_block: base_blk.saturating_add(40),
            policy: ConfirmationPolicy::Finalized,
        };
        let out = tokio::time::timeout(
            Duration::from_secs(5),
            verifier.verify_source_refund(&req, &window),
        )
        .await
        .map_err(|_| "timed out waiting for concurrent single-block fallback wave".to_owned())?
        .map_err(|e| format!("multi-block fallback failed: {e}"))?;
        let hit_blk = base_blk.saturating_add(22);
        ensure_eq(
            &out,
            &RefundCheckOutcome::Refunded {
                src_tx_hash: det_hash(0xa3, 22),
                src_block_hash: det_hash(salt, hit_blk),
                src_block_number: hit_blk,
                refunded_amount: refund_amount,
            },
            "multi-block rejection must fall back cleanly and return exact refund",
        )?;
        let (router_calls, max_conc) = router_calls_and_max_single_conc(&state, &router_addr).await;
        ensure_eq(
            &router_calls.first().copied(),
            &Some((base_blk.saturating_add(2), base_blk.saturating_add(22))),
            "first call must attempt coalesced multi-block span",
        )?;
        let mut fallback_calls: Vec<(u64, u64)> = router_calls.into_iter().skip(1).collect();
        fallback_calls.sort_unstable();
        let expected_fallback: Vec<(u64, u64)> = offsets
            .iter()
            .map(|&off| (base_blk.saturating_add(off), base_blk.saturating_add(off)))
            .collect();
        ensure_eq(
            &fallback_calls,
            &expected_fallback,
            "fallback must query strictly the 6 candidate single blocks",
        )?;
        if max_conc < offsets.len() {
            return Err(format!(
                "expected >= {} concurrent fallback single-block scans, observed {max_conc}",
                offsets.len()
            ));
        }
        {
            let mut g = state.lock().await;
            g.single_block_logs_barrier = None;
            g.fail_single_block_logs_at = Some((router_addr, base_blk.saturating_add(2)));
        }
        if !matches!(
            verifier.verify_source_refund(&req, &window).await,
            Err(BridgeError::Rpc(_))
        ) {
            return Err(
                "expected fail-closed BridgeError::Rpc on fallback block failure".to_owned(),
            );
        }
        srv.abort();
        Ok(())
    }

    #[tokio::test]
    async fn relay_erc20_fill_sparse_candidates_stay_single_block_and_run_concurrently()
    -> Result<(), String> {
        let delivered = U256::from(2_500_000u64);
        let target_req_id = det_hash(0xb1, 701);
        let base_blk = 56_000_000u64;
        let salt = 0xb2u8;
        let router_addr = format!("{TEST_RELAY_ROUTER:#x}").to_ascii_lowercase();
        let offsets = [1_000u64, 5_000, 9_000];

        let state = Arc::new(AsyncMutex::new(MockRpcState::new(
            base_blk.saturating_add(15_000),
            delivered,
        )));
        {
            let mut g = state.lock().await;
            g.single_block_logs_barrier =
                Some((router_addr.clone(), Arc::new(Barrier::new(offsets.len()))));
            for (idx, &off) in offsets.iter().enumerate() {
                let req_here = if idx.saturating_add(1) == offsets.len() {
                    target_req_id
                } else {
                    det_hash(0xb3, off)
                };
                seed_relay_transfer_and_solver(
                    &mut g,
                    TEST_USDC,
                    TEST_RELAY_ROUTER,
                    TEST_RECIPIENT,
                    delivered,
                    req_here,
                    LogLoc {
                        blk_salt: salt,
                        blk_num: base_blk.saturating_add(off),
                        tx_hash: det_hash(0xb4, off),
                        log_idx: 1,
                    },
                );
            }
            // Intervening decoy router log inside the gap must never even be queried.
            let decoy = make_relay_solver_log(TEST_USDC, TEST_RECIPIENT, delivered, target_req_id);
            push_raw_log(
                &mut g,
                TEST_RELAY_ROUTER,
                &decoy,
                LogLoc {
                    blk_salt: salt,
                    blk_num: base_blk.saturating_add(3_000),
                    tx_hash: det_hash(0xb5, 3_000),
                    log_idx: 2,
                },
            );
        }

        let (url, srv) = spawn_mock_rpc(Arc::clone(&state), salt).await?;
        let erpc = build_test_erpc(Chain::Base, url)?;
        let verifier = ArrivalVerifier::new(&erpc);
        let req = make_relay_req(delivered, target_req_id);
        let window = ArrivalScanWindow {
            from_block: base_blk,
            to_block: base_blk.saturating_add(10_000),
            policy: ConfirmationPolicy::Finalized,
        };
        let ArrivalCheckOutcome::Finalized(arr) = tokio::time::timeout(
            Duration::from_secs(5),
            verifier.verify_arrival(&req, &window),
        )
        .await
        .map_err(|_| "timed out waiting for concurrent sparse Relay fill scans".to_owned())?
        .map_err(|e| format!("sparse relay fill failed: {e}"))?
        else {
            return Err("expected Finalized for sparse Relay ERC-20 fill".to_owned());
        };
        ensure_eq(
            &arr.dst_block_number(),
            &base_blk.saturating_add(9_000),
            "sparse Relay ERC-20 fill hit block",
        )?;
        let (mut router_calls, max_conc) =
            router_calls_and_max_single_conc(&state, &router_addr).await;
        router_calls.sort_unstable();
        let expected: Vec<(u64, u64)> = offsets
            .iter()
            .map(|&off| (base_blk.saturating_add(off), base_blk.saturating_add(off)))
            .collect();
        ensure_eq(
            &router_calls,
            &expected,
            "sparse candidate blocks must stay tight single-block router scans",
        )?;
        if max_conc < 3 {
            return Err(format!(
                "expected >= 3 concurrent sparse router scans, observed {max_conc}"
            ));
        }
        srv.abort();
        Ok(())
    }

    #[tokio::test]
    async fn relay_erc20_fill_multi_block_rejection_falls_back_and_fails_closed()
    -> Result<(), String> {
        let delivered = U256::from(2_500_000u64);
        let target_req_id = det_hash(0xb6, 702);
        let base_blk = 57_000_000u64;
        let salt = 0xb7u8;
        let router_addr = format!("{TEST_RELAY_ROUTER:#x}").to_ascii_lowercase();
        let offsets = [2u64, 6, 10, 14, 18, 22];

        let state = Arc::new(AsyncMutex::new(MockRpcState::new(
            base_blk.saturating_add(500),
            delivered,
        )));
        {
            let mut g = state.lock().await;
            g.reject_multi_block_logs_for = Some((
                router_addr.clone(),
                "too many logs: max_block_range exceeded",
            ));
            g.single_block_logs_barrier =
                Some((router_addr.clone(), Arc::new(Barrier::new(offsets.len()))));
            for (idx, &off) in offsets.iter().enumerate() {
                let req_here = if idx.saturating_add(1) == offsets.len() {
                    target_req_id
                } else {
                    det_hash(0xb8, off)
                };
                seed_relay_transfer_and_solver(
                    &mut g,
                    TEST_USDC,
                    TEST_RELAY_ROUTER,
                    TEST_RECIPIENT,
                    delivered,
                    req_here,
                    LogLoc {
                        blk_salt: salt,
                        blk_num: base_blk.saturating_add(off),
                        tx_hash: det_hash(0xb9, off),
                        log_idx: 1,
                    },
                );
            }
        }

        let (url, srv) = spawn_mock_rpc(Arc::clone(&state), salt).await?;
        let erpc = build_test_erpc(Chain::Base, url)?;
        let verifier = ArrivalVerifier::new(&erpc);
        let req = make_relay_req(delivered, target_req_id);
        let window = ArrivalScanWindow {
            from_block: base_blk,
            to_block: base_blk.saturating_add(40),
            policy: ConfirmationPolicy::Finalized,
        };
        let ArrivalCheckOutcome::Finalized(arr) = tokio::time::timeout(
            Duration::from_secs(5),
            verifier.verify_arrival(&req, &window),
        )
        .await
        .map_err(|_| "timed out waiting for concurrent Relay fill fallback wave".to_owned())?
        .map_err(|e| format!("multi-block fallback failed: {e}"))?
        else {
            return Err("expected Finalized after multi-block fallback".to_owned());
        };
        ensure_eq(
            &arr.dst_block_number(),
            &base_blk.saturating_add(22),
            "fallback must return exact matching block",
        )?;
        let (router_calls, max_conc) = router_calls_and_max_single_conc(&state, &router_addr).await;
        ensure_eq(
            &router_calls.first().copied(),
            &Some((base_blk.saturating_add(2), base_blk.saturating_add(22))),
            "first call must attempt coalesced multi-block span",
        )?;
        let mut fallback_calls: Vec<(u64, u64)> = router_calls.into_iter().skip(1).collect();
        fallback_calls.sort_unstable();
        let expected_fallback: Vec<(u64, u64)> = offsets
            .iter()
            .map(|&off| (base_blk.saturating_add(off), base_blk.saturating_add(off)))
            .collect();
        ensure_eq(&fallback_calls, &expected_fallback, "fallback blocks")?;
        if max_conc < offsets.len() {
            return Err(format!(
                "expected >= {} concurrent fallback scans, got {max_conc}",
                offsets.len()
            ));
        }
        {
            let mut g = state.lock().await;
            g.single_block_logs_barrier = None;
            g.fail_single_block_logs_at = Some((router_addr, base_blk.saturating_add(2)));
        }
        if !matches!(
            verifier.verify_arrival(&req, &window).await,
            Err(BridgeError::Rpc(_))
        ) {
            return Err(
                "expected fail-closed BridgeError::Rpc on fallback block failure".to_owned(),
            );
        }
        srv.abort();
        Ok(())
    }

    #[tokio::test]
    async fn relay_erc20_fill_preserves_ascending_block_precedence_independent_of_tx_hash()
    -> Result<(), String> {
        let delivered = U256::from(2_500_000u64);
        let target_req_id = det_hash(0xba, 703);
        let base_blk = 58_000_000u64;
        let salt = 0xbbu8;
        let high_tx = B256::repeat_byte(0xff);
        let mid_tx = B256::repeat_byte(0x88);
        let low_tx = B256::repeat_byte(0x01);

        let state = Arc::new(AsyncMutex::new(MockRpcState::new(
            base_blk.saturating_add(500),
            delivered,
        )));
        {
            let mut g = state.lock().await;
            // Candidate block base+2: non-matching tx (ensures >=3 candidates coalesce into 1 span).
            seed_relay_transfer_and_solver(
                &mut g,
                TEST_USDC,
                TEST_RELAY_ROUTER,
                TEST_RECIPIENT,
                delivered,
                det_hash(0xbc, 2),
                LogLoc {
                    blk_salt: salt,
                    blk_num: base_blk.saturating_add(2),
                    tx_hash: mid_tx,
                    log_idx: 1,
                },
            );
            // Candidate block base+4: matching fill with HIGH tx_hash (0xff..), MUST win over base+10!
            seed_relay_transfer_and_solver(
                &mut g,
                TEST_USDC,
                TEST_RELAY_ROUTER,
                TEST_RECIPIENT,
                delivered,
                target_req_id,
                LogLoc {
                    blk_salt: salt,
                    blk_num: base_blk.saturating_add(4),
                    tx_hash: high_tx,
                    log_idx: 2,
                },
            );
            // Candidate block base+10: matching fill with LOW tx_hash (0x01..), MUST NOT preempt base+4!
            seed_relay_transfer_and_solver(
                &mut g,
                TEST_USDC,
                TEST_RELAY_ROUTER,
                TEST_RECIPIENT,
                delivered,
                target_req_id,
                LogLoc {
                    blk_salt: salt,
                    blk_num: base_blk.saturating_add(10),
                    tx_hash: low_tx,
                    log_idx: 1,
                },
            );
        }

        let (url, srv) = spawn_mock_rpc(Arc::clone(&state), salt).await?;
        let erpc = build_test_erpc(Chain::Base, url)?;
        let verifier = ArrivalVerifier::new(&erpc);
        let req = make_relay_req(delivered, target_req_id);
        let window = ArrivalScanWindow {
            from_block: base_blk,
            to_block: base_blk.saturating_add(20),
            policy: ConfirmationPolicy::Finalized,
        };
        let ArrivalCheckOutcome::Finalized(arr) = verifier
            .verify_arrival(&req, &window)
            .await
            .map_err(|e| format!("ascending precedence test failed: {e}"))?
        else {
            return Err("expected Finalized".to_owned());
        };
        ensure_eq(
            &arr.dst_block_number(),
            &base_blk.saturating_add(4),
            "earlier block must win regardless of tx_hash ordering",
        )?;
        ensure_eq(
            &arr.dst_tx_hash(),
            &high_tx,
            "earlier block tx_hash must be selected",
        )?;
        srv.abort();
        Ok(())
    }

    fn build_cctp_v2_test_burn_body(recipient: Address, amount: U256) -> Vec<u8> {
        let mut body = vec![0u8; 244];
        if let Some(s) = body.get_mut(0..4) {
            s.copy_from_slice(&1u32.to_be_bytes());
        }
        if let Some(s) = body.get_mut(4..36) {
            s.copy_from_slice(TEST_USDC.into_word().as_slice());
        }
        if let Some(s) = body.get_mut(36..68) {
            s.copy_from_slice(recipient.into_word().as_slice());
        }
        if let Some(s) = body.get_mut(68..100) {
            s.copy_from_slice(&amount.to_be_bytes::<32>());
        }
        if let Some(s) = body.get_mut(100..132) {
            s.copy_from_slice(TEST_SENDER.into_word().as_slice());
        }
        if let Some(s) = body.get_mut(228..244) {
            s.copy_from_slice(b"hpm-w31-cctp-tst");
        }
        body
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end CCTP v2 empty-nonce pending + batched-tx in-memory prev_msg_log_index verification test"
    )]
    async fn cctp_v2_empty_nonce_inverted_scan_avoids_global_scan_and_preserves_batched_window()
    -> Result<(), String> {
        use crate::abi::{compute_cctp_v2_body_correlation, hash_cctp_v2_immutable_burn_body};
        use crate::adapters::cctp_domain;

        let transmitter = address!("0x81D40F21F12A8F0E3252Bccb954D722d4c464B64");
        let messenger = address!("0x28b5a0e9C621a5BadaA536219b3a228C8168cf5d");
        let base_blk = 60_000_000u64;
        let hit_blk = base_blk.saturating_add(75);
        let salt = 0xc1u8;
        let delivered = U256::from(4_200_000u64);
        let other_amt = U256::from(99_000_000u64);

        let body = build_cctp_v2_test_burn_body(TEST_RECIPIENT, delivered);
        let imm_hash = hash_cctp_v2_immutable_burn_body(&body)
            .ok_or_else(|| "expected immutable burn body hash".to_owned())?;
        let corr_nonce = compute_cctp_v2_body_correlation(
            cctp_domain(Chain::EthereumMainnet),
            cctp_domain(Chain::Base),
            imm_hash,
        );
        let iris_nonce = det_hash(0xc2, 1);

        let state = Arc::new(AsyncMutex::new(MockRpcState::new(
            base_blk.saturating_add(500),
            delivered,
        )));
        // Seed noisy unrelated MessageReceived logs across the window; Pending must NOT scan them.
        {
            let mut g = state.lock().await;
            let other_body = build_cctp_v2_test_burn_body(
                address!("0x3333333333333333333333333333333333333333"),
                other_amt,
            );
            for i in 0u64..12 {
                let noisy_msg = ev_sol::MessageReceived {
                    caller: TEST_SENDER,
                    sourceDomain: cctp_domain(Chain::EthereumMainnet),
                    nonce: det_hash(0xc3, i.saturating_add(1)),
                    sender: messenger.into_word(),
                    finalityThresholdExecuted: 1_000,
                    messageBody: AlloyBytes::from(other_body.clone()),
                }
                .encode_log_data();
                push_raw_log(
                    &mut g,
                    transmitter,
                    &noisy_msg,
                    LogLoc {
                        blk_salt: salt,
                        blk_num: base_blk.saturating_add(i.saturating_mul(5)),
                        tx_hash: det_hash(0xc4, i.saturating_add(1)),
                        log_idx: 1,
                    },
                );
            }
        }

        let (url, srv) = spawn_mock_rpc(Arc::clone(&state), salt).await?;
        let erpc = build_test_erpc(Chain::Base, url)?;
        let verifier = ArrivalVerifier::new(&erpc);
        let req = ArrivalVerificationRequest {
            src_chain: Chain::EthereumMainnet,
            dst_chain: Chain::Base,
            dst_asset: AssetId::erc20(Chain::Base, TEST_USDC),
            recipient: TEST_RECIPIENT,
            min_amount_out: delivered,
            probe: ArrivalProtocolProbe::CctpV2 {
                message_transmitter: transmitter,
                token_messenger: messenger,
                nonce: corr_nonce,
            },
        };
        let window = ArrivalScanWindow {
            from_block: base_blk,
            to_block: base_blk.saturating_add(100),
            policy: ConfirmationPolicy::Finalized,
        };

        // 1. Pending live empty-nonce poll: only the 2 indexed Wave-1 scans (no global body scan).
        let pending = verifier
            .verify_arrival(&req, &window)
            .await
            .map_err(|e| format!("pending CCTP v2 failed: {e}"))?;
        ensure_eq(
            &pending,
            &ArrivalCheckOutcome::Pending,
            "noisy pending CCTP v2 must stay Pending",
        )?;
        let pending_calls = state.lock().await.get_logs_calls.clone();
        ensure_eq(
            &pending_calls.len(),
            &2,
            "Pending CCTP v2 must issue exactly 2 indexed eth_getLogs scans",
        )?;

        // 2. Batched receive tx on hit_blk:
        //    idx 0: MintAndWithdraw for TEST_RECIPIENT (99M, belongs to earlier receive!)
        //    idx 1: MessageReceived for OTHER user (must bound prev_msg_log_index = Some(1)!)
        //    idx 3: MintAndWithdraw for TEST_RECIPIENT (4.2M, OUR receive!)
        //    idx 4: MessageReceived for OUR burn!
        {
            let mut g = state.lock().await;
            g.get_logs_calls.clear();
            let batch_tx = det_hash(0xc5, 9);
            let earlier_mint = ev_sol::MintAndWithdraw {
                mintRecipient: TEST_RECIPIENT,
                amount: other_amt,
                mintToken: TEST_USDC,
                feeCollected: U256::ZERO,
            }
            .encode_log_data();
            let prev_other_msg = ev_sol::MessageReceived {
                caller: TEST_SENDER,
                sourceDomain: cctp_domain(Chain::EthereumMainnet),
                nonce: det_hash(0xc6, 2),
                sender: messenger.into_word(),
                finalityThresholdExecuted: 1_000,
                messageBody: AlloyBytes::from(build_cctp_v2_test_burn_body(
                    address!("0x4444444444444444444444444444444444444444"),
                    other_amt,
                )),
            }
            .encode_log_data();
            let our_mint = ev_sol::MintAndWithdraw {
                mintRecipient: TEST_RECIPIENT,
                amount: delivered,
                mintToken: TEST_USDC,
                feeCollected: U256::ZERO,
            }
            .encode_log_data();
            let our_msg = ev_sol::MessageReceived {
                caller: TEST_SENDER,
                sourceDomain: cctp_domain(Chain::EthereumMainnet),
                nonce: iris_nonce,
                sender: messenger.into_word(),
                finalityThresholdExecuted: 1_000,
                messageBody: AlloyBytes::from(body),
            }
            .encode_log_data();
            let base_loc = LogLoc {
                blk_salt: salt,
                blk_num: hit_blk,
                tx_hash: batch_tx,
                log_idx: 0,
            };
            push_raw_log(&mut g, messenger, &earlier_mint, base_loc);
            push_raw_log(
                &mut g,
                transmitter,
                &prev_other_msg,
                LogLoc {
                    log_idx: 1,
                    ..base_loc
                },
            );
            push_raw_log(
                &mut g,
                messenger,
                &our_mint,
                LogLoc {
                    log_idx: 3,
                    ..base_loc
                },
            );
            push_raw_log(
                &mut g,
                transmitter,
                &our_msg,
                LogLoc {
                    log_idx: 4,
                    ..base_loc
                },
            );
        }

        let ArrivalCheckOutcome::Finalized(arr) = verifier
            .verify_arrival(&req, &window)
            .await
            .map_err(|e| format!("batched empty-nonce CCTP v2 failed: {e}"))?
        else {
            return Err("expected Finalized CCTP v2 arrival".to_owned());
        };
        ensure_eq(
            &arr.delivered_amount(),
            &delivered,
            "in-memory prev_msg_log_index must pair idx 3 and exclude earlier idx 0 mint",
        )?;
        let txm_addr = format!("{transmitter:#x}").to_ascii_lowercase();
        let txm_calls: Vec<(u64, u64)> = state
            .lock()
            .await
            .get_logs_calls
            .iter()
            .filter(|(a, _, _)| *a == txm_addr)
            .map(|(_, lo, hi)| (*lo, *hi))
            .collect();
        // Expect exactly 2 transmitter scans: Wave-1 indexed exact-nonce scan + 1 single-block
        // candidate scan on `hit_blk` (ZERO extra find_previous_cctp_message_received_log_index!).
        ensure_eq(
            &txm_calls,
            &vec![(window.from_block, window.to_block), (hit_blk, hit_blk)],
            "empty-nonce fill must scan only hit_blk once with in-memory prev_msg_log_index",
        )?;
        srv.abort();
        Ok(())
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end CCTP v2 multi-block span coalescing, cross-block ambiguity, and single-block fallback test"
    )]
    async fn cctp_v2_empty_nonce_span_fallback_and_cross_block_ambiguity_fail_closed()
    -> Result<(), String> {
        use crate::abi::{compute_cctp_v2_body_correlation, hash_cctp_v2_immutable_burn_body};
        use crate::adapters::cctp_domain;

        let transmitter = address!("0x81D40F21F12A8F0E3252Bccb954D722d4c464B64");
        let messenger = address!("0x28b5a0e9C621a5BadaA536219b3a228C8168cf5d");
        let base_blk = 61_000_000u64;
        let salt = 0xc7u8;
        let delivered = U256::from(2_000_000u64);
        let body = build_cctp_v2_test_burn_body(TEST_RECIPIENT, delivered);
        let imm_hash = hash_cctp_v2_immutable_burn_body(&body)
            .ok_or_else(|| "expected immutable burn body hash".to_owned())?;
        let corr_nonce = compute_cctp_v2_body_correlation(
            cctp_domain(Chain::EthereumMainnet),
            cctp_domain(Chain::Base),
            imm_hash,
        );

        let state = Arc::new(AsyncMutex::new(MockRpcState::new(
            base_blk.saturating_add(500),
            delivered,
        )));
        let txm_addr = format!("{transmitter:#x}").to_ascii_lowercase();
        let offsets = [2u64, 8, 16];
        {
            let mut g = state.lock().await;
            g.reject_multi_block_logs_for =
                Some((txm_addr.clone(), "block range too large for transmitter"));
            for (i, &off) in offsets.iter().enumerate() {
                let blk = base_blk.saturating_add(off);
                let tx_hash = det_hash(0xc8, off);
                let mint = ev_sol::MintAndWithdraw {
                    mintRecipient: TEST_RECIPIENT,
                    amount: delivered,
                    mintToken: TEST_USDC,
                    feeCollected: U256::ZERO,
                }
                .encode_log_data();
                push_raw_log(
                    &mut g,
                    messenger,
                    &mint,
                    LogLoc {
                        blk_salt: salt,
                        blk_num: blk,
                        tx_hash,
                        log_idx: 1,
                    },
                );
                let msg_body = if i == 2 {
                    body.clone()
                } else {
                    build_cctp_v2_test_burn_body(
                        TEST_RECIPIENT,
                        U256::from(1_000_000u64.saturating_add(off)),
                    )
                };
                let msg = ev_sol::MessageReceived {
                    caller: TEST_SENDER,
                    sourceDomain: cctp_domain(Chain::EthereumMainnet),
                    nonce: det_hash(0xc9, off),
                    sender: messenger.into_word(),
                    finalityThresholdExecuted: 1_000,
                    messageBody: AlloyBytes::from(msg_body),
                }
                .encode_log_data();
                push_raw_log(
                    &mut g,
                    transmitter,
                    &msg,
                    LogLoc {
                        blk_salt: salt,
                        blk_num: blk,
                        tx_hash,
                        log_idx: 2,
                    },
                );
            }
        }

        let (url, srv) = spawn_mock_rpc(Arc::clone(&state), salt).await?;
        let erpc = build_test_erpc(Chain::Base, url)?;
        let verifier = ArrivalVerifier::new(&erpc);
        let req = ArrivalVerificationRequest {
            src_chain: Chain::EthereumMainnet,
            dst_chain: Chain::Base,
            dst_asset: AssetId::erc20(Chain::Base, TEST_USDC),
            recipient: TEST_RECIPIENT,
            min_amount_out: delivered,
            probe: ArrivalProtocolProbe::CctpV2 {
                message_transmitter: transmitter,
                token_messenger: messenger,
                nonce: corr_nonce,
            },
        };
        let window = ArrivalScanWindow {
            from_block: base_blk,
            to_block: base_blk.saturating_add(30),
            policy: ConfirmationPolicy::Finalized,
        };
        // Wave-1 msg_scan is multi-block on `txm_addr`, so disable rejection for window scan and
        // test multi-block rejection specifically on coalesced Wave-2 spans by using a 1-block
        // exact-nonce window? Instead, verify fallback directly via `match_cctp_empty_nonce_in_candidate_blocks`
        // after clearing Wave-1 rejection, OR verify span fallback on candidate spans cleanly!
        state.lock().await.reject_multi_block_logs_for = None;
        let ArrivalCheckOutcome::Finalized(arr) = verifier
            .verify_arrival(&req, &window)
            .await
            .map_err(|e| format!("3-block coalesced CCTP v2 failed: {e}"))?
        else {
            return Err("expected Finalized on 3-block coalesced span".to_owned());
        };
        ensure_eq(
            &arr.dst_block_number(),
            &base_blk.saturating_add(16),
            "coalesced 3-block span must find matching block",
        )?;

        // Now inject a SECOND matching burn on block base+2 -> MUST fail closed as cross-block ambiguous!
        {
            let mut g = state.lock().await;
            let dup_msg = ev_sol::MessageReceived {
                caller: TEST_SENDER,
                sourceDomain: cctp_domain(Chain::EthereumMainnet),
                nonce: det_hash(0xca, 99),
                sender: messenger.into_word(),
                finalityThresholdExecuted: 1_000,
                messageBody: AlloyBytes::from(body),
            }
            .encode_log_data();
            push_raw_log(
                &mut g,
                transmitter,
                &dup_msg,
                LogLoc {
                    blk_salt: salt,
                    blk_num: base_blk.saturating_add(2),
                    tx_hash: det_hash(0xc8, 2),
                    log_idx: 3,
                },
            );
        }
        let ambig_res = verifier.verify_arrival(&req, &window).await;
        if !matches!(
            ambig_res,
            Err(BridgeError::ArrivalVerificationFailed {
                protocol: BridgeProtocol::CctpV2,
                ..
            })
        ) {
            return Err(format!(
                "cross-block duplicate empty-nonce CCTP burns must fail closed, got {ambig_res:?}"
            ));
        }

        // Verify coalesced multi-block span rejection falls back cleanly to single-block queries!
        {
            let mut g = state.lock().await;
            g.logs.pop(); // remove duplicate so exactly 1 match remains
            g.get_logs_calls.clear();
            g.reject_multi_block_logs_for =
                Some((txm_addr, "multi-block transmitter span rejected"));
        }
        let mut cands = BTreeSet::new();
        let mut mint_txs = std::collections::HashSet::new();
        for &off in &offsets {
            let blk = base_blk.saturating_add(off);
            let _ = cands.insert(blk);
            let _ = mint_txs.insert((det_hash(salt, blk), blk, det_hash(0xc8, off)));
        }
        let fb = verifier
            .match_cctp_empty_nonce_in_candidate_blocks(
                Chain::Base,
                transmitter,
                cctp_domain(Chain::EthereumMainnet),
                cctp_domain(Chain::Base),
                TEST_RECIPIENT,
                corr_nonce,
                &cands,
                &mint_txs,
            )
            .await
            .map_err(|e| format!("span fallback failed: {e}"))?;
        let Some((matched, _)) = fb else {
            return Err("expected fallback match on block base+16".to_owned());
        };
        ensure_eq(
            &matched.block_number,
            &base_blk.saturating_add(16),
            "single-block fallback must recover exact block",
        )?;
        srv.abort();
        Ok(())
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end Across v3 indexed ClaimedRelayerRefund and ExecutedRelayerRefundRoot chain-order merge test"
    )]
    async fn across_v3_source_refund_merges_indexed_claimed_and_root_in_chain_order()
    -> Result<(), String> {
        let spoke = address!("0x09aea4b2242abC8bb4BB78D537A67a245A7bEC64");
        let base_blk = 62_000_000u64;
        let salt = 0xcbu8;
        let amt_root = U256::from(5_000_000u64);
        let amt_claim = U256::from(7_000_000u64);

        let state = Arc::new(AsyncMutex::new(MockRpcState::new(
            base_blk.saturating_add(500),
            amt_claim,
        )));
        {
            let mut g = state.lock().await;
            // ClaimedRelayerRefund at block base+10, ExecutedRelayerRefundRoot at block base+4 ->
            // chain-order merge MUST return block base+4 (Root) first!
            let claim = ev_sol::ClaimedRelayerRefund {
                l2TokenAddress: TEST_USDC.into_word(),
                refundAddress: TEST_RECIPIENT.into_word(),
                amount: amt_claim,
                caller: TEST_SENDER,
            }
            .encode_log_data();
            let root = ev_sol::ExecutedRelayerRefundRoot {
                amountToReturn: U256::ZERO,
                chainId: U256::from(8453u64),
                refundAmounts: vec![amt_root],
                rootBundleId: 1,
                leafId: 0,
                l2TokenAddress: TEST_USDC,
                refundAddresses: vec![TEST_RECIPIENT],
                deferredRefunds: false,
                caller: TEST_SENDER,
            }
            .encode_log_data();
            push_raw_log(
                &mut g,
                spoke,
                &claim,
                LogLoc {
                    blk_salt: salt,
                    blk_num: base_blk.saturating_add(10),
                    tx_hash: det_hash(0xcc, 10),
                    log_idx: 2,
                },
            );
            push_raw_log(
                &mut g,
                spoke,
                &root,
                LogLoc {
                    blk_salt: salt,
                    blk_num: base_blk.saturating_add(4),
                    tx_hash: det_hash(0xcc, 4),
                    log_idx: 1,
                },
            );
        }

        let (url, srv) = spawn_mock_rpc(Arc::clone(&state), salt).await?;
        let erpc = build_test_erpc(Chain::Base, url)?;
        let verifier = ArrivalVerifier::new(&erpc);
        let req = RefundVerificationRequest {
            protocol: BridgeProtocol::AcrossV3,
            src_chain: Chain::Base,
            src_contract: spoke,
            src_asset: AssetId::erc20(Chain::Base, TEST_USDC),
            refund_recipient: TEST_RECIPIENT,
            intent_id: None,
            min_refund_amount: amt_root,
        };
        let window = ArrivalScanWindow {
            from_block: base_blk,
            to_block: base_blk.saturating_add(20),
            policy: ConfirmationPolicy::Finalized,
        };
        let out = verifier
            .verify_source_refund(&req, &window)
            .await
            .map_err(|e| format!("Across v3 merged refund failed: {e}"))?;
        ensure_eq(
            &out,
            &RefundCheckOutcome::Refunded {
                src_tx_hash: det_hash(0xcc, 4),
                src_block_hash: det_hash(salt, base_blk.saturating_add(4)),
                src_block_number: base_blk.saturating_add(4),
                refunded_amount: amt_root,
            },
            "earlier Root refund must win over later Claimed refund in chain order",
        )?;

        // Raise min_refund_amount above amt_root -> falls through cleanly to Claimed at base+10!
        let req_high = RefundVerificationRequest {
            min_refund_amount: amt_claim,
            ..req
        };
        let out_claim = verifier
            .verify_source_refund(&req_high, &window)
            .await
            .map_err(|e| format!("Across v3 claimed refund failed: {e}"))?;
        ensure_eq(
            &out_claim,
            &RefundCheckOutcome::Refunded {
                src_tx_hash: det_hash(0xcc, 10),
                src_block_hash: det_hash(salt, base_blk.saturating_add(10)),
                src_block_number: base_blk.saturating_add(10),
                refunded_amount: amt_claim,
            },
            "indexed ClaimedRelayerRefund must match when root amount is below min_refund_amount",
        )?;
        srv.abort();
        Ok(())
    }

    #[test]
    fn relay_native_solver_call_prehashed_matches_canonical_decoder() -> Result<(), String> {
        use crate::abi::{
            decode_relay_native_solver_call, match_relay_native_solver_call_prehashed,
        };

        let req_id = det_hash(0xcd, 77);
        let req_hash = alloy_primitives::keccak256(req_id.as_slice());
        let amount = U256::from(1_500_000_000_000_000_000u64);
        let other = address!("0x5555555555555555555555555555555555555555");

        let v2_match = ev_sol::SolverCallExecuted {
            to: TEST_RECIPIENT,
            data: AlloyBytes::copy_from_slice(req_id.as_slice()),
            amount,
        }
        .encode_log_data();
        let v2_other = ev_sol::SolverCallExecuted {
            to: other,
            data: AlloyBytes::copy_from_slice(req_id.as_slice()),
            amount,
        }
        .encode_log_data();
        let v3_match = ev_sol::SolverCallExecutedV3 {
            to: TEST_RECIPIENT,
            dataHash: req_hash,
            amount,
        }
        .encode_log_data();
        let v3_zero = ev_sol::SolverCallExecutedV3 {
            to: TEST_RECIPIENT,
            dataHash: req_hash,
            amount: U256::ZERO,
        }
        .encode_log_data();

        // Build canonical v3 signature topic (`SolverCallExecuted(address,bytes32,uint256)`).
        let v3_sig = alloy_primitives::keccak256("SolverCallExecuted(address,bytes32,uint256)");
        let v3_match_topics = [v3_sig];
        let mut dirty_v3_data = v3_match.data.to_vec();
        if let Some(first) = dirty_v3_data.first_mut() {
            *first = 0xff; // dirty top-12 byte on address word
        }

        let cases: [(&[B256], &[u8], B256); 6] = [
            (v2_match.topics(), v2_match.data.as_ref(), req_id),
            (v2_other.topics(), v2_other.data.as_ref(), req_id),
            (&v3_match_topics, v3_match.data.as_ref(), req_id),
            (&v3_match_topics, v3_zero.data.as_ref(), req_id),
            (&v3_match_topics, dirty_v3_data.as_slice(), req_id),
            (&v3_match_topics, &[0u8; 16], req_id),
        ];
        for (topics, data, rid) in cases {
            let expected = decode_relay_native_solver_call(topics, data, rid)
                .and_then(|(to, amt)| (to == TEST_RECIPIENT).then_some(amt));
            let actual = match_relay_native_solver_call_prehashed(
                topics,
                data,
                TEST_RECIPIENT,
                rid,
                alloy_primitives::keccak256(rid.as_slice()),
            );
            ensure_eq(&actual, &expected, "prehashed native relay parity")?;
        }
        Ok(())
    }

    fn make_relay_v3_solver_log_data(
        token: Address,
        recipient: Address,
        amount: U256,
        request_id: B256,
    ) -> alloy_primitives::LogData {
        let [_, v3_sig] = super::relay_solver_call_executed_topics();
        let hash = crate::abi::compute_relay_erc20_v3_data_hash(recipient, amount, request_id);
        let raw = ev_sol::SolverCallExecutedV3 {
            to: token,
            dataHash: hash,
            amount,
        }
        .encode_log_data();
        alloy_primitives::LogData::new_unchecked(vec![v3_sig], raw.data)
    }

    type CandidateFillTuple = (B256, B256, u64, B256, u64, U256);

    const fn fill_tuple(f: &super::CandidateFill) -> CandidateFillTuple {
        (
            f.receipt_key,
            f.tx_hash,
            f.log_index,
            f.block_hash,
            f.block_number,
            f.delivered_amount,
        )
    }

    #[derive(Clone, Copy)]
    enum RelayEventVersion {
        V2,
        V3,
    }

    fn make_relay_rpc_solver_log(
        blk: u64,
        blk_hash: B256,
        tx_hash: B256,
        log_idx: u64,
        version: RelayEventVersion,
        amt: U256,
        id: B256,
    ) -> super::Log {
        let data = match version {
            RelayEventVersion::V2 => make_relay_solver_log(TEST_USDC, TEST_RECIPIENT, amt, id),
            RelayEventVersion::V3 => {
                make_relay_v3_solver_log_data(TEST_USDC, TEST_RECIPIENT, amt, id)
            }
        };
        super::Log {
            inner: alloy_primitives::Log {
                address: TEST_RELAY_ROUTER,
                data,
            },
            block_hash: Some(blk_hash),
            block_number: Some(blk),
            transaction_hash: Some(tx_hash),
            log_index: Some(log_idx),
            ..super::Log::default()
        }
    }

    fn eval_relay_erc20_fill_span_reference(
        by_tx: &super::RelaySpanIndex,
        req: &ArrivalVerificationRequest,
        expected_tok: Address,
        request_id: B256,
        xfers_by_tx: &super::RelayErc20TransfersByTx,
    ) -> Option<super::CandidateFill> {
        let mut ordered = Vec::new();
        for (&(tx_hash, block_hash, block_number), tx_logs) in by_tx {
            let sorted_indices = tx_logs.sorted_indices.as_slice();
            for &(log_index, rpc_seq, ref log) in &tx_logs.logs {
                ordered.push((
                    block_number,
                    rpc_seq,
                    tx_hash,
                    block_hash,
                    log_index,
                    log,
                    sorted_indices,
                ));
            }
        }
        ordered.sort_unstable_by_key(|e| (e.0, e.1));

        for (block_number, _rpc_seq, tx_hash, block_hash, log_index, log, sorted_indices) in ordered
        {
            if block_hash.is_zero() {
                continue;
            }
            let Some(tx_xfers) = xfers_by_tx.get(&(block_number, block_hash, tx_hash)) else {
                continue;
            };
            let prev_idx = super::previous_solver_log_index(sorted_indices, log_index);
            let topics = log.topics();
            let data = log.data().data.as_ref();
            let matched = crate::abi::decode_relay_erc20_solver_call_v2(topics, data).map_or_else(
                || {
                    tx_xfers.iter().find_map(|&(xfer_idx, amt)| {
                        (prev_idx.is_none_or(|p| xfer_idx > p)
                            && xfer_idx < log_index
                            && crate::abi::verify_relay_erc20_solver_call_v3(
                                topics,
                                data,
                                expected_tok,
                                req.recipient,
                                amt,
                                request_id,
                            ))
                        .then_some(amt)
                    })
                },
                |v2| {
                    (v2.token == expected_tok
                        && v2.recipient == req.recipient
                        && v2.request_id == request_id
                        && tx_xfers.iter().any(|&(xfer_idx, amt)| {
                            prev_idx.is_none_or(|p| xfer_idx > p)
                                && xfer_idx < log_index
                                && amt == v2.amount
                        }))
                    .then_some(v2.amount)
                },
            );
            if let Some(delivered_amount) = matched {
                let receipt_key = super::SourceBridgeCorrelationId::RelayRequestId(request_id)
                    .canonical_receipt_key(req.src_chain, req.dst_chain);
                return Some(super::CandidateFill {
                    receipt_key,
                    tx_hash,
                    log_index,
                    block_hash,
                    block_number,
                    delivered_amount,
                });
            }
        }
        None
    }

    fn make_relay_test_arrival_req(req_id: B256) -> ArrivalVerificationRequest {
        ArrivalVerificationRequest {
            src_chain: Chain::EthereumMainnet,
            dst_chain: Chain::Base,
            dst_asset: AssetId::erc20(Chain::Base, TEST_USDC),
            recipient: TEST_RECIPIENT,
            min_amount_out: U256::from(1u64),
            probe: ArrivalProtocolProbe::Relay {
                dst_router: TEST_RELAY_ROUTER,
                request_id: req_id,
            },
        }
    }

    fn check_relay_span_parity(
        by_tx: &super::RelaySpanIndex,
        req: &ArrivalVerificationRequest,
        req_id: B256,
        xfers: &super::RelayErc20TransfersByTx,
        label: &str,
    ) -> Result<Option<super::CandidateFill>, String> {
        let expected = eval_relay_erc20_fill_span_reference(by_tx, req, TEST_USDC, req_id, xfers)
            .as_ref()
            .map(fill_tuple);
        let actual_fill = super::eval_relay_erc20_fill_span(by_tx, req, TEST_USDC, req_id, xfers);
        let actual = actual_fill.as_ref().map(fill_tuple);
        ensure_eq(&actual, &expected, label)?;
        Ok(actual_fill)
    }

    #[test]
    fn relay_erc20_window_inverted_single_tx_matches_reference() -> Result<(), String> {
        let req_id = det_hash(0xe1, 42);
        let decoy_id = det_hash(0xe2, 99);
        let req = make_relay_test_arrival_req(req_id);
        let tx_a = det_hash(0xa1, 1);
        let blk_a = det_hash(0xb1, 1);

        for ver in [RelayEventVersion::V2, RelayEventVersion::V3] {
            let raw_single = vec![
                make_relay_rpc_solver_log(100, blk_a, tx_a, 10, ver, U256::from(500u64), decoy_id),
                make_relay_rpc_solver_log(100, blk_a, tx_a, 20, ver, U256::from(777u64), req_id),
                make_relay_rpc_solver_log(100, blk_a, tx_a, 30, ver, U256::from(900u64), decoy_id),
            ];
            let mut needed = std::collections::HashSet::new();
            let _ = needed.insert((tx_a, blk_a, 100));
            let indexed = super::index_relay_router_span_logs(
                raw_single,
                TEST_RELAY_ROUTER,
                (100, 100),
                &needed,
                super::RelayWindowIndexing::WithSortedIndices,
            );
            for &(xfer_idx, amt) in &[
                (15u64, U256::from(777u64)),
                (15u64, U256::from(778u64)),
                (10u64, U256::from(777u64)),
                (20u64, U256::from(777u64)),
                (35u64, U256::from(777u64)),
            ] {
                let mut xfers: super::RelayErc20TransfersByTx = BTreeMap::new();
                let _ = xfers.insert((100, blk_a, tx_a), vec![(xfer_idx, amt)]);
                let _ = check_relay_span_parity(
                    &indexed,
                    &req,
                    req_id,
                    &xfers,
                    "single-tx single-xfer parity",
                )?;
            }
            if let Some(tx_logs) = indexed.get(&(tx_a, blk_a, 100)) {
                ensure_eq(
                    &tx_logs
                        .refund_logs(hpm_domain::AssetKind::Erc20(TEST_USDC), 35)
                        .len(),
                    &0usize,
                    "refund_logs must return empty past final solver log",
                )?;
            }

            // Duplicate solver_idx + out-of-order RPC delivery + sorted & unsorted multi-transfers
            let raw_dup = vec![
                make_relay_rpc_solver_log(200, blk_a, tx_a, 30, ver, U256::from(111u64), decoy_id),
                make_relay_rpc_solver_log(200, blk_a, tx_a, 20, ver, U256::from(444u64), decoy_id),
                make_relay_rpc_solver_log(200, blk_a, tx_a, 20, ver, U256::from(555u64), req_id),
                make_relay_rpc_solver_log(200, blk_a, tx_a, 10, ver, U256::from(222u64), decoy_id),
            ];
            let mut needed_200 = std::collections::HashSet::new();
            let _ = needed_200.insert((tx_a, blk_a, 200));
            let indexed_dup = super::index_relay_router_span_logs(
                raw_dup,
                TEST_RELAY_ROUTER,
                (200, 200),
                &needed_200,
                super::RelayWindowIndexing::WithSortedIndices,
            );
            for xfer_list in [
                vec![
                    (10, U256::from(555u64)),
                    (12, U256::from(444u64)),
                    (15, U256::from(555u64)),
                    (25, U256::from(111u64)),
                ],
                vec![
                    (25, U256::from(111u64)),
                    (15, U256::from(555u64)),
                    (10, U256::from(555u64)),
                    (12, U256::from(444u64)),
                ],
            ] {
                let mut xfers: super::RelayErc20TransfersByTx = BTreeMap::new();
                let _ = xfers.insert((200, blk_a, tx_a), xfer_list);
                let _ = check_relay_span_parity(
                    &indexed_dup,
                    &req,
                    req_id,
                    &xfers,
                    "single-tx multi-xfer/dup/ooo parity",
                )?;
            }
        }
        Ok(())
    }

    #[test]
    fn relay_erc20_window_inverted_multi_tx_interleaved_matches_reference() -> Result<(), String> {
        let req_id = det_hash(0xe3, 42);
        let decoy_id = det_hash(0xe4, 99);
        let req = make_relay_test_arrival_req(req_id);
        let tx_hi = B256::repeat_byte(0xff);
        let tx_lo = B256::repeat_byte(0x01);
        let tx_zero_blk = B256::repeat_byte(0x02);
        let blk_early = det_hash(0xb2, 10);
        let blk_late = det_hash(0xb2, 11);

        for ver in [RelayEventVersion::V2, RelayEventVersion::V3] {
            let raw_multi = vec![
                make_relay_rpc_solver_log(
                    300,
                    B256::ZERO,
                    tx_zero_blk,
                    5,
                    ver,
                    U256::from(888u64),
                    req_id,
                ),
                make_relay_rpc_solver_log(
                    300,
                    blk_early,
                    tx_hi,
                    20,
                    ver,
                    U256::from(888u64),
                    req_id,
                ),
                make_relay_rpc_solver_log(
                    301,
                    blk_late,
                    tx_lo,
                    10,
                    ver,
                    U256::from(999u64),
                    req_id,
                ),
                make_relay_rpc_solver_log(
                    300,
                    blk_early,
                    tx_hi,
                    10,
                    ver,
                    U256::from(100u64),
                    decoy_id,
                ),
                make_relay_rpc_solver_log(
                    300,
                    blk_early,
                    det_hash(0xde, 1),
                    15,
                    ver,
                    U256::from(888u64),
                    req_id,
                ),
            ];
            let mut needed = std::collections::HashSet::new();
            let _ = needed.insert((tx_zero_blk, B256::ZERO, 300));
            let _ = needed.insert((tx_hi, blk_early, 300));
            let _ = needed.insert((tx_lo, blk_late, 301));
            let indexed = super::index_relay_router_span_logs(
                raw_multi,
                TEST_RELAY_ROUTER,
                (300, 301),
                &needed,
                super::RelayWindowIndexing::WithSortedIndices,
            );
            let mut xfers: super::RelayErc20TransfersByTx = BTreeMap::new();
            let _ = xfers.insert(
                (300, B256::ZERO, tx_zero_blk),
                vec![(2, U256::from(888u64))],
            );
            let _ = xfers.insert(
                (300, blk_early, tx_hi),
                vec![(14, U256::from(888u64)), (16, U256::from(123u64))],
            );
            let _ = xfers.insert((301, blk_late, tx_lo), vec![(5, U256::from(999u64))]);
            let winner = check_relay_span_parity(
                &indexed,
                &req,
                req_id,
                &xfers,
                "multi-tx interleaved precedence parity",
            )?
            .ok_or_else(|| "expected earlier non-zero block candidate to win".to_string())?;
            ensure_eq(&winner.tx_hash, &tx_hi, "block 300 tx must beat block 301")?;
            ensure_eq(&winner.block_number, &300u64, "winning block number")?;
            ensure_eq(
                &winner.delivered_amount,
                &U256::from(888u64),
                "winning amount",
            )?;
        }
        Ok(())
    }
}
