//! 100% RPC-only [`ArrivalVerifier`] verifying cross-chain destination fills and canonical source
//! refunds exclusively through [`hpm_rpc::ErpcClient`] (`SPEC-07 §4`, `ADR-001`).
//!
//! Zero external bridge explorer / relayer / Iris HTTP APIs are EVER called: every fill, storage
//! slot/view probe (`usedNonces`, `delivered`, `successfulMessages`), balance delta, and finality
//! confirmation check is pinned strictly to canonical EIP-1898 block headers.

use std::borrow::Cow;

use alloy_eips::BlockNumberOrTag;
use alloy_primitives::{Address, B256, U256};
use alloy_rpc_types_eth::Log;
use hpm_domain::{AssetId, AssetKind, Chain};
use hpm_rpc::{ErpcClient, LogScanRequest, RpcError, SnapshotHeader};
use serde::{Deserialize, Serialize};

use crate::abi::{
    across_fill_event_topics, across_refund_event_topics, ccip_execution_state_changed_topic,
    cctp_message_received_topic, cctp_mint_and_withdraw_topic, decode_across_fill_log,
    decode_across_refund_for_recipient, decode_bool_return, decode_ccip_execution_state,
    decode_cctp_message_received, decode_cctp_mint_and_withdraw, decode_erc20_transfer,
    decode_everclear_event, decode_hyperlane_process_id, decode_hyperlane_received_transfer,
    decode_op_bridge_finalized, decode_op_relayed_message, decode_relay_native_transfer,
    decode_stargate_oft_received, decode_superchain_relay_erc20, decode_u256_return,
    encode_cctp_v2_used_nonces, encode_erc20_balance_of, encode_hyperlane_delivered,
    encode_op_successful_messages, erc20_transfer_topic, everclear_fill_event_topics,
    hyperlane_process_id_topic, hyperlane_received_transfer_topic, op_bridge_finalized_topics,
    op_relayed_message_topic, relay_solver_native_transfer_topic, stargate_oft_received_topic,
    superchain_relay_erc20_topic,
};
use crate::adapters::{
    BridgeProtocol, cctp_domain, compute_global_receipt_key, hyperlane_domain, layerzero_eid,
};
use crate::error::BridgeError;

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
    /// Circle CCTP v2 `MessageReceived` + `MintAndWithdraw` + `usedNonces(sourceAndNonce) == 1`.
    CctpV2 {
        /// Destination `MessageTransmitterV2` address.
        message_transmitter: Address,
        /// Destination `TokenMessengerV2` address.
        token_messenger: Address,
        /// Canonical CCTP v2 `bytes32` message nonce.
        nonce: B256,
        /// Exact `keccak256(abi.encodePacked(sourceDomain, nonce))` key queried via `usedNonces`.
        source_and_nonce_key: B256,
    },
    /// Stargate v2 `OFTReceived` on destination `StargateV2Pool`.
    StargateV2 {
        /// Destination `StargateV2Pool` address.
        dst_pool: Address,
        /// `LayerZero` v2 message GUID.
        guid: B256,
    },
    /// Chainlink CCIP `ExecutionStateChanged(state=2 SUCCESS / state=3 FAILURE)` on dst `OffRamp`.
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
    /// Relay v2 solver fill (`SolverNativeTransfer` or ERC-20 `Transfer` to recipient).
    Relay {
        /// Destination `RelayRouter` address.
        dst_router: Address,
    },
    /// Hyperlane `ReceivedTransferRemote` + `Mailbox.delivered(message_id) == true`.
    Hyperlane {
        /// Destination Hyperlane Warp Route address.
        dst_warp_route: Address,
        /// Destination Hyperlane `Mailbox` address.
        dst_mailbox: Address,
        /// Canonical Hyperlane `messageId`.
        message_id: B256,
    },
    /// `SuperchainERC20` `RelayERC20` + `RelayedMessage` + `successfulMessages(msg_hash) == true`.
    SuperchainErc20 {
        /// Destination `SuperchainTokenBridge` (`0x4200...0028`).
        token_bridge: Address,
        /// Destination `L2ToL2CrossDomainMessenger` (`0x4200...0023`).
        messenger: Address,
        /// Expected cross-L2 message hash.
        expected_msg_hash: B256,
    },
    /// Native OP Stack `ERC20BridgeFinalized` / `ETHBridgeFinalized` (+ optional
    /// `CrossDomainMessenger.successfulMessages`).
    NativeOpStack {
        /// Destination `L1StandardBridge` or `L2StandardBridge`.
        dst_bridge: Address,
        /// Destination `CrossDomainMessenger`.
        messenger: Address,
        /// Optional expected cross-domain message hash.
        expected_msg_hash: Option<B256>,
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

/// Verified finalized destination arrival evidence suitable for atomic `redb` CAS credit
/// reservation in [`crate::CrossChainSagaStore`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct VerifiedArrival {
    /// Bridge protocol verified.
    pub protocol: BridgeProtocol,
    /// Destination chain.
    pub dst_chain: Chain,
    /// Canonical global cross-saga receipt key (`receipt_res` CAS key).
    pub receipt_key: B256,
    /// Destination fill transaction hash.
    pub dst_tx_hash: B256,
    /// Destination fill log index.
    pub dst_log_index: u64,
    /// Canonical finalized destination block hash.
    pub dst_block_hash: B256,
    /// Canonical finalized destination block height.
    pub dst_block_number: u64,
    /// Actual verified delivered amount on destination chain (`>= min_amount_out`).
    pub delivered_amount: U256,
    /// Verified destination recipient address.
    pub recipient: Address,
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
    ObservedUnfinalized {
        /// Observed destination block hash (tracked for reorg detection).
        dst_block_hash: B256,
        /// Observed destination block height.
        dst_block_number: u64,
        /// Observed delivered amount.
        observed_amount: U256,
        /// Canonical global receipt key.
        receipt_key: B256,
    },
    /// Fill verified canonically at required finality/depth AND pinned storage/balance checks
    /// passed! Ready for atomic `redb` `receipt_res` CAS reservation.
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
    /// Optional canonical intent ID (required for Everclear).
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
        if req.dst_asset.chain != req.dst_chain {
            return Err(BridgeError::ArrivalVerificationFailed {
                protocol,
                detail: Cow::Borrowed("dst_asset chain disagrees with dst_chain"),
            });
        }
        if req.recipient.is_zero() || req.min_amount_out.is_zero() {
            return Err(BridgeError::ArrivalVerificationFailed {
                protocol,
                detail: Cow::Borrowed("recipient and min_amount_out must be non-zero"),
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

        let candidate = match self.find_candidate_fill(req, window).await? {
            FillScanResult::Pending => return Ok(ArrivalCheckOutcome::Pending),
            FillScanResult::NeedsManualRelay(reason) => {
                return Ok(ArrivalCheckOutcome::NeedsManualRelay { protocol, reason });
            }
            FillScanResult::Found(fill) => fill,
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
        self.verify_protocol_storage_probes(req, &log_header)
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
        if anchor_header.block_number < required_head {
            return Ok(ArrivalCheckOutcome::ObservedUnfinalized {
                dst_block_hash: candidate.block_hash,
                dst_block_number: candidate.block_number,
                observed_amount: candidate.delivered_amount,
                receipt_key: candidate.receipt_key,
            });
        }

        Ok(ArrivalCheckOutcome::Finalized(VerifiedArrival {
            protocol,
            dst_chain: req.dst_chain,
            receipt_key: candidate.receipt_key,
            dst_tx_hash: candidate.tx_hash,
            dst_log_index: candidate.log_index,
            dst_block_hash: candidate.block_hash,
            dst_block_number: candidate.block_number,
            delivered_amount: candidate.delivered_amount,
            recipient: req.recipient,
        }))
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
                source_and_nonce_key,
            } => {
                self.scan_cctp_v2_fill(
                    req,
                    window,
                    message_transmitter,
                    token_messenger,
                    nonce,
                    source_and_nonce_key,
                )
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
            ArrivalProtocolProbe::Relay { dst_router } => {
                self.scan_relay_fill(req, window, dst_router).await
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
                expected_msg_hash,
            } => {
                self.scan_superchain_fill(req, window, token_bridge, messenger, expected_msg_hash)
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
            if let AssetKind::Erc20(expected_tok) = req.dst_asset.kind
                && decoded.output_token != expected_tok
            {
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
        source_and_nonce_key: B256,
    ) -> Result<FillScanResult, BridgeError> {
        let AssetKind::Erc20(expected_usdc) = req.dst_asset.kind else {
            return Err(BridgeError::ArrivalVerificationFailed {
                protocol: BridgeProtocol::CctpV2,
                detail: Cow::Borrowed("CCTP v2 destination asset must be ERC-20 USDC"),
            });
        };

        let mut msg_scan = LogScanRequest::new(req.dst_chain, window.from_block, window.to_block);
        msg_scan.addresses.push(message_transmitter);
        msg_scan.topics[0] = Some(vec![cctp_message_received_topic()]);
        msg_scan.topics[2] = Some(vec![nonce]);

        let msg_logs = self.erpc.get_logs_adaptive(&msg_scan).await?;
        let expected_src_domain = cctp_domain(req.src_chain);

        let mut matched_tx: Option<(B256, u64, B256)> = None;
        for log in &msg_logs {
            if log.removed || log.address() != message_transmitter {
                continue;
            }
            let Some((block_hash, block_number, tx_hash, _)) = extract_log_meta(log) else {
                continue;
            };
            let decoded = decode_cctp_message_received(log.topics(), log.data().data.as_ref())?;
            if decoded.source_domain == expected_src_domain && decoded.nonce == nonce {
                matched_tx = Some((block_hash, block_number, tx_hash));
                break;
            }
        }
        let Some((msg_block_hash, msg_block_num, msg_tx_hash)) = matched_tx else {
            return Ok(FillScanResult::Pending);
        };

        // Require matching MintAndWithdraw in the EXACT SAME block & transaction!
        let mut mint_scan = LogScanRequest::new(req.dst_chain, msg_block_num, msg_block_num);
        mint_scan.addresses.push(token_messenger);
        mint_scan.topics[0] = Some(vec![cctp_mint_and_withdraw_topic()]);
        mint_scan.topics[1] = Some(vec![req.recipient.into_word()]);
        mint_scan.topics[2] = Some(vec![expected_usdc.into_word()]);

        let mint_logs = self.erpc.get_logs_adaptive(&mint_scan).await?;
        for log in &mint_logs {
            if log.removed || log.address() != token_messenger {
                continue;
            }
            let Some((block_hash, block_number, tx_hash, log_index)) = extract_log_meta(log) else {
                continue;
            };
            if tx_hash != msg_tx_hash || block_hash != msg_block_hash {
                continue;
            }
            let mint = decode_cctp_mint_and_withdraw(log.topics(), log.data().data.as_ref())?;
            if mint.mint_recipient != req.recipient || mint.mint_token != expected_usdc {
                return Err(BridgeError::ArrivalVerificationFailed {
                    protocol: BridgeProtocol::CctpV2,
                    detail: Cow::Borrowed("CCTP v2 MintAndWithdraw recipient or token mismatch"),
                });
            }
            let receipt_key = compute_global_receipt_key(
                BridgeProtocol::CctpV2,
                req.src_chain,
                req.dst_chain,
                source_and_nonce_key.as_slice(),
            );
            return Ok(FillScanResult::Found(CandidateFill {
                receipt_key,
                tx_hash,
                log_index,
                block_hash,
                block_number,
                delivered_amount: mint.amount,
            }));
        }

        Err(BridgeError::ArrivalVerificationFailed {
            protocol: BridgeProtocol::CctpV2,
            detail: Cow::Borrowed(
                "MessageReceived observed without matching MintAndWithdraw in same transaction",
            ),
        })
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
        let mut scan = LogScanRequest::new(req.dst_chain, window.from_block, window.to_block);
        scan.addresses.push(off_ramp);
        scan.topics[0] = Some(vec![ccip_execution_state_changed_topic()]);
        scan.topics[2] = Some(vec![message_id]);

        let logs = self.erpc.get_logs_adaptive(&scan).await?;
        for log in &logs {
            if log.removed || log.address() != off_ramp {
                continue;
            }
            let Some((block_hash, block_number, tx_hash, log_index)) = extract_log_meta(log) else {
                continue;
            };
            let ev = decode_ccip_execution_state(log.topics(), log.data().data.as_ref())?;
            if ev.message_id != message_id {
                continue;
            }
            match ev.state {
                2 => {
                    // SUCCESS — require a real same-tx ERC-20 Transfer into recipient (never fabricate!).
                    let delivered = self
                        .scan_same_tx_erc20_credit(
                            BridgeProtocol::ChainlinkCcip,
                            req.dst_chain,
                            block_number,
                            tx_hash,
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
                    let receipt_key = compute_global_receipt_key(
                        BridgeProtocol::ChainlinkCcip,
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
                        delivered_amount: delivered,
                    }));
                }
                3 => {
                    return Ok(FillScanResult::NeedsManualRelay(Cow::Borrowed(
                        "Chainlink CCIP OffRamp emitted ExecutionStateChanged(state=3 FAILURE); manual execute required",
                    )));
                }
                _ => {
                    return Err(BridgeError::ArrivalVerificationFailed {
                        protocol: BridgeProtocol::ChainlinkCcip,
                        detail: Cow::Owned(format!(
                            "CCIP ExecutionStateChanged emitted non-terminal state {}",
                            ev.state
                        )),
                    });
                }
            }
        }
        Ok(FillScanResult::Pending)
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
    ) -> Result<FillScanResult, BridgeError> {
        let mut scan = LogScanRequest::new(req.dst_chain, window.from_block, window.to_block);
        match req.dst_asset.kind {
            AssetKind::Native => {
                scan.addresses.push(dst_router);
                scan.topics[0] = Some(vec![relay_solver_native_transfer_topic()]);
            }
            AssetKind::Erc20(tok) => {
                scan.addresses.push(tok);
                scan.topics[0] = Some(vec![erc20_transfer_topic()]);
                scan.topics[2] = Some(vec![req.recipient.into_word()]);
            }
        }
        let logs = self.erpc.get_logs_adaptive(&scan).await?;
        for log in &logs {
            if log.removed {
                continue;
            }
            let Some((block_hash, block_number, tx_hash, log_index)) = extract_log_meta(log) else {
                continue;
            };
            let (to, amt) = match req.dst_asset.kind {
                AssetKind::Native => {
                    if log.address() != dst_router {
                        continue;
                    }
                    decode_relay_native_transfer(log.topics(), log.data().data.as_ref())?
                }
                AssetKind::Erc20(_) => {
                    if log.topics().first() != Some(&erc20_transfer_topic()) {
                        continue;
                    }
                    let (from, to, amt) = decode_erc20_transfer(
                        BridgeProtocol::Relay,
                        log.topics(),
                        log.data().data.as_ref(),
                    )?;
                    if to != req.recipient {
                        continue;
                    }
                    // Bind ERC-20 fill strictly to dst_router (direct transfer or same-tx router log).
                    let router_bound = from == dst_router
                        || self
                            .tx_has_contract_log(req.dst_chain, block_number, tx_hash, dst_router)
                            .await?;
                    if !router_bound {
                        continue;
                    }
                    (to, amt)
                }
            };
            if to != req.recipient {
                continue;
            }
            let mut key_bytes = [0u8; 40];
            let (h_part, i_part) = key_bytes.split_at_mut(32);
            h_part.copy_from_slice(tx_hash.as_slice());
            i_part.copy_from_slice(&log_index.to_be_bytes());
            let receipt_key = compute_global_receipt_key(
                BridgeProtocol::Relay,
                req.src_chain,
                req.dst_chain,
                &key_bytes,
            );
            return Ok(FillScanResult::Found(CandidateFill {
                receipt_key,
                tx_hash,
                log_index,
                block_hash,
                block_number,
                delivered_amount: amt,
            }));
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
        expected_msg_hash: B256,
    ) -> Result<FillScanResult, BridgeError> {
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
            if token != expected_tok || to != req.recipient || source != req.src_chain.chain_id().0
            {
                continue;
            }
            // Verify RelayedMessage on L2ToL2CrossDomainMessenger in same block & tx.
            let mut mscan = LogScanRequest::new(req.dst_chain, block_number, block_number);
            mscan.addresses.push(messenger);
            mscan.topics[0] = Some(vec![op_relayed_message_topic()]);
            mscan.topics[1] = Some(vec![expected_msg_hash]);
            let mlogs = self.erpc.get_logs_adaptive(&mscan).await?;
            let msg_matched = mlogs.iter().any(|ml| {
                !ml.removed
                    && ml.address() == messenger
                    && ml.transaction_hash == Some(tx_hash)
                    && decode_op_relayed_message(
                        BridgeProtocol::SuperchainErc20,
                        ml.topics(),
                        ml.data().data.as_ref(),
                    )
                    .ok()
                        == Some(expected_msg_hash)
            });
            if !msg_matched {
                return Err(BridgeError::ArrivalVerificationFailed {
                    protocol: BridgeProtocol::SuperchainErc20,
                    detail: Cow::Borrowed(
                        "RelayERC20 observed without matching RelayedMessage in same transaction",
                    ),
                });
            }
            let receipt_key = compute_global_receipt_key(
                BridgeProtocol::SuperchainErc20,
                req.src_chain,
                req.dst_chain,
                expected_msg_hash.as_slice(),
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

    async fn scan_native_op_stack_fill(
        &self,
        req: &ArrivalVerificationRequest,
        window: &ArrivalScanWindow,
        dst_bridge: Address,
        messenger: Address,
        expected_msg_hash: Option<B256>,
    ) -> Result<FillScanResult, BridgeError> {
        let required_relayed_txs = match expected_msg_hash {
            Some(msg_hash) => {
                let txs = self
                    .scan_relayed_message_txs(req.dst_chain, window, messenger, msg_hash)
                    .await?;
                if txs.is_empty() {
                    return Ok(FillScanResult::Pending);
                }
                Some(txs)
            }
            None => None,
        };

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
            if let Some(relayed_txs) = &required_relayed_txs
                && !relayed_txs.contains(&(block_number, tx_hash))
            {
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
            let key_source = expected_msg_hash.unwrap_or(tx_hash);
            let receipt_key = compute_global_receipt_key(
                BridgeProtocol::NativeOpStack,
                req.src_chain,
                req.dst_chain,
                key_source.as_slice(),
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

    async fn tx_has_contract_log(
        &self,
        chain: Chain,
        block_number: u64,
        tx_hash: B256,
        contract: Address,
    ) -> Result<bool, BridgeError> {
        let mut scan = LogScanRequest::new(chain, block_number, block_number);
        scan.addresses.push(contract);
        let logs = self.erpc.get_logs_adaptive(&scan).await?;
        Ok(logs
            .iter()
            .any(|l| !l.removed && l.address() == contract && l.transaction_hash == Some(tx_hash)))
    }

    async fn scan_same_tx_erc20_credit(
        &self,
        protocol: BridgeProtocol,
        dst_chain: Chain,
        block_number: u64,
        tx_hash: B256,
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
            if log.removed || log.transaction_hash != Some(tx_hash) {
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
    ) -> Result<(), BridgeError> {
        match req.probe {
            ArrivalProtocolProbe::CctpV2 {
                message_transmitter,
                source_and_nonce_key,
                ..
            } => {
                let raw = self
                    .erpc
                    .eth_call_pinned(
                        pinned_header,
                        message_transmitter,
                        encode_cctp_v2_used_nonces(source_and_nonce_key),
                    )
                    .await?;
                let used = decode_u256_return(BridgeProtocol::CctpV2, raw.as_ref())?;
                if used != U256::from(1u64) {
                    return Err(BridgeError::ArrivalVerificationFailed {
                        protocol: BridgeProtocol::CctpV2,
                        detail: Cow::Owned(format!(
                            "CCTP v2 usedNonces(sourceAndNonce) returned {used}, expected 1"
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
                expected_msg_hash: Some(msg_hash),
                ..
            } => {
                self.verify_bool_probe(
                    BridgeProtocol::NativeOpStack,
                    pinned_header,
                    messenger,
                    encode_op_successful_messages(msg_hash),
                    "CrossDomainMessenger.successfulMessages(msg_hash) is false",
                )
                .await?;
            }
            ArrivalProtocolProbe::AcrossV3 { .. }
            | ArrivalProtocolProbe::StargateV2 { .. }
            | ArrivalProtocolProbe::ChainlinkCcip { .. }
            | ArrivalProtocolProbe::Everclear { .. }
            | ArrivalProtocolProbe::Relay { .. }
            | ArrivalProtocolProbe::NativeOpStack {
                expected_msg_hash: None,
                ..
            } => {}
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
}

enum FillScanResult {
    Pending,
    NeedsManualRelay(Cow<'static, str>),
    Found(CandidateFill),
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
            scan.addresses.push(req.src_contract);
            scan.topics[0] = Some(everclear_fill_event_topics().to_vec());
            if let Some(id) = req.intent_id {
                scan.topics[1] = Some(vec![id]);
            }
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
            let AssetKind::Erc20(token) = req.src_asset.kind else {
                return Ok(None);
            };
            decode_across_refund_for_recipient(
                log.topics(),
                log.data().data.as_ref(),
                token,
                req.refund_recipient,
            )
        }
        BridgeProtocol::Everclear => {
            let ev = decode_everclear_event(log.topics(), log.data().data.as_ref())?;
            let id_ok = req.intent_id.is_none_or(|id| ev.intent_id == id);
            let asset_ok = matches!(req.src_asset.kind, AssetKind::Erc20(t) if t == ev.asset);
            let recipient_ok = ev.recipient == req.refund_recipient;
            Ok((id_ok && asset_ok && recipient_ok).then_some(ev.amount))
        }
        BridgeProtocol::Relay => match req.src_asset.kind {
            AssetKind::Erc20(_) => {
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

fn extract_log_meta(log: &Log) -> Option<(B256, u64, B256, u64)> {
    Some((
        log.block_hash?,
        log.block_number?,
        log.transaction_hash?,
        log.log_index?,
    ))
}
