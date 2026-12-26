#![doc = include_str!("../README.md")]

//! Closed-enum cross-chain bridge adapters (all 9 `SPEC-07` protocols), 100% RPC-only
//! [`ArrivalVerifier`], and durable ACID `redb` [`CrossChainSagaStore`] with 1:1 parity to
//! `verification/tla/CrossChainSaga.tla` (`FC-07`).
//!
//! Strictly enforces:
//! - Zero first-party `dyn`, zero `unsafe`, zero `f32`/`f64`, zero non-test panics/unwraps/`as`
//! - Zero third-party HTTP bridge status APIs (100% RPC-only via [`hpm_rpc::ErpcClient`])
//! - Attestation-honest Circle CCTP v2 semantics (irreversible burn -> `NeedsManualRelay`, NEVER
//!   claiming automatic source refund!)
//! - Single-transaction `redb` global cross-saga `receipt_res` CAS guaranteeing at-most-once
//!   destination credit reservation across concurrent sagas and workers.

#![deny(clippy::arithmetic_side_effects)]

use hpm_execution_ir as _;

pub mod abi;
pub mod adapters;
pub mod error;
pub mod saga;
pub mod verifier;

pub use abi::{
    AcrossV3DepositParams, CCTP_V2_BURN_MESSAGE_MIN_LEN, CcipSendParams, CctpV2BurnParams,
    DecodedAcrossFill, DecodedAcrossSourceDeposit, DecodedCcipExecutionState,
    DecodedCcipSourceSend, DecodedCctpMessageReceived, DecodedCctpMintAndWithdraw,
    DecodedCctpSourceMessage, DecodedEverclearEvent, DecodedEverclearSourceIntent,
    DecodedOftReceived, DecodedOpBridgeFinalized, DecodedRelayErc20Fulfillment,
    DecodedSuperchainRelayedMessage, DecodedSuperchainSentMessage, EverclearIntentParams,
    StargateV2SendParams, across_fill_event_topics, across_refund_event_topics, address_to_b256,
    b256_to_address_strict, ccip_execution_state_changed_topic,
    ccip_execution_state_changed_topics, ccip_v16_execution_state_changed_topic,
    cctp_message_received_topic, cctp_mint_and_withdraw_topic, compute_cctp_v2_body_correlation,
    compute_relay_erc20_v3_data_hash, decode_across_fill_log, decode_across_refund_for_recipient,
    decode_across_source_deposit, decode_bool_return, decode_ccip_execution_state,
    decode_ccip_source_send, decode_cctp_message_received, decode_cctp_mint_and_withdraw,
    decode_cctp_source_deposit_for_burn, decode_cctp_source_message_sent, decode_erc20_transfer,
    decode_everclear_event, decode_everclear_source_intent, decode_hyperlane_dispatch_id,
    decode_hyperlane_process_id, decode_hyperlane_received_transfer,
    decode_hyperlane_sent_transfer, decode_op_bridge_finalized, decode_op_relayed_message,
    decode_op_sent_message_extension, decode_op_sent_message_hash,
    decode_relay_erc20_solver_call_v2, decode_relay_native_solver_call,
    decode_relay_native_transfer, decode_relay_source_request_id, decode_stargate_oft_received,
    decode_stargate_oft_sent, decode_superchain_relay_erc20, decode_superchain_relayed_message,
    decode_superchain_send_erc20, decode_superchain_sent_message, decode_u256_return,
    encode_across_deposit_v3, encode_ccip_get_fee, encode_ccip_send,
    encode_cctp_v2_deposit_for_burn, encode_cctp_v2_receive_message, encode_cctp_v2_used_nonces,
    encode_erc20_approve, encode_erc20_balance_of, encode_erc20_transfer,
    encode_erc20_transfer_from, encode_everclear_new_intent, encode_hyperlane_quote_gas,
    encode_hyperlane_transfer_remote, encode_op_stack_bridge_erc20_to,
    encode_op_stack_bridge_eth_to, encode_op_successful_messages, encode_relay_multicall,
    encode_stargate_v2_quote_send, encode_stargate_v2_send, encode_superchain_send_erc20,
    erc20_transfer_topic, everclear_fill_event_topics, everclear_settled_topic,
    hash_cctp_v2_immutable_burn_body, hyperlane_process_id_topic,
    hyperlane_received_transfer_topic, op_bridge_finalized_topics, op_relayed_message_topic,
    relay_solver_call_executed_topics, relay_solver_native_transfer_topic,
    stargate_oft_received_topic, superchain_relay_erc20_topic, superchain_relayed_message_topic,
    verify_relay_erc20_solver_call_v3,
};
pub use adapters::{
    ACROSS_V3_SPOKEPOOL_BASE, ACROSS_V3_SPOKEPOOL_ETH, BridgeAdapter, BridgeBuildParams,
    BridgeCallSpec, BridgeLatencyClass, BridgeMask, BridgeProtocol, BridgeQuote,
    BridgeQuoteRequest, CCIP_ROUTER_BASE, CCIP_ROUTER_ETH, CCTP_V2_FAST_FINALITY_THRESHOLD,
    CCTP_V2_MESSAGE_TRANSMITTER, CCTP_V2_STANDARD_FINALITY_THRESHOLD, CCTP_V2_TOKEN_MESSENGER,
    CctpRelayMode, CctpTransferSpeed, EVERCLEAR_SPOKE, HyperlaneCorridorContracts,
    L2_TO_L2_CROSS_DOMAIN_MESSENGER_PREDEPLOY, OP_L1_STANDARD_BRIDGE_BASE_ETH,
    OP_L2_CROSS_DOMAIN_MESSENGER_PREDEPLOY, OP_L2_STANDARD_BRIDGE_PREDEPLOY,
    OP_STACK_SEVEN_DAY_CHALLENGE_SECS, RELAY_ROUTER, RefundSemantics, STARGATE_V2_USDC_BASE,
    STARGATE_V2_USDC_ETH, SUPERCHAIN_TOKEN_BRIDGE_PREDEPLOY, StargateTransportMode,
    VerifiedBridgeContractRef, canonical_usdc, ccip_chain_selector, cctp_domain,
    compute_global_receipt_key, hyperlane_domain, layerzero_eid, net_chain_local_bridge_demand,
    select_best_bridge_quote,
};
pub use error::BridgeError;
pub use saga::{
    ActiveSubmissionClaimRecord, ApprovePostAsyncRequest, BatchClaimVerificationError,
    BoundaryProofEnvelope, BoundarySubmissionClaim, CURRENT_SAGA_SCHEMA_VERSION, CreateSagaRequest,
    CrossChainSagaStore, PostAsyncApprovalRecord, PostAsyncReceiptProbe, PreAsyncDecision,
    PreAsyncEligibilityChecks, PreconditionStatus, ReceiptReservationRecord, ReservationCasOutcome,
    ReservationGrant, SAGA_BOUNDARY_PROOF_DOMAIN, SUBMISSION_CLAIM_DOMAIN, SagaBatchWriteOp,
    SagaBatchWriteResult, SagaRecord, SagaState, SourceBroadcastRecord,
    SubmissionClaimVerificationQuery, evaluate_pre_async_admission,
    validate_arrival_request_against_saga,
};
pub use verifier::{
    ArrivalCheckOutcome, ArrivalProtocolProbe, ArrivalScanWindow, ArrivalVerificationRequest,
    ArrivalVerifier, ConfirmationPolicy, RefundCheckOutcome, RefundVerificationRequest,
    SourceBridgeCorrelationId, VerifiedArrival, VerifiedSourceConfirmation,
    canonical_wrapped_native,
};

/// Canonical schema version for cross-chain saga records.
pub const BRIDGE_SCHEMA_VERSION: &str = hpm_domain::SCHEMA_VERSION;
