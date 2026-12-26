#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

//! Self-hosted Arbitrum One Nitro `WebSocket` feed decoder and canonical Stylus reconciler.
//!
//! Decodes Arbitrum Nitro Broadcast Feed v2 frames, enforces strict sequence-number continuity
//! (`E9004`), verifies pure-Rust `k256` sequencer ECDSA signatures (`E9006`), probes `ArbOS` v60+
//! `ArbGasInfo` / `ArbOwnerPublic` PGA fee mode, and reconciles Stylus WASM (`0xEFF000`) and
//! delayed L1-to-L2 inbox transitions into normalized [`hpm_exex_core`] feed events (`ADR-001`,
//! `ADR-030`, `SPEC-14`, `SPEC-15`).
//!
//! ```
//! use hpm_nitro_adapter::{
//!     ARBOS_V60_VERSION_NUMBER, ARBITRUM_PGA_ROUND_INTERVAL_MS, ArbGasPricesInWei,
//!     ArbitrumOrderingMode, classify_arbitrum_fee_mode,
//! };
//!
//! let prices = ArbGasPricesInWei {
//!     per_l2_tx_wei: 0,
//!     per_l1_calldata_byte_wei: 1_000_000_000,
//!     per_storage_allocation_wei: 2_000_000_000,
//!     per_arb_gas_base_wei: 10_000_000,
//!     per_arb_gas_congestion_wei: 0,
//!     per_arb_gas_total_wei: 10_000_000,
//! };
//! let mut true_word = [0u8; 32];
//! true_word[31] = 1;
//! let fee_mode = classify_arbitrum_fee_mode(
//!     ARBOS_V60_VERSION_NUMBER,
//!     Some(&true_word),
//!     20_000_000_000,
//!     prices,
//!     1,
//! )
//! .expect("valid ArbOS v60 fee classification");
//! assert_eq!(
//!     fee_mode.ordering_mode,
//!     ArbitrumOrderingMode::PriorityGasAuction {
//!         round_interval_ms: ARBITRUM_PGA_ROUND_INTERVAL_MS,
//!     }
//! );
//! ```

pub mod decode;
pub mod error;
pub mod feed;
pub mod reconcile;

/// Canonical `HPMX` wire version inherited from [`hpm_exex_core`].
pub const NITRO_ADAPTER_WIRE_VERSION: u16 = hpm_exex_core::HPMX_WIRE_VERSION;

pub use decode::{
    ARB_GAS_INFO_PRECOMPILE, ARB_OWNER_PUBLIC_PRECOMPILE, ARB_SYS_PRECOMPILE,
    ARBITRUM_BLOCK_INTERVAL_MS, ARBITRUM_PGA_ROUND_INTERVAL_MS, ARBOS_V9_VERSION_NUMBER,
    ARBOS_V20_VERSION_NUMBER, ARBOS_V60_VERSION_NUMBER, ARBOS_VERSION_OFFSET, ArbGasPricesInWei,
    ArbitrumFeeModeSnapshot, ArbitrumOrderingMode, BroadcastFeedMessage, BroadcastMessage,
    ConfirmedSequenceNumberMessage, DEFAULT_MAX_DECOMPRESSED_L2_MSG_BYTES,
    DEFAULT_MAX_L2_BATCH_DEPTH, DEFAULT_MAX_L2_BATCH_ITEMS, DecodedFeedMessage, DecodedNitroTx,
    L1IncomingMessage, L1IncomingMessageHeader, L1MessageKind, L2MessageKind,
    MAX_NITRO_BROTLI_LEVEL, MessageWithMetadata, NITRO_BROADCAST_FEED_VERSION,
    NITRO_FEED_V2_DOMAIN, NitroDecoderConfig, NitroFrameDecoder, NitroSequenceTracker,
    NitroSignatureVerifier, RetryableTicketTx, SenderRecoveryMode, SignatureHashMode,
    address_from_verifying_key, classify_arbitrum_fee_mode, compress_brotli_nitro,
    compute_feed_message_hash, decode_arbos_version_return, decode_base64_payload,
    decode_brotli_level_return, decode_collect_tips_return, decode_l1_base_fee_estimate_return,
    decode_l2_message_payload, decode_l2_message_payload_with_recovery,
    decode_prices_in_wei_return, decode_signed_eip2718_tx_fast, decompress_brotli_bounded,
    encode_arbos_version_call, encode_get_brotli_compression_level_call,
    encode_get_collect_tips_call, encode_get_l1_base_fee_estimate_call,
    encode_get_prices_in_wei_call, parse_broadcast_message, verify_ecdsa_signature_bytes,
};
pub use error::NitroAdapterError;
pub use feed::{
    CanonicalSyncReason, DEFAULT_FEED_CONNECT_TIMEOUT, DEFAULT_FEED_EVENT_CAPACITY,
    DEFAULT_FEED_READ_TIMEOUT, DEFAULT_MAX_WS_FRAME_BYTES, DEFAULT_NITRO_FEED_URL,
    DEFAULT_RECONNECT_INITIAL_BACKOFF, DEFAULT_RECONNECT_MAX_BACKOFF, NITRO_HEADER_CHAIN_ID,
    NITRO_HEADER_FEED_CLIENT_VERSION, NitroFeedClient, NitroFeedConfig, NitroFeedSourceKind,
    NitroFeedTelemetry, NitroFeedTelemetrySnapshot, NitroPreconfSyncState,
    compute_preconf_payload_id,
};
pub use reconcile::{
    ARBOS_STATE_ADDRESS, DEFAULT_MAX_REORG_DEPTH, DEFAULT_NITRO_RPC_BATCH_CHUNK_SIZE,
    DEFAULT_NITRO_RPC_CONNECT_TIMEOUT, DEFAULT_NITRO_RPC_REQUEST_TIMEOUT, DEFAULT_NITRO_RPC_URL,
    NitroCanonicalReconciler, NitroEndpointPolicy, NitroRpcAccessListItem,
    NitroRpcAuthorizationItem, NitroRpcBlock, NitroRpcBlockHeader, NitroRpcClient, NitroRpcConfig,
    NitroRpcLog, NitroRpcReceipt, NitroRpcStateBridge, NitroRpcTransaction, NitroStateBridgeGuard,
    PrefetchedNitroState, PrestateAccountState, PrestateDiffFrame, PrestateTxTraceEntry,
    ReconciledBlock, ReconciliationSummary, STYLUS_WASM_PREFIX, StylusContractMutation,
    build_canonical_block_frame, convert_prestate_traces_to_bundle_diff,
    is_arbitrum_system_tx_type, is_arbos_precompile, is_stylus_wasm_bytecode, merge_bundle_diffs,
    reconstruct_signed_eip2718_envelope, redact_url_for_debug, validate_local_nitro_rpc_url,
    validate_local_nitro_ws_url,
};
