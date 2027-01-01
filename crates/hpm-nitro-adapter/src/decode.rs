//! Arbitrum Nitro Broadcast Feed v2 frame parser, signature verifier, and `ArbOS` fee-mode probe.
//!
//! Decodes `BroadcastMessage` / `BroadcastFeedMessage` frames, enforces strict sequence continuity
//! (`E9004`), verifies optional pure-Rust `k256` ECDSA sequencer signatures (`E9006`), unpacks
//! base64 + bounded Brotli `l2Msg` batches and delayed L1-to-L2 inbox payloads, and classifies
//! `ArbOS` v60+ 125 ms PGA vs FCFS ordering (`SPEC-14 §2.3`, `ADR-030`).

use std::sync::OnceLock;

use alloy_consensus::transaction::{SignerRecoverable, Transaction as _};
use alloy_consensus::{EthereumTxEnvelope, TxEip4844};
use alloy_eips::eip2718::Decodable2718;
use alloy_primitives::{Address, B256, Bytes, Keccak256, TxKind, U256, address, keccak256};
use alloy_sol_types::{SolCall, sol};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::{DecodeSliceError, Engine as _};
use hpm_domain::Chain;
use hpm_rpc::RollupDaModel;
use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
use serde::{Deserialize, Deserializer, Serialize, de};

use crate::error::NitroAdapterError;

/// Arbitrum Nitro Broadcast Feed v2 wire version (`version = 1` in Nitro `BroadcastMessage`).
pub const NITRO_BROADCAST_FEED_VERSION: u32 = 1;

/// Default maximum decompressed payload size in bytes for bounded Brotli decoding (4 MiB).
pub const DEFAULT_MAX_DECOMPRESSED_L2_MSG_BYTES: usize = 4 * 1024 * 1024;

/// Default maximum nested `L2MessageKind::Batch` / `BrotliCompressed` recursion depth.
pub const DEFAULT_MAX_L2_BATCH_DEPTH: usize = 4;

/// Default maximum number of messages decoded from a single Nitro batch frame.
pub const DEFAULT_MAX_L2_BATCH_ITEMS: usize = 4_096;

/// Canonical Arbitrum `ArbSys` precompile (`0x0000000000000000000000000000000000000064`).
pub const ARB_SYS_PRECOMPILE: Address = address!("0x0000000000000000000000000000000000000064");

/// Canonical Arbitrum `ArbOwnerPublic` precompile (`0x000000000000000000000000000000000000006b`).
pub const ARB_OWNER_PUBLIC_PRECOMPILE: Address =
    address!("0x000000000000000000000000000000000000006b");

/// Canonical Arbitrum `ArbGasInfo` precompile (`0x000000000000000000000000000000000000006c`).
pub const ARB_GAS_INFO_PRECOMPILE: Address = address!("0x000000000000000000000000000000000000006c");

/// Offset added by `ArbSys.arbOSVersion()` on top of Nitro's internal `ArbOS` protocol version.
pub const ARBOS_VERSION_OFFSET: u64 = 55;

/// `ArbSys.arbOSVersion()` value corresponding to `ArbOS` v60 (`55 + 60 = 115`), which activates
/// post-Timeboost 125 ms Priority Gas Auction (PGA) rounds governed by `getCollectTips()`.
pub const ARBOS_V60_VERSION_NUMBER: u64 = 115;

/// Legacy `ArbSys.arbOSVersion()` value for `ArbOS` v9 (`55 + 9 = 64`) that collected tips.
pub const ARBOS_V9_VERSION_NUMBER: u64 = 64;

/// `ArbSys.arbOSVersion()` threshold (`55 + 20 = 75`) above which `getBrotliCompressionLevel()` is
/// queried dynamically.
pub const ARBOS_V20_VERSION_NUMBER: u64 = 75;

/// Canonical Arbitrum One L2 block interval in milliseconds (`250 ms`).
pub const ARBITRUM_BLOCK_INTERVAL_MS: u64 = 250;

/// Post-Timeboost Arbitrum One PGA ordering round interval in milliseconds (`125 ms`).
pub const ARBITRUM_PGA_ROUND_INTERVAL_MS: u64 = 125;

/// Domain-separation prefix hashed into Arbitrum Nitro Feed v2 sequencer message digests
/// (`OffchainLabs/nitro/broadcaster/message/message.go`: `uniquifyingPrefix`).
pub const NITRO_FEED_V2_DOMAIN: &[u8] = b"Arbitrum Nitro Feed:";

/// Maximum valid Nitro Brotli compression quality level (`0..=11`).
pub const MAX_NITRO_BROTLI_LEVEL: u8 = 11;

sol! {
    /// `ArbGasInfo` / `ArbOwnerPublic` `getCollectTips() -> bool` (`ArbOS` v60+ PGA toggle).
    function getCollectTips() external view returns (bool);
    /// `ArbGasInfo.getL1BaseFeeEstimate() -> uint256`.
    function getL1BaseFeeEstimate() external view returns (uint256);
    /// `ArbSys.arbOSVersion() -> uint256`.
    function arbOSVersion() external view returns (uint256);
    /// `ArbOwnerPublic.getBrotliCompressionLevel() -> uint64`.
    function getBrotliCompressionLevel() external view returns (uint64);
    /// `ArbGasInfo.getPricesInWei()` 6-tuple gas price breakdown.
    function getPricesInWei() external view returns (
        uint256 perL2Tx,
        uint256 perL1CalldataByte,
        uint256 perStorageAllocation,
        uint256 perArbGasBase,
        uint256 perArbGasCongestion,
        uint256 perArbGasTotal
    );
}

/// Top-level JSON frame streamed by an Arbitrum Nitro Broadcast Feed v2 relay (`ws://127.0.0.1:9642`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BroadcastMessage {
    /// Feed protocol version (`1` for Nitro Broadcast Feed v2).
    pub version: u32,
    /// Ordered sequencer broadcast messages in this WebSocket frame.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub messages: Vec<BroadcastFeedMessage>,
    /// Optional sequencer confirmation watermark advancing confirmed sequence number.
    #[serde(default, rename = "confirmedSequenceNumberMessage")]
    pub confirmed_sequence_number_message: Option<ConfirmedSequenceNumberMessage>,
}

/// Confirmation watermark carried by a [`BroadcastMessage`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfirmedSequenceNumberMessage {
    /// Highest confirmed sequencer message index.
    #[serde(rename = "sequenceNumber")]
    pub sequence_number: u64,
}

/// One sequenced Arbitrum Nitro broadcast item with metadata and optional ECDSA signature.
///
/// Matches upstream Go Nitro `broadcaster/message/message.go` (`BroadcastFeedMessage`):
/// - Serializes the ECDSA signature under canonical `"signatureV2"`.
/// - Deserializes both canonical `"signatureV2"` and legacy `"signature"` fields, plus optional
///   `"blockHash"` and `"blockMetadata"`, in either nested Go Nitro JSON or flattened `SPEC-14`
///   shorthand JSON.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BroadcastFeedMessage {
    /// Strictly contiguous zero-gap sequencer message index.
    #[serde(rename = "sequenceNumber")]
    pub sequence_number: u64,
    /// Incoming L1/L2 message paired with its monotonic delayed inbox read counter.
    pub message: MessageWithMetadata,
    /// Optional base64-encoded (or `0x`-hex) 65-byte secp256k1 sequencer signature (`r || s || v`,
    /// wire field `"signatureV2"`).
    #[serde(rename = "signatureV2", skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    /// Optional L2 block hash included in Go Nitro `SignatureHash` when present.
    #[serde(default, rename = "blockHash", skip_serializing_if = "Option::is_none")]
    pub block_hash: Option<B256>,
    /// Optional L2 block metadata bytes included in Go Nitro `SignatureHash` when non-empty.
    #[serde(
        default,
        rename = "blockMetadata",
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_optional_bytes_base64"
    )]
    pub block_metadata: Option<Bytes>,
}

/// Intermediate wire helper supporting canonical Go Nitro (`signatureV2`, `blockHash`,
/// `blockMetadata`), legacy (`signature`), and flattened `SPEC-14` JSON shapes.
#[derive(Deserialize)]
struct BroadcastFeedMessageWire {
    #[serde(rename = "sequenceNumber")]
    sequence_number: u64,
    message: MessageOrIncomingWire,
    #[serde(default, rename = "delayedMessagesRead")]
    delayed_messages_read: Option<u64>,
    #[serde(default, rename = "signatureV2")]
    signature_v2: Option<String>,
    #[serde(default)]
    signature: Option<String>,
    #[serde(default, rename = "blockHash")]
    block_hash: Option<B256>,
    #[serde(
        default,
        rename = "blockMetadata",
        deserialize_with = "deserialize_optional_bytes_flexible"
    )]
    block_metadata: Option<Bytes>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum MessageOrIncomingWire {
    Nested(MessageWithMetadata),
    Flat(L1IncomingMessage),
}

impl<'de> Deserialize<'de> for BroadcastFeedMessage {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = BroadcastFeedMessageWire::deserialize(deserializer)?;
        let message = match wire.message {
            MessageOrIncomingWire::Nested(meta) => meta,
            MessageOrIncomingWire::Flat(incoming) => MessageWithMetadata {
                message: incoming,
                delayed_messages_read: wire.delayed_messages_read.unwrap_or(0),
            },
        };
        Ok(Self {
            sequence_number: wire.sequence_number,
            message,
            signature: wire.signature_v2.or(wire.signature),
            block_hash: wire.block_hash,
            block_metadata: wire.block_metadata,
        })
    }
}

#[expect(
    clippy::ref_option,
    reason = "serde serialize_with requires &Option<T> parameter signature"
)]
fn serialize_optional_bytes_base64<S>(val: &Option<Bytes>, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    match val {
        Some(bytes) => serializer.serialize_str(&BASE64_STANDARD.encode(bytes.as_ref())),
        None => serializer.serialize_none(),
    }
}

fn deserialize_optional_bytes_flexible<'de, D>(deserializer: D) -> Result<Option<Bytes>, D::Error>
where
    D: Deserializer<'de>,
{
    let opt = Option::<String>::deserialize(deserializer)?;
    let Some(raw) = opt else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Some(Bytes::new()));
    }
    if let Some(hex_body) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        let decoded = hex::decode(hex_body).map_err(de::Error::custom)?;
        return Ok(Some(Bytes::from(decoded)));
    }
    let decoded = BASE64_STANDARD.decode(trimmed).map_err(de::Error::custom)?;
    Ok(Some(Bytes::from(decoded)))
}

/// Arbitrum Nitro `MessageWithMetadata` pairing an [`L1IncomingMessage`] with the delayed L1-to-L2
/// inbox read counter.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageWithMetadata {
    /// Incoming header and base64-encoded `l2Msg` bytes.
    pub message: L1IncomingMessage,
    /// Monotonic count of delayed L1-to-L2 inbox messages read through this sequence number.
    #[serde(default, rename = "delayedMessagesRead")]
    pub delayed_messages_read: u64,
}

/// Arbitrum Nitro `L1IncomingMessage` carrying header metadata and base64-encoded `l2Msg`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct L1IncomingMessage {
    /// Message header (`kind`, `sender`, L1 `blockNumber`, L2 `timestamp`, optional `requestId` and
    /// `baseFeeL1`).
    pub header: L1IncomingMessageHeader,
    /// Base64-encoded raw message bytes (`l2Msg`).
    #[serde(default, rename = "l2Msg")]
    pub l2_msg: String,
}

/// Arbitrum Nitro `L1IncomingMessageHeader` describing message provenance and block context.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct L1IncomingMessageHeader {
    /// Arbitrum Nitro L1 incoming message kind discriminant (see [`L1MessageKind`]).
    pub kind: u8,
    /// Origin sender address (or `Address::ZERO` for sequencer-batched user messages).
    pub sender: Address,
    /// Associated L1 block number.
    #[serde(rename = "blockNumber")]
    pub block_number: u64,
    /// L2 block Unix timestamp in seconds.
    pub timestamp: u64,
    /// Optional 32-byte L1 inbox request identifier (present on delayed L1-to-L2 messages).
    #[serde(default, rename = "requestId")]
    pub request_id: Option<B256>,
    /// Optional L1 base fee in wei reported by the inbox header.
    #[serde(
        default,
        rename = "baseFeeL1",
        deserialize_with = "deserialize_optional_u256_flexible"
    )]
    pub base_fee_l1: Option<U256>,
}

impl L1IncomingMessageHeader {
    /// Returns the typed [`L1MessageKind`] for [`Self::kind`].
    #[must_use]
    pub const fn message_kind(&self) -> L1MessageKind {
        L1MessageKind::from_u8(self.kind)
    }
}

/// Arbitrum Nitro `L1MessageType` discriminants carried in [`L1IncomingMessageHeader::kind`]
/// (aligned 1:1 with upstream Go Nitro `arbos/arbostypes/incomingmessage.go`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum L1MessageKind {
    /// Standard sequencer L2 message (`3`) whose `l2Msg` starts with an [`L2MessageKind`] tag.
    L2Message,
    /// Explicit `ArbOS` end-of-block marker (`6`, `L1MessageType_EndOfBlock`).
    EndOfBlock,
    /// L1-funded L2 contract/user call (`7`, `L1MessageType_L2FundedByL1`).
    L2FundedByL1,
    /// Rollup event system message (`8`, `L1MessageType_RollupEvent`).
    RollupEvent,
    /// Delayed L1-to-L2 retryable ticket submission (`9`, `L1MessageType_SubmitRetryable`).
    SubmitRetryable,
    /// Sequencer batch used for gas estimation (`10`, `L1MessageType_BatchForGasEstimation`).
    BatchForGasEstimation,
    /// Chain initialization system message (`11`, `L1MessageType_Initialize`).
    Initialize,
    /// Delayed L1-to-L2 ETH deposit (`12`, `L1MessageType_EthDeposit`).
    EthDeposit,
    /// `ArbOS` batch posting fee report (`13`, `L1MessageType_BatchPostingReport`).
    BatchPostingReport,
    /// Explicit invalid-message tombstone (`0xff`, `L1MessageType_Invalid`).
    Invalid,
    /// Unrecognized future `ArbOS` L1 message kind.
    Unknown(u8),
}

impl L1MessageKind {
    /// Converts a wire `u8` discriminant into [`L1MessageKind`].
    #[must_use]
    pub const fn from_u8(raw: u8) -> Self {
        match raw {
            3 => Self::L2Message,
            6 => Self::EndOfBlock,
            7 => Self::L2FundedByL1,
            8 => Self::RollupEvent,
            9 => Self::SubmitRetryable,
            10 => Self::BatchForGasEstimation,
            11 => Self::Initialize,
            12 => Self::EthDeposit,
            13 => Self::BatchPostingReport,
            0xff => Self::Invalid,
            other => Self::Unknown(other),
        }
    }

    /// Returns the canonical wire `u8` discriminant for this kind.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::L2Message => 3,
            Self::EndOfBlock => 6,
            Self::L2FundedByL1 => 7,
            Self::RollupEvent => 8,
            Self::SubmitRetryable => 9,
            Self::BatchForGasEstimation => 10,
            Self::Initialize => 11,
            Self::EthDeposit => 12,
            Self::BatchPostingReport => 13,
            Self::Invalid => 0xff,
            Self::Unknown(raw) => raw,
        }
    }
}

/// Arbitrum Nitro `L2MessageKind` leading-byte discriminants inside `l2Msg` payloads.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum L2MessageKind {
    /// Unsigned L2 user transaction (`0x00`).
    UnsignedUserTx,
    /// L1-originated contract call transaction (`0x01`).
    ContractTx,
    /// Non-mutating static call (`0x02`).
    NonmutatingCall,
    /// Length-prefixed (`u64` big-endian) nested batch of L2 messages (`0x03`).
    Batch,
    /// Signed Ethereum legacy / EIP-2718 transaction (`0x04`).
    SignedTx,
    /// Deprecated sequencer heartbeat keepalive (`0x06`).
    Heartbeat,
    /// Brotli-compressed signed Ethereum EIP-2718 transaction (`0x07`).
    SignedCompressedTx,
    /// Brotli-compressed nested `L2Message` envelope or batch (`0x08`).
    BrotliCompressed,
    /// Unrecognized `L2MessageKind` byte.
    Unknown(u8),
}

impl L2MessageKind {
    /// Converts a leading `l2Msg` tag byte into [`L2MessageKind`].
    #[must_use]
    pub const fn from_u8(raw: u8) -> Self {
        match raw {
            0 => Self::UnsignedUserTx,
            1 => Self::ContractTx,
            2 => Self::NonmutatingCall,
            3 => Self::Batch,
            4 => Self::SignedTx,
            6 => Self::Heartbeat,
            7 => Self::SignedCompressedTx,
            8 => Self::BrotliCompressed,
            other => Self::Unknown(other),
        }
    }

    /// Returns the leading wire byte for this [`L2MessageKind`].
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::UnsignedUserTx => 0,
            Self::ContractTx => 1,
            Self::NonmutatingCall => 2,
            Self::Batch => 3,
            Self::SignedTx => 4,
            Self::Heartbeat => 6,
            Self::SignedCompressedTx => 7,
            Self::BrotliCompressed => 8,
            Self::Unknown(raw) => raw,
        }
    }
}

/// Decoded delayed L1-to-L2 Arbitrum retryable ticket (`L1MessageKind::SubmitRetryable`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetryableTicketTx {
    /// L1 delayed inbox request identifier.
    pub request_id: Option<B256>,
    /// Retryable ticket submitter address.
    pub sender: Address,
    /// Target L2 address (`None` if zero address).
    pub dest_address: Option<Address>,
    /// Call value forwarded to L2 execution in wei.
    pub l2_call_value: U256,
    /// Total ETH deposited on L1 in wei.
    pub l1_value: U256,
    /// Maximum retryable submission fee in wei.
    pub max_submission_fee: U256,
    /// Excess fee refund recipient on L2.
    pub excess_fee_refund_address: Address,
    /// Call value refund recipient on L2.
    pub call_value_refund_address: Address,
    /// Auto-redeem gas limit.
    pub gas_limit: u64,
    /// Maximum fee per gas in wei.
    pub max_fee_per_gas: u128,
    /// Retryable execution calldata bytes.
    pub data: Bytes,
}

/// Decoded transaction or system action extracted from an Arbitrum Nitro [`BroadcastFeedMessage`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecodedNitroTx {
    /// Standard Ethereum legacy or typed EIP-2718 signed transaction (`L2MessageKind::SignedTx` or
    /// `SignedCompressedTx`).
    SignedEip2718 {
        /// Exact raw EIP-2718 (or legacy RLP) transaction bytes ready for `evm2` replay.
        raw_eip2718: Bytes,
        /// Transaction hash (`keccak256(raw_eip2718)`).
        tx_hash: B256,
        /// Recovered ECDSA sender address, if signature recovery succeeded.
        sender: Option<Address>,
        /// Target contract or `None` for deployment.
        to: Option<Address>,
        /// Account nonce.
        nonce: u64,
        /// Transaction gas limit.
        gas_limit: u64,
        /// `true` when extracted from a Brotli-compressed `SignedCompressedTx` (`0x07`) payload.
        compressed: bool,
    },
    /// Unsigned user transaction (`L2MessageKind::UnsignedUserTx`).
    UnsignedUserTx {
        /// Sender address from [`L1IncomingMessageHeader::sender`].
        sender: Address,
        /// Gas limit.
        gas_limit: u64,
        /// Maximum fee per gas in wei.
        max_fee_per_gas: u128,
        /// Account nonce.
        nonce: u64,
        /// Destination address (`None` for contract deployment).
        to: Option<Address>,
        /// Native ETH value in wei.
        value: U256,
        /// Transaction calldata bytes.
        data: Bytes,
    },
    /// L1-originated contract transaction (`L2MessageKind::ContractTx`).
    ContractTx {
        /// Aliased L1 contract sender address from [`L1IncomingMessageHeader::sender`].
        sender: Address,
        /// Gas limit.
        gas_limit: u64,
        /// Maximum fee per gas in wei.
        max_fee_per_gas: u128,
        /// Destination address (`None` for contract deployment).
        to: Option<Address>,
        /// Native ETH value in wei.
        value: U256,
        /// Calldata bytes.
        data: Bytes,
    },
    /// Delayed L1-to-L2 retryable ticket (`L1MessageKind::SubmitRetryable`).
    RetryableTicket(Box<RetryableTicketTx>),
    /// Delayed L1-to-L2 ETH deposit (`L1MessageKind::EthDeposit`).
    EthDeposit {
        /// L1 delayed inbox request identifier.
        request_id: Option<B256>,
        /// L1 sender address from header.
        sender: Address,
        /// Credited L2 destination address.
        dest: Address,
        /// Deposited ETH amount in wei.
        amount: U256,
    },
    /// `ArbOS` internal system message (`EndOfBlock`, `Initialize`, `BatchPostingReport`, etc.).
    ArbOsInternal {
        /// Underlying L1 message kind.
        l1_kind: L1MessageKind,
        /// Optional L1 request identifier.
        request_id: Option<B256>,
        /// Header sender address.
        sender: Address,
        /// Raw message payload bytes.
        raw_payload: Bytes,
    },
}

/// Fully validated and decoded Arbitrum Nitro sequencer feed message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedFeedMessage {
    /// Verified contiguous sequence number.
    pub sequence_number: u64,
    /// Cumulative `delayedMessagesRead` counter.
    pub delayed_messages_read: u64,
    /// Number of newly read delayed L1-to-L2 inbox messages compared to the previous sequence.
    pub delayed_inbox_delta: u64,
    /// Header provenance and L1/L2 block timing metadata.
    pub header: L1IncomingMessageHeader,
    /// Parsed [`L1MessageKind`].
    pub l1_kind: L1MessageKind,
    /// Decoded raw `l2Msg` bytes (after base64 decode).
    pub raw_l2_msg: Bytes,
    /// Ordered transactions and system actions decoded from this sequencer message.
    pub transactions: Vec<DecodedNitroTx>,
    /// Number of `L2MessageKind::Heartbeat` keepalive entries encountered.
    pub heartbeat_count: u32,
    /// `true` when canonical Nitro RPC reconciliation is mandatory (delayed inbox advancement,
    /// retryable tickets, ETH deposits, `ArbOS` internal frames, or unsigned/contract txs).
    pub requires_canonical_reconciliation: bool,
    /// Recovered and verified sequencer signer address when signature verification is enabled.
    pub verified_signer: Option<Address>,
}

impl DecodedFeedMessage {
    /// Extracts all raw EIP-2718 signed transaction payloads (`O(1)` `Bytes::clone`) for
    /// speculative Layer-1 `PreconfDelta` replay.
    #[must_use]
    pub fn signed_eip2718_payloads(&self) -> Vec<Bytes> {
        let mut out = Vec::new();
        for tx in &self.transactions {
            if let DecodedNitroTx::SignedEip2718 { raw_eip2718, .. } = tx {
                out.push(Bytes::clone(raw_eip2718));
            }
        }
        out
    }
}

/// Hashing convention used when verifying Nitro sequencer ECDSA signatures.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed two-mode ECDSA digest convention for Arbitrum Nitro feed signatures"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum SignatureHashMode {
    /// Canonical Nitro Broadcast Feed v2 domain-separated `keccak256` digest.
    #[default]
    NitroFeedV2,
    /// EIP-191 `"\x19Ethereum Signed Message:\n32" || digest` personal-sign envelope.
    Eip191PersonalSign,
}

/// Pure-Rust `k256` sequencer ECDSA signature verifier (fail-closed `E9006`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NitroSignatureVerifier {
    /// Expected secp256k1 sequencer feed signer address.
    pub expected_signer: Address,
    /// Digest hashing convention applied before ECDSA recovery.
    pub hash_mode: SignatureHashMode,
}

impl NitroSignatureVerifier {
    /// Constructs a strict verifier pinning `expected_signer` under [`SignatureHashMode::NitroFeedV2`].
    #[must_use]
    pub const fn new(expected_signer: Address) -> Self {
        Self {
            expected_signer,
            hash_mode: SignatureHashMode::NitroFeedV2,
        }
    }

    /// Constructs a strict verifier pinning `expected_signer` with an explicit [`SignatureHashMode`].
    #[must_use]
    pub const fn with_mode(expected_signer: Address, hash_mode: SignatureHashMode) -> Self {
        Self {
            expected_signer,
            hash_mode,
        }
    }

    /// Verifies `msg`'s ECDSA signature against [`Self::expected_signer`] (`E9006` fail-closed).
    ///
    /// # Errors
    ///
    /// Returns [`NitroAdapterError::InvalidSignature`] (`E9006`) if `signature` is absent,
    /// malformed, non-65-byte, high-s malleable, unrecoverable, or recovered to a different
    /// address than [`Self::expected_signer`].
    pub fn verify_feed_message(
        &self,
        chain_id: u64,
        msg: &BroadcastFeedMessage,
        raw_l2_msg: &[u8],
    ) -> Result<Address, NitroAdapterError> {
        self.verify_feed_message_ref(chain_id, msg.as_feed_ref(), raw_l2_msg)
    }

    fn verify_feed_message_ref(
        &self,
        chain_id: u64,
        msg: FeedMessageRef<'_>,
        raw_l2_msg: &[u8],
    ) -> Result<Address, NitroAdapterError> {
        let Some(sig_encoded) = msg.signature else {
            return Err(NitroAdapterError::InvalidSignature(format!(
                "missing sequencer signature on sequence {}",
                msg.sequence_number
            )));
        };
        let sig_bytes = decode_signature_bytes(sig_encoded)?;
        let digest = compute_feed_message_hash_ref(chain_id, msg, raw_l2_msg, self.hash_mode);
        verify_ecdsa_signature_bytes(digest, &sig_bytes, self.expected_signer)
    }
}

/// Strict zero-gap sequence tracker detecting Arbitrum Nitro feed gaps and delayed-inbox
/// regressions (`E9004`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NitroSequenceTracker {
    expected_next_seq: Option<u64>,
    last_confirmed_seq: Option<u64>,
    last_delayed_messages_read: Option<u64>,
}

impl NitroSequenceTracker {
    /// Creates a new tracker that anchors on the first observed sequence number.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            expected_next_seq: None,
            last_confirmed_seq: None,
            last_delayed_messages_read: None,
        }
    }

    /// Creates a tracker expecting the exact first incoming sequence number `next_seq`.
    #[must_use]
    pub const fn starting_at(next_seq: u64) -> Self {
        Self {
            expected_next_seq: Some(next_seq),
            last_confirmed_seq: None,
            last_delayed_messages_read: None,
        }
    }

    /// Returns the next contiguous sequence number expected, if anchored.
    #[must_use]
    pub const fn expected_next_seq(&self) -> Option<u64> {
        self.expected_next_seq
    }

    /// Returns the highest confirmed sequencer watermark observed, if any.
    #[must_use]
    pub const fn last_confirmed_seq(&self) -> Option<u64> {
        self.last_confirmed_seq
    }

    /// Returns the last observed monotonic `delayedMessagesRead` counter, if any.
    #[must_use]
    pub const fn last_delayed_messages_read(&self) -> Option<u64> {
        self.last_delayed_messages_read
    }

    /// Validates strict sequence continuity (`expected_seq == observed_seq`) and monotonic
    /// `delayed_messages_read`, advancing internal watermarks and returning the delayed-inbox
    /// message delta.
    ///
    /// # Errors
    ///
    /// Returns [`NitroAdapterError::SequenceGap`] (`E9004`) if `observed_seq != expected_seq`,
    /// or [`NitroAdapterError::DelayedMessagesRegression`] (`E9004`) if `delayed_messages_read`
    /// decreases.
    pub fn observe_message(
        &mut self,
        observed_seq: u64,
        delayed_messages_read: u64,
    ) -> Result<u64, NitroAdapterError> {
        if let Some(expected) = self.expected_next_seq
            && observed_seq != expected
        {
            return Err(NitroAdapterError::SequenceGap {
                expected,
                observed: observed_seq,
            });
        }

        let delayed_delta = if let Some(prev) = self.last_delayed_messages_read {
            if delayed_messages_read < prev {
                return Err(NitroAdapterError::DelayedMessagesRegression {
                    previous: prev,
                    observed: delayed_messages_read,
                });
            }
            delayed_messages_read.saturating_sub(prev)
        } else {
            0
        };

        let next_seq = observed_seq.checked_add(1).ok_or_else(|| {
            NitroAdapterError::Decode("sequencer message index overflowed u64::MAX".to_owned())
        })?;
        self.expected_next_seq = Some(next_seq);
        self.last_delayed_messages_read = Some(delayed_messages_read);
        Ok(delayed_delta)
    }

    /// Records a monotonic `confirmedSequenceNumberMessage` watermark.
    pub fn observe_confirmed_sequence(&mut self, confirmed_seq: u64) {
        self.last_confirmed_seq = Some(
            self.last_confirmed_seq
                .map_or(confirmed_seq, |prev| prev.max(confirmed_seq)),
        );
    }

    /// Re-anchors the expected next sequence number after canonical reconciliation / reconnect
    /// recovery following an `E9004` gap.
    pub const fn resync_expected_sequence(&mut self, next_seq: u64) {
        self.expected_next_seq = Some(next_seq);
    }

    /// Clears the expected sequence anchor so the next message after canonical recovery anchors
    /// cleanly without false gap rejections.
    pub const fn clear_sequence_anchor(&mut self) {
        self.expected_next_seq = None;
    }
}

/// Configuration for [`NitroFrameDecoder`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NitroDecoderConfig {
    /// Expected Arbitrum chain ID (`42_161` for Arbitrum One).
    pub chain_id: u64,
    /// Optional sequencer ECDSA verifier (`None` skips signature verification).
    pub signature_verifier: Option<NitroSignatureVerifier>,
    /// Maximum decompressed Brotli payload length in bytes (`E9007` bomb cap).
    pub max_decompressed_bytes: usize,
    /// Maximum nested `Batch`/`BrotliCompressed` recursion depth.
    pub max_batch_depth: usize,
    /// Maximum number of decoded transactions per feed message.
    pub max_batch_items: usize,
    /// Optional initial sequence number anchor.
    pub initial_sequence_number: Option<u64>,
}

impl Default for NitroDecoderConfig {
    fn default() -> Self {
        Self {
            chain_id: Chain::ArbitrumOne.chain_id().0,
            signature_verifier: None,
            max_decompressed_bytes: DEFAULT_MAX_DECOMPRESSED_L2_MSG_BYTES,
            max_batch_depth: DEFAULT_MAX_L2_BATCH_DEPTH,
            max_batch_items: DEFAULT_MAX_L2_BATCH_ITEMS,
            initial_sequence_number: None,
        }
    }
}

/// Controls whether EIP-2718 signed transactions run `k256` ECDSA `recover_signer()` during Nitro
/// feed frame decoding (explicit two-variant enum, zero `bool` parameters).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed two-variant sender recovery policy for Nitro feed decoding"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SenderRecoveryMode {
    /// Recover sender addresses via `k256` ECDSA during decoding.
    Recover,
    /// Validate exact EIP-2718 framing and compute `tx_hash` without `k256` `recover_signer()`
    /// (hot path for `PreconfDelta` subblock streaming where `evm2` recovers lazily).
    Skip,
}

/// Stateful Arbitrum Nitro Broadcast Feed v2 frame decoder enforcing sequence continuity (`E9004`),
/// optional ECDSA signature verification (`E9006`), and bounded Brotli / `l2Msg` decoding (`E9007`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NitroFrameDecoder {
    config: NitroDecoderConfig,
    tracker: NitroSequenceTracker,
}

impl NitroFrameDecoder {
    /// Creates a new [`NitroFrameDecoder`] from `config`.
    #[must_use]
    pub const fn new(config: NitroDecoderConfig) -> Self {
        let tracker = match config.initial_sequence_number {
            Some(seq) => NitroSequenceTracker::starting_at(seq),
            None => NitroSequenceTracker::new(),
        };
        Self { config, tracker }
    }

    /// Borrows the active [`NitroDecoderConfig`].
    #[must_use]
    pub const fn config(&self) -> &NitroDecoderConfig {
        &self.config
    }

    /// Borrows the active [`NitroSequenceTracker`].
    #[must_use]
    pub const fn tracker(&self) -> &NitroSequenceTracker {
        &self.tracker
    }

    /// Mutably borrows the active [`NitroSequenceTracker`] for reconnect re-anchoring.
    pub const fn tracker_mut(&mut self) -> &mut NitroSequenceTracker {
        &mut self.tracker
    }

    /// Parses and validates a raw JSON Broadcast Feed v2 WebSocket frame, recovering EIP-2718
    /// transaction senders.
    ///
    /// # Errors
    ///
    /// Returns [`NitroAdapterError`] (`E9004`, `E9006`, or `E9007`) on malformed JSON, unsupported
    /// feed version, sequence gap, invalid sequencer signature, or malformed `l2Msg` payload.
    pub fn decode_json_frame(
        &mut self,
        raw_json: &str,
    ) -> Result<Vec<DecodedFeedMessage>, NitroAdapterError> {
        self.decode_json_frame_with_recovery(raw_json, SenderRecoveryMode::Recover)
    }

    /// Fast-path Broadcast Feed v2 WebSocket frame parser validating EIP-2718 framing and
    /// extracting `tx_hash` WITHOUT running per-tx `k256` ECDSA `recover_signer()` (intended for
    /// `PreconfDelta` streaming where `evm2` executes raw EIP-2718 bytes directly).
    ///
    /// # Errors
    ///
    /// Returns [`NitroAdapterError`] (`E9004`, `E9006`, or `E9007`) on malformed JSON, unsupported
    /// feed version, sequence gap, invalid sequencer signature, or malformed `l2Msg` payload.
    pub fn decode_json_frame_fast(
        &mut self,
        raw_json: &str,
    ) -> Result<Vec<DecodedFeedMessage>, NitroAdapterError> {
        self.decode_json_frame_with_recovery(raw_json, SenderRecoveryMode::Skip)
    }

    fn decode_json_frame_with_recovery(
        &mut self,
        raw_json: &str,
        recovery: SenderRecoveryMode,
    ) -> Result<Vec<DecodedFeedMessage>, NitroAdapterError> {
        let mut messages = Vec::new();
        let header = if self.config.signature_verifier.is_some() {
            nitro_fast_json::try_parse_broadcast_into::<true, _>(raw_json, &mut messages, |m| m)
        } else {
            nitro_fast_json::try_parse_broadcast_into::<false, _>(raw_json, &mut messages, |m| m)
        };
        if let Some((version, confirmed)) = header {
            if version != NITRO_BROADCAST_FEED_VERSION {
                return Err(NitroAdapterError::Decode(format!(
                    "unsupported Nitro broadcast feed version {version}, expected {NITRO_BROADCAST_FEED_VERSION}"
                )));
            }
            if let Some(confirmed) = confirmed {
                self.tracker
                    .observe_confirmed_sequence(confirmed.sequence_number);
            }
            let workers =
                nitro_frame_worker_count(messages.len(), self.config.signature_verifier, recovery);
            if workers > 1 {
                let refs: Vec<FeedMessageRef<'_>> = messages
                    .iter()
                    .map(nitro_fast_json::FastBroadcastFeedMessage::as_feed_ref)
                    .collect();
                return self.decode_feed_message_refs_parallel(&refs, recovery, workers);
            }
            let mut decoded = Vec::with_capacity(messages.len());
            for msg in &messages {
                decoded.push(self.decode_single_feed_message_ref(msg.as_feed_ref(), recovery)?);
            }
            return Ok(decoded);
        }
        let frame: BroadcastMessage = serde_json::from_str(raw_json).map_err(|err| {
            NitroAdapterError::Decode(format!("invalid BroadcastMessage JSON: {err}"))
        })?;
        self.decode_broadcast_message_with_recovery(&frame, recovery)
    }

    /// Validates and decodes every [`BroadcastFeedMessage`] inside a parsed [`BroadcastMessage`].
    ///
    /// # Errors
    ///
    /// Returns [`NitroAdapterError`] (`E9004`, `E9006`, or `E9007`) on version mismatch, sequence
    /// gap, invalid signature, or payload decoding failure.
    pub fn decode_broadcast_message(
        &mut self,
        frame: &BroadcastMessage,
    ) -> Result<Vec<DecodedFeedMessage>, NitroAdapterError> {
        self.decode_broadcast_message_with_recovery(frame, SenderRecoveryMode::Recover)
    }

    /// Validates and decodes every [`BroadcastFeedMessage`] inside `frame` under `recovery`.
    ///
    /// # Errors
    ///
    /// Returns [`NitroAdapterError`] (`E9004`, `E9006`, or `E9007`) on version mismatch, sequence
    /// gap, invalid signature, or payload decoding failure.
    pub fn decode_broadcast_message_with_recovery(
        &mut self,
        frame: &BroadcastMessage,
        recovery: SenderRecoveryMode,
    ) -> Result<Vec<DecodedFeedMessage>, NitroAdapterError> {
        if frame.version != NITRO_BROADCAST_FEED_VERSION {
            return Err(NitroAdapterError::Decode(format!(
                "unsupported Nitro broadcast feed version {}, expected {NITRO_BROADCAST_FEED_VERSION}",
                frame.version
            )));
        }
        if let Some(confirmed) = frame.confirmed_sequence_number_message {
            self.tracker
                .observe_confirmed_sequence(confirmed.sequence_number);
        }

        let workers = nitro_frame_worker_count(
            frame.messages.len(),
            self.config.signature_verifier,
            recovery,
        );
        if workers > 1 {
            let refs: Vec<FeedMessageRef<'_>> = frame
                .messages
                .iter()
                .map(BroadcastFeedMessage::as_feed_ref)
                .collect();
            return self.decode_feed_message_refs_parallel(&refs, recovery, workers);
        }

        let mut decoded = Vec::with_capacity(frame.messages.len());
        for msg in &frame.messages {
            decoded.push(self.decode_single_feed_message_with_recovery(msg, recovery)?);
        }
        Ok(decoded)
    }

    /// Validates signature (if configured), checks strict sequence continuity, and decodes one
    /// [`BroadcastFeedMessage`].
    ///
    /// Signature verification executes BEFORE advancing the sequence tracker so a tampered message
    /// (`E9006`) never mutates sequence state.
    ///
    /// # Errors
    ///
    /// Returns [`NitroAdapterError::InvalidSignature`] (`E9006`), [`NitroAdapterError::SequenceGap`]
    /// (`E9004`), [`NitroAdapterError::DelayedMessagesRegression`] (`E9004`),
    /// [`NitroAdapterError::DecompressionLimitExceeded`] (`E9007`), or
    /// [`NitroAdapterError::Decode`] (`E9007`).
    pub fn decode_single_feed_message(
        &mut self,
        msg: &BroadcastFeedMessage,
    ) -> Result<DecodedFeedMessage, NitroAdapterError> {
        self.decode_single_feed_message_with_recovery(msg, SenderRecoveryMode::Recover)
    }

    /// Validates signature (if configured), checks strict sequence continuity, and decodes one
    /// [`BroadcastFeedMessage`] using the chosen [`SenderRecoveryMode`].
    ///
    /// # Errors
    ///
    /// Returns [`NitroAdapterError::InvalidSignature`] (`E9006`), [`NitroAdapterError::SequenceGap`]
    /// (`E9004`), [`NitroAdapterError::DelayedMessagesRegression`] (`E9004`),
    /// [`NitroAdapterError::DecompressionLimitExceeded`] (`E9007`), or
    /// [`NitroAdapterError::Decode`] (`E9007`).
    pub fn decode_single_feed_message_with_recovery(
        &mut self,
        msg: &BroadcastFeedMessage,
        recovery: SenderRecoveryMode,
    ) -> Result<DecodedFeedMessage, NitroAdapterError> {
        self.decode_single_feed_message_ref(msg.as_feed_ref(), recovery)
    }

    fn decode_feed_message_refs_parallel(
        &mut self,
        refs: &[FeedMessageRef<'_>],
        recovery: SenderRecoveryMode,
        workers: usize,
    ) -> Result<Vec<DecodedFeedMessage>, NitroAdapterError> {
        let config = self.config;
        let prepared_chunks = run_chunked_decode_tasks(refs, workers, move |chunk| {
            let mut chunk_out = Vec::with_capacity(chunk.len());
            for &msg in chunk {
                chunk_out.push(prepare_feed_message_ref(
                    config,
                    msg,
                    recovery,
                    ParallelMode::Inline,
                ));
            }
            chunk_out
        });
        let mut decoded = Vec::with_capacity(refs.len());
        for chunk_res in prepared_chunks {
            for item in chunk_res {
                let prep = item?;
                decoded.push(self.finalize_prepared_feed_message(prep)?);
            }
        }
        Ok(decoded)
    }

    fn decode_single_feed_message_ref(
        &mut self,
        msg: FeedMessageRef<'_>,
        recovery: SenderRecoveryMode,
    ) -> Result<DecodedFeedMessage, NitroAdapterError> {
        let prep = prepare_feed_message_ref(self.config, msg, recovery, ParallelMode::Allow)?;
        self.finalize_prepared_feed_message(prep)
    }

    fn finalize_prepared_feed_message(
        &mut self,
        prep: PreparedFeedMessage,
    ) -> Result<DecodedFeedMessage, NitroAdapterError> {
        let delayed_inbox_delta = self
            .tracker
            .observe_message(prep.sequence_number, prep.delayed_messages_read)?;

        let has_non_signed_or_delayed = delayed_inbox_delta > 0
            || !matches!(prep.l1_kind, L1MessageKind::L2Message)
            || prep
                .transactions
                .iter()
                .any(|tx| !matches!(tx, DecodedNitroTx::SignedEip2718 { .. }));

        Ok(DecodedFeedMessage {
            sequence_number: prep.sequence_number,
            delayed_messages_read: prep.delayed_messages_read,
            delayed_inbox_delta,
            header: prep.header,
            l1_kind: prep.l1_kind,
            raw_l2_msg: prep.raw_l2_msg,
            transactions: prep.transactions,
            heartbeat_count: prep.heartbeat_count,
            requires_canonical_reconciliation: has_non_signed_or_delayed,
            verified_signer: prep.verified_signer,
        })
    }
}

/// Stateless pre-tracker decode result for one Nitro feed message, enabling parallel `k256`
/// signature verification and EIP-2718 recovery while preserving strict sequential tracker
/// semantics and first-error ordering (`E9006` before `E9004`).
struct PreparedFeedMessage {
    sequence_number: u64,
    delayed_messages_read: u64,
    header: L1IncomingMessageHeader,
    l1_kind: L1MessageKind,
    raw_l2_msg: Bytes,
    transactions: Vec<DecodedNitroTx>,
    heartbeat_count: u32,
    verified_signer: Option<Address>,
}

fn prepare_feed_message_ref(
    config: NitroDecoderConfig,
    msg: FeedMessageRef<'_>,
    recovery: SenderRecoveryMode,
    parallel: ParallelMode,
) -> Result<PreparedFeedMessage, NitroAdapterError> {
    let raw_l2_msg = decode_base64_payload(msg.l2_msg)?;

    // Fail-closed E9006 BEFORE advancing sequence tracker!
    let verified_signer = match config.signature_verifier {
        Some(verifier) => {
            Some(verifier.verify_feed_message_ref(config.chain_id, msg, &raw_l2_msg)?)
        }
        None => None,
    };

    let l1_kind = msg.header.message_kind();
    let (transactions, heartbeat_count) = decode_l2_message_payload_internal(
        &msg.header,
        &raw_l2_msg,
        Some(&raw_l2_msg),
        L2DecodeLimits {
            max_decompressed_bytes: config.max_decompressed_bytes,
            max_batch_depth: config.max_batch_depth,
            max_batch_items: config.max_batch_items,
            recovery,
            parallel,
        },
    )?;

    Ok(PreparedFeedMessage {
        sequence_number: msg.sequence_number,
        delayed_messages_read: msg.delayed_messages_read,
        header: msg.header,
        l1_kind,
        raw_l2_msg,
        transactions,
        heartbeat_count,
        verified_signer,
    })
}

/// Controls whether nested `L2MessageKind::Batch` decoding may fan out `k256` ECDSA recovery
/// across scoped worker threads (disabled inside already-parallel outer frame workers to avoid
/// thread oversubscription).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ParallelMode {
    Allow,
    Inline,
}

const MAX_NITRO_DECODE_WORKERS: usize = 12;
const MIN_NITRO_PARALLEL_ITEMS: usize = 4;

fn nitro_available_parallelism() -> usize {
    static CPUS: OnceLock<usize> = OnceLock::new();
    *CPUS.get_or_init(|| {
        std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(1)
    })
}

fn nitro_k256_worker_count(item_count: usize) -> usize {
    if item_count < MIN_NITRO_PARALLEL_ITEMS {
        return 1;
    }
    nitro_available_parallelism()
        .clamp(1, MAX_NITRO_DECODE_WORKERS)
        .min(item_count >> 1)
        .max(1)
}

fn nitro_frame_worker_count(
    msg_count: usize,
    signature_verifier: Option<NitroSignatureVerifier>,
    recovery: SenderRecoveryMode,
) -> usize {
    if signature_verifier.is_none() && matches!(recovery, SenderRecoveryMode::Skip) {
        return 1;
    }
    nitro_k256_worker_count(msg_count)
}

enum ScopedDecodeTask<'scope, O> {
    Spawned(std::thread::ScopedJoinHandle<'scope, O>),
    Inline(O),
}

/// Panic-free scoped chunked parallel map using `std::thread::Builder::spawn_scoped` with
/// automatic inline fallback if OS thread creation fails.
fn run_chunked_decode_tasks<I, O, F>(items: &[I], workers: usize, process_chunk: F) -> Vec<O>
where
    I: Sync,
    O: Send,
    F: Fn(&[I]) -> O + Send + Sync + Copy,
{
    let chunk_size = items.len().div_ceil(workers);
    let mut chunks = items.chunks(chunk_size);
    let Some(first_chunk) = chunks.next() else {
        return Vec::new();
    };
    let tail_chunks: Vec<&[I]> = chunks.collect();

    std::thread::scope(|scope| {
        let mut tasks = Vec::with_capacity(tail_chunks.len());
        for chunk in tail_chunks {
            let task = std::thread::Builder::new()
                .spawn_scoped(scope, move || process_chunk(chunk))
                .map_or_else(
                    |_| ScopedDecodeTask::Inline(process_chunk(chunk)),
                    ScopedDecodeTask::Spawned,
                );
            tasks.push(task);
        }
        let first = process_chunk(first_chunk);
        let mut out = Vec::with_capacity(tasks.len().saturating_add(1));
        out.push(first);
        for (chunk, task) in items.chunks(chunk_size).skip(1).zip(tasks) {
            let chunk_res = match task {
                ScopedDecodeTask::Spawned(handle) => {
                    handle.join().unwrap_or_else(|_| process_chunk(chunk))
                }
                ScopedDecodeTask::Inline(res) => res,
            };
            out.push(chunk_res);
        }
        out
    })
}

/// Borrowed view shared across owned [`BroadcastFeedMessage`] and zero-copy fast-parsed Nitro
/// feed messages for decoding, hashing, and signature verification.
#[derive(Clone, Copy)]
struct FeedMessageRef<'a> {
    sequence_number: u64,
    delayed_messages_read: u64,
    header: L1IncomingMessageHeader,
    l2_msg: &'a str,
    signature: Option<&'a str>,
    block_hash: Option<B256>,
    block_metadata: Option<&'a [u8]>,
}

impl BroadcastFeedMessage {
    fn as_feed_ref(&self) -> FeedMessageRef<'_> {
        FeedMessageRef {
            sequence_number: self.sequence_number,
            delayed_messages_read: self.message.delayed_messages_read,
            header: self.message.message.header,
            l2_msg: self.message.message.l2_msg.as_str(),
            signature: self.signature.as_deref(),
            block_hash: self.block_hash,
            block_metadata: self.block_metadata.as_ref().map(Bytes::as_ref),
        }
    }
}

/// Strict single-pass RFC 8259 fast-path parser for canonical compact Arbitrum Nitro Broadcast
/// Feed v2 JSON frames (Go Nitro `encoding/json` and `serde_json::to_string` wire layout).
///
/// Eliminates `#[serde(untagged)]` DOM buffering (`MessageOrIncomingWire`, `FlexibleU256`) and
/// generic `serde_json` state-machine overhead on canonical unescaped frames. On any whitespace,
/// string escape, control character, reordered/unknown/duplicate key, non-canonical syntax, or
/// malformed input, returns `None` so callers fall back seamlessly to `serde_json::from_str`.
mod nitro_fast_json {
    use alloy_primitives::{Address, B256, Bytes, U256};
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;

    use super::{
        BroadcastFeedMessage, ConfirmedSequenceNumberMessage, FeedMessageRef, L1IncomingMessage,
        L1IncomingMessageHeader, MessageWithMetadata,
    };

    pub(super) struct FastBroadcastFeedMessage<'a> {
        pub(super) sequence_number: u64,
        pub(super) delayed_messages_read: u64,
        pub(super) header: L1IncomingMessageHeader,
        pub(super) l2_msg: &'a str,
        pub(super) signature: Option<&'a str>,
        pub(super) block_hash: Option<B256>,
        pub(super) block_metadata: Option<Bytes>,
    }

    impl FastBroadcastFeedMessage<'_> {
        pub(super) fn as_feed_ref(&self) -> FeedMessageRef<'_> {
            FeedMessageRef {
                sequence_number: self.sequence_number,
                delayed_messages_read: self.delayed_messages_read,
                header: self.header,
                l2_msg: self.l2_msg,
                signature: self.signature,
                block_hash: self.block_hash,
                block_metadata: self.block_metadata.as_ref().map(Bytes::as_ref),
            }
        }

        pub(super) fn into_owned(self) -> BroadcastFeedMessage {
            BroadcastFeedMessage {
                sequence_number: self.sequence_number,
                message: MessageWithMetadata {
                    message: L1IncomingMessage {
                        header: self.header,
                        l2_msg: self.l2_msg.to_owned(),
                    },
                    delayed_messages_read: self.delayed_messages_read,
                },
                signature: self.signature.map(str::to_owned),
                block_hash: self.block_hash,
                block_metadata: self.block_metadata,
            }
        }
    }

    struct Cursor<'a>(&'a str);

    impl<'a> Cursor<'a> {
        #[inline]
        fn eat(&mut self, prefix: &str) -> bool {
            self.0.strip_prefix(prefix).is_some_and(|rest| {
                self.0 = rest;
                true
            })
        }

        #[inline]
        fn read_str_after_quote(&mut self) -> Option<&'a str> {
            let bytes = self.0.as_bytes();
            let mut offset = 0usize;
            while let Some(chunk) = bytes.get(offset..offset.saturating_add(8)) {
                let Ok(arr) = <[u8; 8]>::try_from(chunk) else {
                    break;
                };
                let w = u64::from_ne_bytes(arr);
                let ctrl = w.wrapping_sub(0x2020_2020_2020_2020) & !w & 0x8080_8080_8080_8080;
                let q = w ^ 0x2222_2222_2222_2222;
                let quote = q.wrapping_sub(0x0101_0101_0101_0101) & !q & 0x8080_8080_8080_8080;
                let s = w ^ 0x5C5C_5C5C_5C5C_5C5C;
                let slash = s.wrapping_sub(0x0101_0101_0101_0101) & !s & 0x8080_8080_8080_8080;
                if (ctrl | quote | slash) != 0 {
                    break;
                }
                offset = offset.checked_add(8)?;
            }
            for &b in bytes.get(offset..)? {
                if b == b'"' {
                    let (val, after) = self.0.split_at_checked(offset)?;
                    self.0 = after.get(1..)?;
                    return Some(val);
                }
                if b < 0x20 || b == b'\\' {
                    return None;
                }
                offset = offset.checked_add(1)?;
            }
            None
        }

        #[inline]
        fn read_plain_str(&mut self) -> Option<&'a str> {
            self.eat("\"").then(|| self.read_str_after_quote())?
        }

        #[inline]
        fn read_nullable<T>(
            &mut self,
            f: impl FnOnce(&mut Self) -> Option<T>,
        ) -> Result<Option<T>, ()> {
            if self.eat("null") {
                Ok(None)
            } else {
                f(self).map(Some).ok_or(())
            }
        }

        #[inline]
        fn read_u64(&mut self) -> Option<u64> {
            let bytes = self.0.as_bytes();
            let first = *bytes.first()?;
            if !first.is_ascii_digit() {
                return None;
            }
            if first == b'0' {
                let bad_next = bytes
                    .get(1)
                    .is_some_and(|&b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E'));
                if bad_next {
                    return None;
                }
                self.0 = self.0.get(1..)?;
                return Some(0);
            }
            let (mut val, mut idx) = (u64::from(first.saturating_sub(b'0')), 1usize);
            while let Some(&b) = bytes.get(idx) {
                if !b.is_ascii_digit() {
                    if matches!(b, b'.' | b'e' | b'E') {
                        return None;
                    }
                    break;
                }
                val = val
                    .checked_mul(10)?
                    .checked_add(u64::from(b.saturating_sub(b'0')))?;
                idx = idx.checked_add(1)?;
            }
            self.0 = self.0.get(idx..)?;
            Some(val)
        }

        #[inline]
        fn read_hex_fixed<const N: usize>(&mut self) -> Option<[u8; N]> {
            if !self.eat("\"0x") {
                return None;
            }
            let hex_len = N.checked_mul(2)?;
            let bytes = self.0.as_bytes();
            if bytes.get(hex_len).copied() != Some(b'"') {
                return None;
            }
            let mut out = [0u8; N];
            alloy_primitives::hex::decode_to_slice(bytes.get(..hex_len)?, &mut out).ok()?;
            self.0 = self.0.get(hex_len.checked_add(1)?..)?;
            Some(out)
        }

        #[inline]
        fn read_opt_u256(&mut self) -> Result<Option<U256>, ()> {
            if self.eat("null") {
                return Ok(None);
            }
            let first = *self.0.as_bytes().first().ok_or(())?;
            if first.is_ascii_digit() {
                return self.read_u64().map(|v| Some(U256::from(v))).ok_or(());
            }
            if first != b'"' {
                return Err(());
            }
            // Fast 1-pass scan for canonical `"0x<1..=16 hex>"` or `"<1..=19 dec>"`.
            let after_q = self.0.get(1..).ok_or(())?;
            let (mut val, mut i) = (0u64, 0usize);
            if let Some(hex_s) = after_q
                .strip_prefix("0x")
                .or_else(|| after_q.strip_prefix("0X"))
            {
                while let Some(&b) = hex_s.as_bytes().get(i) {
                    if b == b'"' {
                        if i == 0 {
                            return Err(());
                        }
                        self.0 = hex_s.get(i.checked_add(1).ok_or(())?..).ok_or(())?;
                        return Ok(Some(U256::from(val)));
                    }
                    let nib = match b {
                        b'0'..=b'9' if i < 16 => b.saturating_sub(b'0'),
                        b'a'..=b'f' if i < 16 => b.saturating_sub(b'a').saturating_add(10),
                        b'A'..=b'F' if i < 16 => b.saturating_sub(b'A').saturating_add(10),
                        _ => break,
                    };
                    val = (val << 4) | u64::from(nib);
                    i = i.saturating_add(1);
                }
            } else {
                while let Some(&b) = after_q.as_bytes().get(i) {
                    if b == b'"' {
                        self.0 = after_q.get(i.checked_add(1).ok_or(())?..).ok_or(())?;
                        return Ok((i > 0).then(|| U256::from(val)));
                    }
                    if i == 19 || !b.is_ascii_digit() {
                        break;
                    }
                    val = val
                        .checked_mul(10)
                        .and_then(|v| v.checked_add(u64::from(b.saturating_sub(b'0'))))
                        .ok_or(())?;
                    i = i.saturating_add(1);
                }
            }
            let raw = self.read_plain_str().ok_or(())?;
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            trimmed
                .strip_prefix("0x")
                .or_else(|| trimmed.strip_prefix("0X"))
                .map_or_else(
                    || U256::from_str_radix(trimmed, 10).map(Some).map_err(|_| ()),
                    |hex_digits| {
                        U256::from_str_radix(hex_digits, 16)
                            .map(Some)
                            .map_err(|_| ())
                    },
                )
        }

        #[inline]
        fn read_opt_block_metadata<const KEEP_BYTES: bool>(&mut self) -> Result<Option<Bytes>, ()> {
            if self.eat("null") {
                return Ok(None);
            }
            let trimmed = self.read_plain_str().ok_or(())?.trim();
            if trimmed.is_empty() {
                return Ok(KEEP_BYTES.then(Bytes::new));
            }
            if let Some(hex_body) = trimmed
                .strip_prefix("0x")
                .or_else(|| trimmed.strip_prefix("0X"))
            {
                if hex_body.len() % 2 != 0 {
                    return Err(());
                }
                if !KEEP_BYTES {
                    return if hex_body.bytes().all(|b| b.is_ascii_hexdigit()) {
                        Ok(None)
                    } else {
                        Err(())
                    };
                }
                return hex::decode(hex_body)
                    .map(|v| Some(Bytes::from(v)))
                    .map_err(|_| ());
            }
            if !KEEP_BYTES && trimmed.len() <= 84 {
                let mut stack = [0u8; 72];
                BASE64_STANDARD
                    .decode_slice(trimmed, &mut stack)
                    .map_err(|_| ())?;
                return Ok(None);
            }
            let decoded = BASE64_STANDARD.decode(trimmed).map_err(|_| ())?;
            Ok(KEEP_BYTES.then(|| Bytes::from(decoded)))
        }

        #[inline]
        fn parse_header_after_kind_key(&mut self) -> Option<L1IncomingMessageHeader> {
            let kind = u8::try_from(self.read_u64()?).ok()?;
            let sender = self
                .eat(",\"sender\":")
                .then(|| self.read_hex_fixed::<20>())??;
            let block_number = self.eat(",\"blockNumber\":").then(|| self.read_u64())??;
            let timestamp = self.eat(",\"timestamp\":").then(|| self.read_u64())??;
            let request_id = if self.eat(",\"requestId\":") && !self.eat("null") {
                Some(B256::from(self.read_hex_fixed::<32>()?))
            } else {
                None
            };
            let base_fee_l1 = if self.eat(",\"baseFeeL1\":") {
                self.read_opt_u256().ok()?
            } else {
                None
            };
            self.eat("}").then_some(L1IncomingMessageHeader {
                kind,
                sender: Address::from(sender),
                block_number,
                timestamp,
                request_id,
                base_fee_l1,
            })
        }

        #[inline]
        fn parse_feed_message<const KEEP_META: bool>(
            &mut self,
        ) -> Option<FastBroadcastFeedMessage<'a>> {
            let sequence_number = self
                .eat("{\"sequenceNumber\":")
                .then(|| self.read_u64())??;
            let is_nested = if self.eat(",\"message\":{\"message\":{\"header\":{\"kind\":") {
                true
            } else if self.eat(",\"message\":{\"header\":{\"kind\":") {
                false
            } else {
                return None;
            };
            let header = self.parse_header_after_kind_key()?;
            let l2_msg = if self.eat(",\"l2Msg\":\"") {
                self.read_str_after_quote()?
            } else {
                ""
            };
            if !self.eat("}") {
                return None;
            }
            let nested_delayed = if is_nested {
                let d = if self.eat(",\"delayedMessagesRead\":") {
                    self.read_u64()?
                } else {
                    0
                };
                if !self.eat("}") {
                    return None;
                }
                Some(d)
            } else {
                None
            };

            let (mut outer_delayed, mut sig_v2, mut sig) = (None, None, None);
            let (mut block_hash, mut block_metadata, mut seen) = (None, None, 0u8);
            while !self.eat("}") {
                let bit = if self.eat(",\"signatureV2\":") {
                    sig_v2 = self.read_nullable(Self::read_plain_str).ok()?;
                    1u8
                } else if self.eat(",\"blockHash\":") {
                    block_hash = self
                        .read_nullable(|c| c.read_hex_fixed::<32>().map(B256::from))
                        .ok()?;
                    2u8
                } else if self.eat(",\"blockMetadata\":") {
                    block_metadata = self.read_opt_block_metadata::<KEEP_META>().ok()?;
                    4u8
                } else if self.eat(",\"delayedMessagesRead\":") {
                    outer_delayed = self.read_nullable(Self::read_u64).ok()?;
                    8u8
                } else if self.eat(",\"signature\":") {
                    sig = self.read_nullable(Self::read_plain_str).ok()?;
                    16u8
                } else {
                    return None;
                };
                if (seen & bit) != 0 {
                    return None;
                }
                seen |= bit;
            }

            Some(FastBroadcastFeedMessage {
                sequence_number,
                delayed_messages_read: nested_delayed.unwrap_or_else(|| outer_delayed.unwrap_or(0)),
                header,
                l2_msg,
                signature: sig_v2.or(sig),
                block_hash,
                block_metadata,
            })
        }
    }

    pub(super) fn try_parse_broadcast_into<'a, const KEEP_META: bool, T>(
        raw_json: &'a str,
        out: &mut Vec<T>,
        mut map_msg: impl FnMut(FastBroadcastFeedMessage<'a>) -> T,
    ) -> Option<(u32, Option<ConfirmedSequenceNumberMessage>)> {
        let mut cur = Cursor(raw_json);
        let version = cur
            .eat("{\"version\":")
            .then(|| cur.read_u64().and_then(|v| u32::try_from(v).ok()))??;
        if cur.eat(",\"messages\":") && !cur.eat("null") {
            if !cur.eat("[") {
                return None;
            }
            if !cur.eat("]") {
                out.reserve((cur.0.len() / 384).clamp(1, 256));
                loop {
                    out.push(map_msg(cur.parse_feed_message::<KEEP_META>()?));
                    if cur.eat(",") {
                        continue;
                    }
                    if cur.eat("]") {
                        break;
                    }
                    return None;
                }
            }
        }
        let confirmed = if cur.eat(",\"confirmedSequenceNumberMessage\":") && !cur.eat("null") {
            let seq = cur.eat("{\"sequenceNumber\":").then(|| cur.read_u64())??;
            if !cur.eat("}") {
                return None;
            }
            Some(ConfirmedSequenceNumberMessage {
                sequence_number: seq,
            })
        } else {
            None
        };
        (cur.eat("}") && cur.0.is_empty()).then_some((version, confirmed))
    }
}

/// Parses a raw Arbitrum Nitro Broadcast Feed v2 JSON frame into [`BroadcastMessage`].
///
/// # Errors
///
/// Returns [`NitroAdapterError::Decode`] (`E9007`) if the JSON is malformed.
pub fn parse_broadcast_message(raw_json: &str) -> Result<BroadcastMessage, NitroAdapterError> {
    let mut messages = Vec::new();
    if let Some((version, confirmed_sequence_number_message)) =
        nitro_fast_json::try_parse_broadcast_into::<true, _>(
            raw_json,
            &mut messages,
            nitro_fast_json::FastBroadcastFeedMessage::into_owned,
        )
    {
        return Ok(BroadcastMessage {
            version,
            messages,
            confirmed_sequence_number_message,
        });
    }
    serde_json::from_str(raw_json)
        .map_err(|err| NitroAdapterError::Decode(format!("invalid BroadcastMessage JSON: {err}")))
}

/// Decodes a standard base64-encoded Nitro `l2Msg` string into [`Bytes`].
///
/// # Errors
///
/// Returns [`NitroAdapterError::Decode`] (`E9007`) on invalid base64 syntax.
pub fn decode_base64_payload(encoded: &str) -> Result<Bytes, NitroAdapterError> {
    if encoded.is_empty() {
        return Ok(Bytes::new());
    }
    let decoded = BASE64_STANDARD
        .decode(encoded.trim())
        .map_err(|err| NitroAdapterError::Decode(format!("invalid base64 payload: {err}")))?;
    Ok(Bytes::from(decoded))
}

mod nitro_brotli_pool {
    use core::cell::RefCell;

    use alloy_primitives::Bytes;
    use brotli::enc::cluster::HistogramPair;
    use brotli::enc::command::Command;
    use brotli::enc::entropy_encode::HuffmanTree;
    use brotli::enc::histogram::{
        ContextType, HistogramCommand, HistogramDistance, HistogramLiteral,
    };
    use brotli::enc::{
        Allocator, BrotliAlloc, BrotliEncoderParams, PDF, SliceWrapper, SliceWrapperMut,
        StandardAlloc, StaticCommand, ZopfliNode, floatX, s16, v8,
    };
    use brotli::{BrotliDecompressStream, BrotliResult, BrotliState, HuffmanCode};

    use crate::error::NitroAdapterError;

    /// Reusable decoder output scratch slice (`16 KiB`), sized to finish typical Nitro batches
    /// in a single `BrotliDecompressStream` call while bounding stack/TLS footprint.
    const DECOMP_IO_OUT_LEN: usize = 16_384;
    /// Reusable encoder input/output scratch slices (`4 KiB`).
    const COMP_IO_BUF_LEN: usize = 4_096;
    /// Threshold above which decoder `u8` allocations are exclusively LZ77 ringbuffers
    /// (`context_map <= 16_384`, `dist_context_map <= 1_024`, `context_modes <= 256`).
    const RINGBUF_THRESHOLD_BYTES: usize = 65_536;
    /// Maximum number of retained large decoder ringbuffers per thread.
    const MAX_RETAINED_RINGBUFS: usize = 2;
    /// Maximum retained ringbuffer capacity (`4 MiB + 4 KiB`), covering Nitro's `lgwin = 22`
    /// ringbuffer (`4_194_370` bytes) while dropping anomalous `lgwin = 23/24` buffers.
    const MAX_RETAINED_RINGBUF_CAP: usize = (1 << 22) + 4_096;
    /// Maximum retained small/metadata decoder buffers per element type.
    const MAX_DECOMP_POOLED_SLOTS: usize = 16;
    /// Maximum retained encoder buffers per element type.
    const MAX_COMP_POOLED_SLOTS: usize = 8;
    /// Maximum retained byte capacity for decoder small `u8` buffers (`<= 64 KiB`).
    const MAX_RETAINED_DECOMP_SMALL_BYTES: usize = RINGBUF_THRESHOLD_BYTES;
    /// Maximum retained byte capacity for decoder `u32`/`HuffmanCode` metadata buffers (`512 KiB`).
    const MAX_RETAINED_DECOMP_META_BYTES: usize = 512 * 1024;
    /// Maximum retained byte capacity for a single encoder scratch buffer (`4 MiB + 4 KiB`).
    const MAX_RETAINED_COMP_BUF_BYTES: usize = (1 << 22) + 4_096;

    struct PooledBuf<T>(Vec<T>);

    impl<T> Default for PooledBuf<T> {
        fn default() -> Self {
            Self(Vec::new())
        }
    }

    impl<T> SliceWrapper<T> for PooledBuf<T> {
        fn slice(&self) -> &[T] {
            self.0.as_slice()
        }
    }

    impl<T> SliceWrapperMut<T> for PooledBuf<T> {
        fn slice_mut(&mut self) -> &mut [T] {
            self.0.as_mut_slice()
        }
    }

    struct TypedPool<T, const MAX_SLOTS: usize, const MAX_BUF_BYTES: usize>(Vec<Vec<T>>);

    impl<T, const MAX_SLOTS: usize, const MAX_BUF_BYTES: usize> Default
        for TypedPool<T, MAX_SLOTS, MAX_BUF_BYTES>
    {
        fn default() -> Self {
            Self(Vec::new())
        }
    }

    impl<T: Clone + Default, const MAX_SLOTS: usize, const MAX_BUF_BYTES: usize>
        TypedPool<T, MAX_SLOTS, MAX_BUF_BYTES>
    {
        fn alloc(&mut self, len: usize) -> PooledBuf<T> {
            if len == 0 {
                return PooledBuf(Vec::new());
            }
            let max_reusable_cap = len.saturating_mul(8).max(COMP_IO_BUF_LEN);
            let mut best_fit: Option<(usize, usize)> = None;
            let mut largest_smaller: Option<(usize, usize)> = None;
            for (idx, buf) in self.0.iter().enumerate() {
                let cap = buf.capacity();
                if cap >= len && cap <= max_reusable_cap {
                    if best_fit.is_none_or(|(_, best_cap)| cap < best_cap) {
                        best_fit = Some((idx, cap));
                    }
                } else if cap < len && largest_smaller.is_none_or(|(_, max_cap)| cap > max_cap) {
                    largest_smaller = Some((idx, cap));
                }
            }
            let chosen = best_fit.or_else(|| {
                (self.0.len() >= MAX_SLOTS)
                    .then_some(largest_smaller)
                    .flatten()
            });
            let mut vec = match chosen {
                Some((idx, _)) => self.0.swap_remove(idx),
                None => Vec::with_capacity(len),
            };
            vec.clear();
            vec.resize(len, T::default());
            PooledBuf(vec)
        }

        fn free(&mut self, buf: PooledBuf<T>) {
            let mut vec = buf.0;
            let cap_bytes = vec.capacity().saturating_mul(size_of::<T>());
            if vec.capacity() == 0 || cap_bytes > MAX_BUF_BYTES {
                return;
            }
            vec.clear();
            if self.0.len() < MAX_SLOTS {
                self.0.push(vec);
            } else if let Some((min_idx, min_cap)) = self
                .0
                .iter()
                .enumerate()
                .map(|(idx, existing)| (idx, existing.capacity()))
                .min_by_key(|&(_, cap)| cap)
                && vec.capacity() > min_cap
                && let Some(slot) = self.0.get_mut(min_idx)
            {
                *slot = vec;
            }
        }
    }

    #[derive(Default)]
    struct DecompU8Pool {
        ringbufs: Vec<Vec<u8>>,
        small: TypedPool<u8, MAX_DECOMP_POOLED_SLOTS, MAX_RETAINED_DECOMP_SMALL_BYTES>,
    }

    impl DecompU8Pool {
        fn alloc(&mut self, len: usize) -> PooledBuf<u8> {
            if len <= RINGBUF_THRESHOLD_BYTES {
                return self.small.alloc(len);
            }
            // Large decoder `u8` allocations (> 64 KiB) are exclusively ringbuffers from
            // `BrotliAllocateRingBuffer`. Under `BrotliState::new_strict` (`large_window = false`,
            // `custom_dict_size = 0`):
            // - `WBITS` is bounded to RFC 7932 `10..=24` and `BROTLI_MAX_DISTANCE_BITS = 24`, so
            //   decoded `distance_code` is strictly positive (`1..=536_870_999`) with no i32 wrap.
            // - `BrotliAllocateRingBuffer` explicitly zeroes the two seed context bytes
            //   `ringbuffer[ringbuffer_size - 1]` and `ringbuffer[ringbuffer_size - 2]`.
            // - `max_distance` tracks `<= pos` until an entire ringbuffer wrap has been written by
            //   the current stream, and `WriteRingBuffer` only emits `[partial_pos_out..pos)`.
            // Preserving initialized `Vec<u8>` length avoids a 4 MiB per-message memset without
            // `unsafe` and without cross-message leakage.
            let max_reusable_cap = len.saturating_mul(2);
            let mut best_fit: Option<(usize, usize)> = None;
            let mut largest_smaller: Option<(usize, usize)> = None;
            for (idx, buf) in self.ringbufs.iter().enumerate() {
                let cap = buf.capacity();
                if cap >= len && cap <= max_reusable_cap {
                    if best_fit.is_none_or(|(_, best_cap)| cap < best_cap) {
                        best_fit = Some((idx, cap));
                    }
                } else if cap < len && largest_smaller.is_none_or(|(_, max_cap)| cap > max_cap) {
                    largest_smaller = Some((idx, cap));
                }
            }
            let chosen = best_fit.or_else(|| {
                (self.ringbufs.len() >= MAX_RETAINED_RINGBUFS)
                    .then_some(largest_smaller)
                    .flatten()
            });
            let mut vec = match chosen {
                Some((idx, _)) => self.ringbufs.swap_remove(idx),
                None => Vec::with_capacity(len),
            };
            if vec.len() >= len {
                vec.truncate(len);
            } else {
                vec.resize(len, 0);
            }
            PooledBuf(vec)
        }

        fn free(&mut self, buf: PooledBuf<u8>) {
            let vec = buf.0;
            let cap = vec.capacity();
            if cap == 0 {
                return;
            }
            if cap <= RINGBUF_THRESHOLD_BYTES {
                self.small.free(PooledBuf(vec));
                return;
            }
            if cap > MAX_RETAINED_RINGBUF_CAP {
                return;
            }
            if self.ringbufs.len() < MAX_RETAINED_RINGBUFS {
                self.ringbufs.push(vec);
            } else if let Some((min_idx, min_cap)) = self
                .ringbufs
                .iter()
                .enumerate()
                .map(|(idx, existing)| (idx, existing.capacity()))
                .min_by_key(|&(_, existing_cap)| existing_cap)
                && cap > min_cap
                && let Some(slot) = self.ringbufs.get_mut(min_idx)
            {
                *slot = vec;
            }
        }
    }

    struct DecompPool {
        io_out: Vec<u8>,
        u8s: DecompU8Pool,
        u32s: TypedPool<u32, MAX_DECOMP_POOLED_SLOTS, MAX_RETAINED_DECOMP_META_BYTES>,
        hcs: TypedPool<HuffmanCode, MAX_DECOMP_POOLED_SLOTS, MAX_RETAINED_DECOMP_META_BYTES>,
    }

    impl DecompPool {
        fn new() -> Self {
            Self {
                io_out: vec![0_u8; DECOMP_IO_OUT_LEN],
                u8s: DecompU8Pool::default(),
                u32s: TypedPool::default(),
                hcs: TypedPool::default(),
            }
        }
    }

    struct DecompU8Alloc<'a>(&'a mut DecompU8Pool);

    impl Allocator<u8> for DecompU8Alloc<'_> {
        type AllocatedMemory = PooledBuf<u8>;

        fn alloc_cell(&mut self, len: usize) -> Self::AllocatedMemory {
            self.0.alloc(len)
        }

        fn free_cell(&mut self, data: Self::AllocatedMemory) {
            self.0.free(data);
        }
    }

    struct TypedPoolAlloc<'a, T, const MAX_SLOTS: usize, const MAX_BUF_BYTES: usize>(
        &'a mut TypedPool<T, MAX_SLOTS, MAX_BUF_BYTES>,
    );

    impl<T: Clone + Default, const MAX_SLOTS: usize, const MAX_BUF_BYTES: usize> Allocator<T>
        for TypedPoolAlloc<'_, T, MAX_SLOTS, MAX_BUF_BYTES>
    {
        type AllocatedMemory = PooledBuf<T>;

        fn alloc_cell(&mut self, len: usize) -> Self::AllocatedMemory {
            self.0.alloc(len)
        }

        fn free_cell(&mut self, data: Self::AllocatedMemory) {
            self.0.free(data);
        }
    }

    #[derive(Default)]
    struct CompArenas {
        u8s: TypedPool<u8, MAX_COMP_POOLED_SLOTS, MAX_RETAINED_COMP_BUF_BYTES>,
        u16s: TypedPool<u16, MAX_COMP_POOLED_SLOTS, MAX_RETAINED_COMP_BUF_BYTES>,
        i32s: TypedPool<i32, MAX_COMP_POOLED_SLOTS, MAX_RETAINED_COMP_BUF_BYTES>,
        u32s: TypedPool<u32, MAX_COMP_POOLED_SLOTS, MAX_RETAINED_COMP_BUF_BYTES>,
        u64s: TypedPool<u64, MAX_COMP_POOLED_SLOTS, MAX_RETAINED_COMP_BUF_BYTES>,
        commands: TypedPool<Command, MAX_COMP_POOLED_SLOTS, MAX_RETAINED_COMP_BUF_BYTES>,
        floats: TypedPool<floatX, MAX_COMP_POOLED_SLOTS, MAX_RETAINED_COMP_BUF_BYTES>,
        v8s: TypedPool<v8, MAX_COMP_POOLED_SLOTS, MAX_RETAINED_COMP_BUF_BYTES>,
        s16s: TypedPool<s16, MAX_COMP_POOLED_SLOTS, MAX_RETAINED_COMP_BUF_BYTES>,
        pdfs: TypedPool<PDF, MAX_COMP_POOLED_SLOTS, MAX_RETAINED_COMP_BUF_BYTES>,
        static_commands:
            TypedPool<StaticCommand, MAX_COMP_POOLED_SLOTS, MAX_RETAINED_COMP_BUF_BYTES>,
        hist_literals:
            TypedPool<HistogramLiteral, MAX_COMP_POOLED_SLOTS, MAX_RETAINED_COMP_BUF_BYTES>,
        hist_commands:
            TypedPool<HistogramCommand, MAX_COMP_POOLED_SLOTS, MAX_RETAINED_COMP_BUF_BYTES>,
        hist_distances:
            TypedPool<HistogramDistance, MAX_COMP_POOLED_SLOTS, MAX_RETAINED_COMP_BUF_BYTES>,
        hist_pairs: TypedPool<HistogramPair, MAX_COMP_POOLED_SLOTS, MAX_RETAINED_COMP_BUF_BYTES>,
        context_types: TypedPool<ContextType, MAX_COMP_POOLED_SLOTS, MAX_RETAINED_COMP_BUF_BYTES>,
        huffman_trees: TypedPool<HuffmanTree, MAX_COMP_POOLED_SLOTS, MAX_RETAINED_COMP_BUF_BYTES>,
        zopfli_nodes: TypedPool<ZopfliNode, MAX_COMP_POOLED_SLOTS, MAX_RETAINED_COMP_BUF_BYTES>,
    }

    struct CompPool {
        io_in: Vec<u8>,
        io_out: Vec<u8>,
        arenas: CompArenas,
    }

    impl CompPool {
        fn new() -> Self {
            Self {
                io_in: vec![0_u8; COMP_IO_BUF_LEN],
                io_out: vec![0_u8; COMP_IO_BUF_LEN],
                arenas: CompArenas::default(),
            }
        }
    }

    struct CompPoolAlloc<'a>(&'a mut CompArenas);

    macro_rules! impl_comp_pool_alloc {
        ($($ty:ty => $field:ident),+ $(,)?) => {
            $(
                impl Allocator<$ty> for CompPoolAlloc<'_> {
                    type AllocatedMemory = PooledBuf<$ty>;

                    fn alloc_cell(&mut self, len: usize) -> Self::AllocatedMemory {
                        self.0.$field.alloc(len)
                    }

                    fn free_cell(&mut self, data: Self::AllocatedMemory) {
                        self.0.$field.free(data);
                    }
                }
            )+
        };
    }

    impl_comp_pool_alloc!(
        u8 => u8s,
        u16 => u16s,
        i32 => i32s,
        u32 => u32s,
        u64 => u64s,
        Command => commands,
        floatX => floats,
        v8 => v8s,
        s16 => s16s,
        PDF => pdfs,
        StaticCommand => static_commands,
        HistogramLiteral => hist_literals,
        HistogramCommand => hist_commands,
        HistogramDistance => hist_distances,
        HistogramPair => hist_pairs,
        ContextType => context_types,
        HuffmanTree => huffman_trees,
        ZopfliNode => zopfli_nodes,
    );

    impl BrotliAlloc for CompPoolAlloc<'_> {}

    thread_local! {
        static DECOMP_POOL: RefCell<DecompPool> = RefCell::new(DecompPool::new());
        static COMP_POOL: RefCell<CompPool> = RefCell::new(CompPool::new());
    }

    fn decompress_with_state<AllocU8, AllocU32, AllocHC>(
        compressed: &[u8],
        max_bytes: usize,
        io_out: &mut [u8],
        mut state: BrotliState<AllocU8, AllocU32, AllocHC>,
    ) -> Result<Bytes, NitroAdapterError>
    where
        AllocU8: Allocator<u8>,
        AllocU32: Allocator<u32>,
        AllocHC: Allocator<HuffmanCode>,
    {
        let mut available_in = compressed.len();
        let mut input_offset = 0_usize;
        let mut total_out = 0_usize;
        let mut out: Vec<u8> = Vec::new();

        loop {
            let remaining_allowance = max_bytes.saturating_sub(out.len()).saturating_add(1);
            let mut available_out = io_out.len().min(remaining_allowance);
            let mut output_offset = 0_usize;
            let prev_in = available_in;

            let result = BrotliDecompressStream(
                &mut available_in,
                &mut input_offset,
                compressed,
                &mut available_out,
                &mut output_offset,
                io_out,
                &mut total_out,
                &mut state,
            );

            let produced = output_offset;
            if out.len().saturating_add(produced) > max_bytes {
                return Err(NitroAdapterError::DecompressionLimitExceeded { max_bytes });
            }

            match result {
                BrotliResult::ResultSuccess => {
                    let chunk = io_out.get(..produced).ok_or_else(|| {
                        NitroAdapterError::Decode(
                            "Nitro Brotli decompression output offset out of bounds".to_owned(),
                        )
                    })?;
                    if out.is_empty() {
                        return Ok(Bytes::copy_from_slice(chunk));
                    }
                    out.extend_from_slice(chunk);
                    return Ok(Bytes::from(out));
                }
                BrotliResult::NeedsMoreOutput => {
                    if produced == 0 {
                        return Err(NitroAdapterError::Decode(
                            "Nitro Brotli decompression stalled without output".to_owned(),
                        ));
                    }
                    let chunk = io_out.get(..produced).ok_or_else(|| {
                        NitroAdapterError::Decode(
                            "Nitro Brotli decompression output offset out of bounds".to_owned(),
                        )
                    })?;
                    if out.is_empty() {
                        let initial_cap = compressed
                            .len()
                            .saturating_mul(4)
                            .max(produced.saturating_mul(2))
                            .min(max_bytes);
                        out.reserve(initial_cap);
                    }
                    out.extend_from_slice(chunk);
                }
                BrotliResult::NeedsMoreInput => {
                    if available_in == 0 || available_in == prev_in {
                        return Err(NitroAdapterError::Decode(
                            "Nitro Brotli decompression failed: unexpected EOF".to_owned(),
                        ));
                    }
                    if produced > 0 {
                        let chunk = io_out.get(..produced).ok_or_else(|| {
                            NitroAdapterError::Decode(
                                "Nitro Brotli decompression output offset out of bounds".to_owned(),
                            )
                        })?;
                        if out.is_empty() {
                            let initial_cap = compressed
                                .len()
                                .saturating_mul(4)
                                .max(produced.saturating_mul(2))
                                .min(max_bytes);
                            out.reserve(initial_cap);
                        }
                        out.extend_from_slice(chunk);
                    }
                }
                BrotliResult::ResultFailure => {
                    return Err(NitroAdapterError::Decode(
                        "Nitro Brotli decompression failed: corrupt stream".to_owned(),
                    ));
                }
            }
        }
    }

    pub(super) fn decompress_bounded(
        compressed: &[u8],
        max_bytes: usize,
    ) -> Result<Bytes, NitroAdapterError> {
        if compressed.is_empty() {
            return Err(NitroAdapterError::Decode(
                "empty Brotli payload in Nitro message".to_owned(),
            ));
        }
        let _limit_plus_one = u64::try_from(max_bytes)
            .ok()
            .and_then(|limit| limit.checked_add(1))
            .ok_or(NitroAdapterError::DecompressionLimitExceeded { max_bytes })?;
        let _usize_plus_one = max_bytes
            .checked_add(1)
            .ok_or(NitroAdapterError::DecompressionLimitExceeded { max_bytes })?;

        DECOMP_POOL.with(|cell| {
            cell.try_borrow_mut().map_or_else(
                |_| {
                    let mut io_out = vec![0_u8; DECOMP_IO_OUT_LEN];
                    let state = BrotliState::new_strict(
                        StandardAlloc::default(),
                        StandardAlloc::default(),
                        StandardAlloc::default(),
                    );
                    decompress_with_state(compressed, max_bytes, &mut io_out, state)
                },
                |mut pool| {
                    let pool = &mut *pool;
                    let state = BrotliState::new_strict(
                        DecompU8Alloc(&mut pool.u8s),
                        TypedPoolAlloc(&mut pool.u32s),
                        TypedPoolAlloc(&mut pool.hcs),
                    );
                    decompress_with_state(compressed, max_bytes, &mut pool.io_out, state)
                },
            )
        })
    }

    pub(super) fn compress_nitro(raw: &[u8], quality: u8) -> Result<Bytes, NitroAdapterError> {
        let params = BrotliEncoderParams {
            quality: i32::from(quality),
            lgwin: 22,
            ..Default::default()
        };
        let mut reader = raw;
        let mut out = Vec::new();
        COMP_POOL
            .with(|cell| {
                if let Ok(mut pool) = cell.try_borrow_mut() {
                    let pool = &mut *pool;
                    brotli::BrotliCompressCustomAlloc(
                        &mut reader,
                        &mut out,
                        &mut pool.io_in,
                        &mut pool.io_out,
                        &params,
                        CompPoolAlloc(&mut pool.arenas),
                    )
                } else {
                    let mut io_in = vec![0_u8; COMP_IO_BUF_LEN];
                    let mut io_out = vec![0_u8; COMP_IO_BUF_LEN];
                    brotli::BrotliCompressCustomAlloc(
                        &mut reader,
                        &mut out,
                        &mut io_in,
                        &mut io_out,
                        &params,
                        StandardAlloc::default(),
                    )
                }
            })
            .map_err(|err| {
                NitroAdapterError::Decode(format!("Nitro Brotli compression failed: {err}"))
            })?;
        Ok(Bytes::from(out))
    }

    #[cfg(test)]
    mod tests {
        use std::io::Read as _;

        use brotli::enc::BrotliEncoderParams;

        use super::{COMP_POOL, DECOMP_POOL, MAX_RETAINED_RINGBUF_CAP};
        use crate::decode::{compress_brotli_nitro, decompress_brotli_bounded};
        use crate::error::NitroAdapterError;

        fn reference_decompress(compressed: &[u8]) -> Result<Vec<u8>, std::io::Error> {
            let mut decoder = brotli::Decompressor::new(compressed, 4_096);
            let mut out = Vec::new();
            decoder.read_to_end(&mut out)?;
            Ok(out)
        }

        fn poison_decomp_pool(byte: u8) {
            DECOMP_POOL.with(|cell| {
                let mut pool = cell.borrow_mut();
                pool.io_out.fill(byte);
                for buf in &mut pool.u8s.ringbufs {
                    buf.fill(byte);
                }
            });
        }

        fn prime_and_poison_ringbuffer(poison: u8) {
            let aa_payload = vec![poison; 256 * 1024];
            let aa_compressed = compress_brotli_nitro(&aa_payload, 1).expect("compress poison");
            let aa_decoded =
                decompress_brotli_bounded(&aa_compressed, aa_payload.len()).expect("decode poison");
            assert_eq!(
                aa_decoded.as_ref(),
                aa_payload.as_slice(),
                "poison message round-trip"
            );
            poison_decomp_pool(poison);
            DECOMP_POOL.with(|cell| {
                let pool = cell.borrow();
                assert!(
                    !pool.u8s.ringbufs.is_empty(),
                    "expected retained ringbuffer after 256 KiB lgwin=22 message"
                );
            });
        }

        #[test]
        fn ringbuffer_pool_never_leaks_poison_bytes_on_valid_empty_and_bomb_streams() {
            const POISON: u8 = 0xAA;

            prime_and_poison_ringbuffer(POISON);

            // 1. Valid payloads with zero 0xAA bytes must decode identically with zero leakage.
            for &size in &[
                0_usize, 1, 2, 15, 16, 17, 64, 1_024, 16_384, 32_768, 131_072,
            ] {
                poison_decomp_pool(POISON);
                let mut clean = Vec::with_capacity(size);
                for idx in 0..size {
                    let mut val = u8::try_from((idx % 251).wrapping_mul(3) % 251).unwrap_or(0x55);
                    if val == POISON {
                        val = 0x55;
                    }
                    clean.push(val);
                }
                let compressed = compress_brotli_nitro(&clean, 1).expect("compress clean");
                let decoded =
                    decompress_brotli_bounded(&compressed, size.max(16)).expect("decompress clean");
                assert_eq!(
                    decoded.as_ref(),
                    clean.as_slice(),
                    "size {size} payload mismatch"
                );
                assert!(
                    !decoded.contains(&POISON),
                    "poison byte 0xAA leaked into valid payload of size {size}"
                );
            }

            // 2. Empty compressed input fails closed.
            poison_decomp_pool(POISON);
            let empty_err =
                decompress_brotli_bounded(&[], 4_096).expect_err("empty stream must fail");
            assert!(
                matches!(empty_err, NitroAdapterError::Decode(_)),
                "expected Decode error for empty input"
            );

            // 3. Decompression bombs fail closed immediately at max_bytes + 1.
            let bomb = vec![0x55_u8; 256 * 1024];
            let bomb_compressed = compress_brotli_nitro(&bomb, 6).expect("compress bomb");
            for &limit in &[0_usize, 1, 64, 4_096, 16_384, 32_768] {
                poison_decomp_pool(POISON);
                let err = decompress_brotli_bounded(&bomb_compressed, limit)
                    .expect_err("bomb must exceed max_bytes");
                assert!(
                    matches!(
                        err,
                        NitroAdapterError::DecompressionLimitExceeded { max_bytes } if max_bytes == limit
                    ),
                    "expected DecompressionLimitExceeded({limit}), got {err:?}"
                );
            }
        }

        #[test]
        fn ringbuffer_pool_never_leaks_poison_bytes_on_truncated_and_corrupt_streams() {
            const POISON: u8 = 0xAA;

            prime_and_poison_ringbuffer(POISON);

            // 1. Truncated streams fail closed or never emit 0xAA.
            let sample = vec![0x55_u8; 32_768];
            let sample_compressed = compress_brotli_nitro(&sample, 6).expect("compress sample");
            for trunc_len in 1..sample_compressed.len() {
                poison_decomp_pool(POISON);
                let prefix = sample_compressed.get(..trunc_len).expect("valid prefix");
                if let Ok(decoded) = decompress_brotli_bounded(prefix, sample.len()) {
                    assert!(
                        !decoded.contains(&POISON),
                        "poison byte 0xAA leaked on truncated prefix len={trunc_len}"
                    );
                }
            }

            // 2. Bit-flip mutations across compressed stream (targeting distance/copy commands).
            for byte_idx in 0..sample_compressed.len().min(64) {
                for mask in [0x01_u8, 0x04, 0x10, 0x55, 0xFF] {
                    poison_decomp_pool(POISON);
                    let mut mutated = sample_compressed.to_vec();
                    if let Some(slot) = mutated.get_mut(byte_idx) {
                        *slot ^= mask;
                    }
                    if let Ok(decoded) = decompress_brotli_bounded(&mutated, sample.len()) {
                        assert!(
                            !decoded.contains(&POISON),
                            "poison byte 0xAA leaked on mutated byte {byte_idx} mask {mask:#x}"
                        );
                    }
                }
            }

            // 3. Crafted streams with invalid backreference / large-window header (`WBITS = 0x11`).
            let crafted_cases: [&[u8]; 5] = [
                // Large-window Brotli marker (0x11) requesting WBITS=30 (1 GiB): rejected by strict mode.
                &[0x11, 0x1E, 0x00, 0x00],
                &[0x1B, 0x0F, 0x00, 0x00, 0x24, 0xB0, 0xE2, 0x99, 0x40, 0x12],
                &[0x81, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF],
                &[0x0B, 0x02, 0x80, 0x55, 0x55, 0x55, 0x03],
                &[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF],
            ];
            for (idx, crafted) in crafted_cases.iter().enumerate() {
                poison_decomp_pool(POISON);
                if let Ok(decoded) = decompress_brotli_bounded(crafted, 65_536) {
                    assert!(
                        !decoded.contains(&POISON),
                        "poison byte 0xAA leaked on crafted case {idx}"
                    );
                }
            }
            // Large-window header MUST explicitly fail closed under `BrotliState::new_strict`.
            let lw_err = decompress_brotli_bounded(&[0x11, 0x1E, 0x00, 0x00], 65_536)
                .expect_err("large-window WBITS=30 header must fail closed");
            assert!(
                matches!(lw_err, NitroAdapterError::Decode(_)),
                "expected Decode error for large-window header"
            );
        }

        #[test]
        fn bounded_decompression_enforces_exact_max_bytes_boundary() {
            for &limit in &[
                0_usize, 1, 2, 15, 16, 255, 4_096, 16_383, 16_384, 16_385, 32_768, 65_536,
            ] {
                let exact_payload = vec![0x33_u8; limit];
                let exact_compressed =
                    compress_brotli_nitro(&exact_payload, 1).expect("compress exact");
                let decoded = decompress_brotli_bounded(&exact_compressed, limit)
                    .expect("exact max_bytes payload must succeed");
                assert_eq!(
                    decoded.as_ref(),
                    exact_payload.as_slice(),
                    "exact boundary mismatch for limit={limit}"
                );

                let over_payload = vec![0x33_u8; limit.saturating_add(1)];
                let over_compressed =
                    compress_brotli_nitro(&over_payload, 1).expect("compress over");
                let err = decompress_brotli_bounded(&over_compressed, limit)
                    .expect_err("max_bytes + 1 must fail closed");
                assert!(
                    matches!(
                        err,
                        NitroAdapterError::DecompressionLimitExceeded { max_bytes } if max_bytes == limit
                    ),
                    "expected DecompressionLimitExceeded({limit}) for over-by-1 payload, got {err:?}"
                );
            }

            let tiny = compress_brotli_nitro(b"ok", 1).expect("compress tiny");
            let max_err = decompress_brotli_bounded(&tiny, usize::MAX)
                .expect_err("usize::MAX limit must fail closed");
            assert!(
                matches!(
                    max_err,
                    NitroAdapterError::DecompressionLimitExceeded {
                        max_bytes: usize::MAX
                    }
                ),
                "expected DecompressionLimitExceeded(usize::MAX)"
            );
        }

        #[test]
        fn pool_reentrancy_parity_and_retention_cap() {
            // 1. Parity across qualities q0, q1, q6, q9 and varied sizes (including 256 KiB stress).
            let mut stress = Vec::with_capacity(256 * 1024);
            for i in 0_usize..(256 * 1024) {
                stress.push(u8::try_from((i.wrapping_mul(37) ^ (i >> 5)) & 0xFF).unwrap_or(0));
            }
            let payloads: [&[u8]; 4] = [b"", b"nitro-heartbeat", &[0x7E; 12_345], &stress];
            for quality in [0_u8, 1, 6, 9] {
                for (p_idx, &payload) in payloads.iter().enumerate() {
                    let compressed =
                        compress_brotli_nitro(payload, quality).expect("compress pooled");
                    let ref_decoded = reference_decompress(&compressed)
                        .expect("reference decoder must accept pooled output");
                    assert_eq!(
                        ref_decoded.as_slice(),
                        payload,
                        "reference decode mismatch q={quality} payload={p_idx}"
                    );
                    let pooled_decoded = decompress_brotli_bounded(&compressed, payload.len())
                        .expect("pooled decoder must succeed");
                    assert_eq!(
                        pooled_decoded.as_ref(),
                        payload,
                        "pooled decode mismatch q={quality} payload={p_idx}"
                    );
                }
            }

            // 2. Re-entrancy safety: holding both thread-local RefCell borrows exercises fallback.
            let sample = b"reentrant-nitro-brotli-frame-payload-0123456789";
            DECOMP_POOL.with(|d_cell| {
                COMP_POOL.with(|c_cell| {
                    let _d_guard = d_cell.borrow_mut();
                    let _c_guard = c_cell.borrow_mut();
                    let compressed =
                        compress_brotli_nitro(sample, 1).expect("re-entrant compress fallback");
                    let decoded = decompress_brotli_bounded(&compressed, sample.len())
                        .expect("re-entrant decompress fallback");
                    assert_eq!(
                        decoded.as_ref(),
                        sample.as_slice(),
                        "re-entrant fallback round-trip mismatch"
                    );
                });
            });

            // 3. Bounded pool cap: an anomalous lgwin=24 (16 MiB ringbuffer) stream decodes
            //    cleanly under strict RFC 7932 mode, and its > 4 MiB ringbuffer is dropped rather
            //    than retained forever in TLS.
            let large_input = vec![0x42_u8; 64 * 1024];
            let params_lgwin24 = BrotliEncoderParams {
                quality: 1,
                lgwin: 24,
                ..Default::default()
            };
            let mut reader = large_input.as_slice();
            let mut lgwin24_compressed = Vec::new();
            brotli::BrotliCompress(&mut reader, &mut lgwin24_compressed, &params_lgwin24)
                .expect("compress lgwin=24");
            let decoded = decompress_brotli_bounded(&lgwin24_compressed, large_input.len())
                .expect("decompress lgwin=24");
            assert_eq!(
                decoded.as_ref(),
                large_input.as_slice(),
                "lgwin=24 payload mismatch"
            );
            DECOMP_POOL.with(|cell| {
                let pool = cell.borrow();
                for buf in &pool.u8s.ringbufs {
                    assert!(
                        buf.capacity() <= MAX_RETAINED_RINGBUF_CAP,
                        "oversized ringbuffer capacity {} exceeded cap {MAX_RETAINED_RINGBUF_CAP}",
                        buf.capacity()
                    );
                }
            });
        }
    }
}

/// Decompresses a Brotli stream with a hard upper bound `max_bytes` preventing decompression bombs.
///
/// # Errors
///
/// Returns [`NitroAdapterError::DecompressionLimitExceeded`] (`E9007`) if the decompressed stream
/// exceeds `max_bytes`, or [`NitroAdapterError::Decode`] (`E9007`) if the Brotli bitstream is
/// corrupt.
pub fn decompress_brotli_bounded(
    compressed: &[u8],
    max_bytes: usize,
) -> Result<Bytes, NitroAdapterError> {
    nitro_brotli_pool::decompress_bounded(compressed, max_bytes)
}

/// Compresses `raw` using Nitro's canonical Brotli window (`lgwin = 22`) and `quality` (`0..=11`).
///
/// # Errors
///
/// Returns [`NitroAdapterError::Decode`] (`E9007`) if `quality > 11` or Brotli compression fails.
pub fn compress_brotli_nitro(raw: &[u8], quality: u8) -> Result<Bytes, NitroAdapterError> {
    if quality > MAX_NITRO_BROTLI_LEVEL {
        return Err(NitroAdapterError::Decode(format!(
            "invalid Nitro Brotli compression quality {quality} (max {MAX_NITRO_BROTLI_LEVEL})"
        )));
    }
    nitro_brotli_pool::compress_nitro(raw, quality)
}

/// Computes the canonical signing digest for a Nitro [`BroadcastFeedMessage`].
///
/// Matches upstream Go Nitro `broadcaster/message/message.go`
/// (`BroadcastFeedMessage.SignatureHash(chainId)`) with zero heap allocations via streaming
/// [`Keccak256`].
///
/// Exact byte layout hashed:
/// `keccak256("Arbitrum Nitro Feed:" || chain_id_be64 || sequence_number_be64 || [block_hash] ||
/// [block_metadata] || delayed_messages_read_be64 || header.kind || header.sender ||
/// header.block_number_be64 || header.timestamp_be64 || [header.request_id] ||
/// [minimal_be(header.base_fee_l1)] || raw_l2_msg)`.
#[must_use]
pub fn compute_feed_message_hash(
    chain_id: u64,
    msg: &BroadcastFeedMessage,
    raw_l2_msg: &[u8],
    mode: SignatureHashMode,
) -> B256 {
    compute_feed_message_hash_ref(chain_id, msg.as_feed_ref(), raw_l2_msg, mode)
}

fn compute_feed_message_hash_ref(
    chain_id: u64,
    msg: FeedMessageRef<'_>,
    raw_l2_msg: &[u8],
    mode: SignatureHashMode,
) -> B256 {
    let header = msg.header;
    let mut hasher = Keccak256::new();
    hasher.update(NITRO_FEED_V2_DOMAIN);
    hasher.update(chain_id.to_be_bytes());
    hasher.update(msg.sequence_number.to_be_bytes());
    if let Some(block_hash) = msg.block_hash {
        hasher.update(block_hash.as_slice());
    }
    if let Some(block_meta) = msg.block_metadata
        && !block_meta.is_empty()
    {
        hasher.update(block_meta);
    }
    hasher.update(msg.delayed_messages_read.to_be_bytes());
    hasher.update([header.kind]);
    hasher.update(header.sender.as_slice());
    hasher.update(header.block_number.to_be_bytes());
    hasher.update(header.timestamp.to_be_bytes());
    if let Some(req_id) = header.request_id {
        hasher.update(req_id.as_slice());
    }
    if let Some(base_fee) = header.base_fee_l1 {
        let be = base_fee.to_be_bytes::<32>();
        let first_nz = be.iter().position(|&b| b != 0).unwrap_or(be.len());
        if let Some(minimal) = be.get(first_nz..) {
            hasher.update(minimal);
        }
    }
    hasher.update(raw_l2_msg);

    let item_hash = hasher.finalize();
    match mode {
        SignatureHashMode::NitroFeedV2 => item_hash,
        SignatureHashMode::Eip191PersonalSign => {
            let mut prefixed = Keccak256::new();
            prefixed.update(b"\x19Ethereum Signed Message:\n32");
            prefixed.update(item_hash.as_slice());
            prefixed.finalize()
        }
    }
}

/// Verifies a 65-byte secp256k1 ECDSA signature (`r || s || v`) against `digest` and
/// `expected_signer` using pure-Rust `k256`, rejecting malleable high-s signatures fail-closed.
///
/// # Errors
///
/// Returns [`NitroAdapterError::InvalidSignature`] (`E9006`) if `sig_bytes` is not 65 bytes, has
/// an invalid recovery byte `v`, is high-s malleable, fails public-key recovery, or recovers to a
/// different address than `expected_signer`.
pub fn verify_ecdsa_signature_bytes(
    digest: B256,
    sig_bytes: &[u8],
    expected_signer: Address,
) -> Result<Address, NitroAdapterError> {
    let Some(sig_rs) = sig_bytes.get(0..64) else {
        return Err(NitroAdapterError::InvalidSignature(format!(
            "expected 65-byte ECDSA signature, got {} bytes",
            sig_bytes.len()
        )));
    };
    let Some(&v_byte) = sig_bytes.get(64) else {
        return Err(NitroAdapterError::InvalidSignature(format!(
            "expected 65-byte ECDSA signature, got {} bytes",
            sig_bytes.len()
        )));
    };
    if sig_bytes.len() != 65 {
        return Err(NitroAdapterError::InvalidSignature(format!(
            "expected exact 65-byte ECDSA signature, got {} bytes",
            sig_bytes.len()
        )));
    }

    let rec_byte = match v_byte {
        0 | 27 => 0u8,
        1 | 28 => 1u8,
        other => {
            return Err(NitroAdapterError::InvalidSignature(format!(
                "invalid ECDSA recovery id v={other} (expected 0, 1, 27, or 28)"
            )));
        }
    };
    let recovery_id = RecoveryId::try_from(rec_byte).map_err(|err| {
        NitroAdapterError::InvalidSignature(format!("invalid ECDSA recovery id: {err}"))
    })?;

    let signature = Signature::from_slice(sig_rs).map_err(|err| {
        NitroAdapterError::InvalidSignature(format!("malformed secp256k1 r/s signature: {err}"))
    })?;
    // Enforce EIP-2 low-s canonicalization to prevent signature malleability.
    if signature.normalize_s().is_some() {
        return Err(NitroAdapterError::InvalidSignature(
            "non-canonical high-s ECDSA signature rejected".to_owned(),
        ));
    }

    let verifying_key =
        VerifyingKey::recover_from_prehash(digest.as_slice(), &signature, recovery_id).map_err(
            |err| {
                NitroAdapterError::InvalidSignature(format!("secp256k1 key recovery failed: {err}"))
            },
        )?;
    let recovered = address_from_verifying_key(&verifying_key)?;
    if recovered != expected_signer {
        return Err(NitroAdapterError::InvalidSignature(format!(
            "sequencer signer mismatch: expected {expected_signer}, recovered {recovered}"
        )));
    }
    Ok(recovered)
}

/// Derives an Ethereum 20-byte [`Address`] from a `k256` [`VerifyingKey`].
///
/// # Errors
///
/// Returns [`NitroAdapterError::InvalidSignature`] (`E9006`) if the uncompressed SEC1 point is
/// malformed.
pub fn address_from_verifying_key(key: &VerifyingKey) -> Result<Address, NitroAdapterError> {
    let encoded = key.to_encoded_point(false);
    let Some(uncompressed_xy) = encoded.as_bytes().get(1..65) else {
        return Err(NitroAdapterError::InvalidSignature(
            "unexpected uncompressed secp256k1 public key length".to_owned(),
        ));
    };
    let hash = keccak256(uncompressed_xy);
    let Some(tail) = hash.as_slice().get(12..32) else {
        return Err(NitroAdapterError::InvalidSignature(
            "keccak256 digest slice failure".to_owned(),
        ));
    };
    Ok(Address::from_slice(tail))
}

/// Expected byte length of a recoverable secp256k1 ECDSA signature (`r || s || v`).
const ECDSA_SIGNATURE_BYTES_LEN: usize = 65;

/// Expected hexadecimal character count of a 65-byte ECDSA signature (excluding `0x` / `0X`).
const ECDSA_SIGNATURE_HEX_LEN: usize = 130;

/// Expected Base64 character length of a padded 65-byte ECDSA signature (`ceil(65/3) * 4`).
const ECDSA_SIGNATURE_BASE64_MAX_LEN: usize = 88;

fn decode_signature_bytes(
    encoded: &str,
) -> Result<[u8; ECDSA_SIGNATURE_BYTES_LEN], NitroAdapterError> {
    let trimmed = encoded.trim();
    if trimmed.is_empty() {
        return Err(NitroAdapterError::InvalidSignature(
            "empty sequencer signature string".to_owned(),
        ));
    }
    // Disambiguate `0x`/`0X`-prefixed 65-byte hex signatures (exact 130 ASCII hex chars) from
    // standard Base64-encoded 65-byte Nitro sequencer signatures (88 chars, ~2/4096 of which
    // naturally start with `"0x"` or `"0X"`).
    if let Some(hex_body) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        && hex_body.len() == ECDSA_SIGNATURE_HEX_LEN
        && hex_body.bytes().all(|b| b.is_ascii_hexdigit())
    {
        let mut out = [0u8; ECDSA_SIGNATURE_BYTES_LEN];
        hex::decode_to_slice(hex_body, &mut out).map_err(|err| {
            NitroAdapterError::InvalidSignature(format!("invalid hex signature: {err}"))
        })?;
        return Ok(out);
    }
    if trimmed.len() <= ECDSA_SIGNATURE_BASE64_MAX_LEN {
        let mut stack_buf = [0u8; ECDSA_SIGNATURE_BYTES_LEN + 1];
        match BASE64_STANDARD.decode_slice(trimmed, &mut stack_buf) {
            Ok(ECDSA_SIGNATURE_BYTES_LEN) => {
                let mut out = [0u8; ECDSA_SIGNATURE_BYTES_LEN];
                if let Some(prefix) = stack_buf.get(..ECDSA_SIGNATURE_BYTES_LEN) {
                    out.copy_from_slice(prefix);
                }
                return Ok(out);
            }
            Ok(other_len) => {
                return Err(NitroAdapterError::InvalidSignature(format!(
                    "expected exact {ECDSA_SIGNATURE_BYTES_LEN}-byte ECDSA signature, got {other_len} bytes"
                )));
            }
            Err(DecodeSliceError::DecodeError(err)) => {
                return Err(NitroAdapterError::InvalidSignature(format!(
                    "invalid sequencer signature (expected 65-byte base64 or 0x-prefixed 130-char hex): {err}"
                )));
            }
            Err(DecodeSliceError::OutputSliceTooSmall) => {
                // Fall through to owned decode on oversized signatures to report exact byte length.
            }
        }
    }
    let decoded = BASE64_STANDARD.decode(trimmed).map_err(|err| {
        NitroAdapterError::InvalidSignature(format!(
            "invalid sequencer signature (expected 65-byte base64 or 0x-prefixed 130-char hex): {err}"
        ))
    })?;
    <[u8; ECDSA_SIGNATURE_BYTES_LEN]>::try_from(decoded.as_slice()).map_err(|_| {
        NitroAdapterError::InvalidSignature(format!(
            "expected exact {ECDSA_SIGNATURE_BYTES_LEN}-byte ECDSA signature, got {} bytes",
            decoded.len()
        ))
    })
}

/// Decodes an Arbitrum Nitro `l2Msg` byte payload according to [`L1IncomingMessageHeader::kind`].
///
/// Supports `L2Message` (`UnsignedUserTx`, `ContractTx`, `NonmutatingCall`, recursive `Batch`,
/// `SignedTx`, `Heartbeat`, `SignedCompressedTx`, `BrotliCompressed`), `L2FundedByL1`,
/// `SubmitRetryable`, `EthDeposit`, and `ArbOS` internal frames (`EndOfBlock`, `Initialize`,
/// `BatchPostingReport`, `BatchForGasEstimation`).
///
/// # Errors
///
/// Returns [`NitroAdapterError::Decode`] or [`NitroAdapterError::DecompressionLimitExceeded`]
/// (`E9007`) on truncated, unknown, or malformed payloads.
pub fn decode_l2_message_payload(
    header: &L1IncomingMessageHeader,
    raw_l2_msg: &[u8],
    max_decompressed_bytes: usize,
    max_batch_depth: usize,
    max_batch_items: usize,
) -> Result<(Vec<DecodedNitroTx>, u32), NitroAdapterError> {
    decode_l2_message_payload_with_recovery(
        header,
        raw_l2_msg,
        max_decompressed_bytes,
        max_batch_depth,
        max_batch_items,
        SenderRecoveryMode::Recover,
    )
}

/// Decodes an Arbitrum Nitro `l2Msg` byte payload with configurable [`SenderRecoveryMode`].
///
/// # Errors
///
/// Returns [`NitroAdapterError::Decode`] or [`NitroAdapterError::DecompressionLimitExceeded`]
/// (`E9007`) on truncated, unknown, or malformed payloads.
pub fn decode_l2_message_payload_with_recovery(
    header: &L1IncomingMessageHeader,
    raw_l2_msg: &[u8],
    max_decompressed_bytes: usize,
    max_batch_depth: usize,
    max_batch_items: usize,
    recovery: SenderRecoveryMode,
) -> Result<(Vec<DecodedNitroTx>, u32), NitroAdapterError> {
    decode_l2_message_payload_internal(
        header,
        raw_l2_msg,
        None,
        L2DecodeLimits {
            max_decompressed_bytes,
            max_batch_depth,
            max_batch_items,
            recovery,
            parallel: ParallelMode::Allow,
        },
    )
}

#[inline]
fn bytes_from_slice_or_owner(owner: Option<&Bytes>, slice: &[u8]) -> Bytes {
    if slice.is_empty() {
        return Bytes::new();
    }
    owner.map_or_else(
        || Bytes::copy_from_slice(slice),
        |backing| backing.slice_ref(slice),
    )
}

fn decode_l2_message_payload_internal(
    header: &L1IncomingMessageHeader,
    raw_l2_msg: &[u8],
    owner: Option<&Bytes>,
    limits: L2DecodeLimits,
) -> Result<(Vec<DecodedNitroTx>, u32), NitroAdapterError> {
    let mut txs = Vec::new();
    let mut heartbeats = 0u32;

    match header.message_kind() {
        L1MessageKind::L2Message | L1MessageKind::L2FundedByL1 => {
            decode_l2_inner(
                header,
                raw_l2_msg,
                owner,
                limits,
                0,
                &mut txs,
                &mut heartbeats,
            )?;
        }
        L1MessageKind::SubmitRetryable => {
            let ticket = decode_submit_retryable(header, raw_l2_msg, owner)?;
            txs.push(ticket);
        }
        L1MessageKind::EthDeposit => {
            let deposit = decode_eth_deposit(header, raw_l2_msg)?;
            txs.push(deposit);
        }
        other @ (L1MessageKind::EndOfBlock
        | L1MessageKind::RollupEvent
        | L1MessageKind::BatchForGasEstimation
        | L1MessageKind::Initialize
        | L1MessageKind::BatchPostingReport
        | L1MessageKind::Invalid
        | L1MessageKind::Unknown(_)) => {
            txs.push(DecodedNitroTx::ArbOsInternal {
                l1_kind: other,
                request_id: header.request_id,
                sender: header.sender,
                raw_payload: bytes_from_slice_or_owner(owner, raw_l2_msg),
            });
        }
    }

    Ok((txs, heartbeats))
}

#[derive(Clone, Copy, Debug)]
struct L2DecodeLimits {
    max_decompressed_bytes: usize,
    max_batch_depth: usize,
    max_batch_items: usize,
    recovery: SenderRecoveryMode,
    parallel: ParallelMode,
}

fn decode_l2_inner(
    header: &L1IncomingMessageHeader,
    payload: &[u8],
    owner: Option<&Bytes>,
    limits: L2DecodeLimits,
    depth: usize,
    out_txs: &mut Vec<DecodedNitroTx>,
    out_heartbeats: &mut u32,
) -> Result<(), NitroAdapterError> {
    if depth > limits.max_batch_depth {
        return Err(NitroAdapterError::Decode(format!(
            "Nitro L2Message batch recursion depth exceeded limit {}",
            limits.max_batch_depth
        )));
    }
    let Some((&kind_byte, body)) = payload.split_first() else {
        return Err(NitroAdapterError::Decode(
            "empty Nitro l2Msg payload".to_owned(),
        ));
    };

    match L2MessageKind::from_u8(kind_byte) {
        L2MessageKind::UnsignedUserTx => {
            ensure_tx_budget(out_txs.len(), limits.max_batch_items)?;
            out_txs.push(decode_unsigned_user_tx(header.sender, body, owner)?);
        }
        L2MessageKind::ContractTx => {
            ensure_tx_budget(out_txs.len(), limits.max_batch_items)?;
            out_txs.push(decode_contract_tx(header.sender, body, owner)?);
        }
        L2MessageKind::NonmutatingCall => {
            // Read-only non-mutating call produces no state-mutating tx.
        }
        L2MessageKind::Batch => {
            decode_l2_batch(header, body, owner, limits, depth, out_txs, out_heartbeats)?;
        }
        L2MessageKind::SignedTx => {
            ensure_tx_budget(out_txs.len(), limits.max_batch_items)?;
            out_txs.push(decode_signed_eip2718_tx_with_mode(
                body,
                owner,
                SignedTxEncoding::Plain,
                limits.recovery,
            )?);
        }
        L2MessageKind::Heartbeat => {
            *out_heartbeats = out_heartbeats.saturating_add(1);
        }
        L2MessageKind::SignedCompressedTx => {
            ensure_tx_budget(out_txs.len(), limits.max_batch_items)?;
            let decompressed = decompress_brotli_bounded(body, limits.max_decompressed_bytes)?;
            out_txs.push(decode_signed_eip2718_tx_with_mode(
                &decompressed,
                Some(&decompressed),
                SignedTxEncoding::BrotliCompressed,
                limits.recovery,
            )?);
        }
        L2MessageKind::BrotliCompressed => {
            let decompressed = decompress_brotli_bounded(body, limits.max_decompressed_bytes)?;
            let next_depth = depth.checked_add(1).ok_or_else(|| {
                NitroAdapterError::Decode("compressed batch recursion depth overflow".to_owned())
            })?;
            decode_l2_inner(
                header,
                &decompressed,
                Some(&decompressed),
                limits,
                next_depth,
                out_txs,
                out_heartbeats,
            )?;
        }
        L2MessageKind::Unknown(raw) => {
            return Err(NitroAdapterError::Decode(format!(
                "unsupported Nitro L2MessageKind byte 0x{raw:02x}"
            )));
        }
    }

    Ok(())
}

/// Pre-scans flat leaf `L2MessageKind::Batch` item slices when the batch framing is completely
/// valid and contains no nested `Batch` or `BrotliCompressed` items; returns `None` on any
/// framing/limit/nesting case so the caller falls back to the sequential loop with exact original
/// error ordering.
fn try_scan_flat_batch_items<'a>(body: &'a [u8], max_items: usize) -> Option<Vec<&'a [u8]>> {
    let mut items = Vec::new();
    let mut cursor = body;
    while !cursor.is_empty() {
        if items.len() >= max_items {
            return None;
        }
        let (len_bytes, after_len) = cursor.split_at_checked(8)?;
        let len_arr = <[u8; 8]>::try_from(len_bytes).ok()?;
        let item_len = usize::try_from(u64::from_be_bytes(len_arr)).ok()?;
        let (item_payload, rest) = after_len.split_at_checked(item_len)?;
        if matches!(
            item_payload.first().copied(),
            Some(kind) if kind == L2MessageKind::Batch.as_u8()
                || kind == L2MessageKind::BrotliCompressed.as_u8()
        ) {
            return None;
        }
        items.push(item_payload);
        cursor = rest;
    }
    Some(items)
}

fn decode_l2_batch(
    header: &L1IncomingMessageHeader,
    body: &[u8],
    owner: Option<&Bytes>,
    limits: L2DecodeLimits,
    depth: usize,
    out_txs: &mut Vec<DecodedNitroTx>,
    out_heartbeats: &mut u32,
) -> Result<(), NitroAdapterError> {
    let remaining_budget = limits.max_batch_items.saturating_sub(out_txs.len());
    if matches!(limits.parallel, ParallelMode::Allow)
        && matches!(limits.recovery, SenderRecoveryMode::Recover)
        && let Some(next_depth) = depth.checked_add(1)
        && next_depth <= limits.max_batch_depth
        && let Some(items) = try_scan_flat_batch_items(body, remaining_budget)
    {
        let workers = nitro_k256_worker_count(items.len());
        if workers > 1 {
            let item_limits = L2DecodeLimits {
                parallel: ParallelMode::Inline,
                ..limits
            };
            let chunk_results = run_chunked_decode_tasks(&items, workers, move |chunk| {
                let mut local_txs = Vec::with_capacity(chunk.len());
                let mut local_hb = 0u32;
                for &item_payload in chunk {
                    decode_l2_inner(
                        header,
                        item_payload,
                        owner,
                        item_limits,
                        next_depth,
                        &mut local_txs,
                        &mut local_hb,
                    )?;
                }
                Ok::<_, NitroAdapterError>((local_txs, local_hb))
            });

            out_txs.reserve(items.len());
            for chunk_res in chunk_results {
                let (local_txs, local_hb) = chunk_res?;
                out_txs.extend(local_txs);
                *out_heartbeats = out_heartbeats.saturating_add(local_hb);
            }
            return Ok(());
        }
    }

    let mut cursor = body;
    let mut item_count = 0usize;
    while !cursor.is_empty() {
        item_count = item_count.checked_add(1).ok_or_else(|| {
            NitroAdapterError::Decode("Nitro batch item counter overflow".to_owned())
        })?;
        if item_count > limits.max_batch_items {
            return Err(NitroAdapterError::Decode(format!(
                "Nitro batch item count exceeded limit {}",
                limits.max_batch_items
            )));
        }
        let Some((len_bytes, after_len)) = cursor.split_at_checked(8) else {
            return Err(NitroAdapterError::Decode(
                "truncated 8-byte length prefix in Nitro L2MessageKind::Batch".to_owned(),
            ));
        };
        let len_arr = <[u8; 8]>::try_from(len_bytes).map_err(|_| {
            NitroAdapterError::Decode("invalid batch item length header".to_owned())
        })?;
        let item_len_u64 = u64::from_be_bytes(len_arr);
        let item_len = usize::try_from(item_len_u64).map_err(|_| {
            NitroAdapterError::Decode(format!(
                "Nitro batch item length {item_len_u64} exceeds platform usize"
            ))
        })?;
        let Some((item_payload, rest)) = after_len.split_at_checked(item_len) else {
            return Err(NitroAdapterError::Decode(format!(
                "truncated Nitro batch item: header claimed {item_len} bytes, only {} remaining",
                after_len.len()
            )));
        };
        let next_depth = depth.checked_add(1).ok_or_else(|| {
            NitroAdapterError::Decode("batch recursion depth overflow".to_owned())
        })?;
        decode_l2_inner(
            header,
            item_payload,
            owner,
            limits,
            next_depth,
            out_txs,
            out_heartbeats,
        )?;
        cursor = rest;
    }
    Ok(())
}

fn ensure_tx_budget(current_len: usize, max_items: usize) -> Result<(), NitroAdapterError> {
    if current_len >= max_items {
        return Err(NitroAdapterError::Decode(format!(
            "decoded transaction count exceeded max_batch_items limit {max_items}"
        )));
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SignedTxEncoding {
    Plain,
    BrotliCompressed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct StreamingEip2718Meta {
    to: Option<Address>,
    nonce: u64,
    gas_limit: u64,
}

#[inline]
fn rlp_decode_be_len(len_bytes: &[u8]) -> Option<usize> {
    let &first = len_bytes.first()?;
    if first == 0 || len_bytes.len() > 8 {
        return None;
    }
    let mut val = 0u64;
    for &b in len_bytes {
        val = (val << 8) | u64::from(b);
    }
    usize::try_from(val).ok()
}

/// Splits one canonical RLP byte-string item from `input`, returning `(payload, rest)`.
#[inline]
fn rlp_split_bytes(input: &[u8]) -> Option<(&[u8], &[u8])> {
    let (&prefix, after_prefix) = input.split_first()?;
    if prefix < 0x80 {
        return input.split_at_checked(1);
    }
    if prefix <= 0xb7 {
        let len = usize::from(prefix.saturating_sub(0x80));
        let (payload, rest) = after_prefix.split_at_checked(len)?;
        if len == 1 && payload.first().is_some_and(|&b| b < 0x80) {
            return None;
        }
        return Some((payload, rest));
    }
    if prefix <= 0xbf {
        let len_of_len = usize::from(prefix.saturating_sub(0xb7));
        let (len_bytes, after_len) = after_prefix.split_at_checked(len_of_len)?;
        let len = rlp_decode_be_len(len_bytes)?;
        if len < 56 {
            return None;
        }
        return after_len.split_at_checked(len);
    }
    None
}

/// Splits one canonical RLP list item from `input`, returning `(list_payload, rest)`.
#[inline]
fn rlp_split_list(input: &[u8]) -> Option<(&[u8], &[u8])> {
    let (&prefix, after_prefix) = input.split_first()?;
    if (0xc0..=0xf7).contains(&prefix) {
        let len = usize::from(prefix.saturating_sub(0xc0));
        return after_prefix.split_at_checked(len);
    }
    if prefix >= 0xf8 {
        let len_of_len = usize::from(prefix.saturating_sub(0xf7));
        let (len_bytes, after_len) = after_prefix.split_at_checked(len_of_len)?;
        let len = rlp_decode_be_len(len_bytes)?;
        if len < 56 {
            return None;
        }
        return after_len.split_at_checked(len);
    }
    None
}

#[inline]
fn rlp_read_canonical_u64(input: &[u8]) -> Option<(u64, &[u8])> {
    let (&first, after) = input.split_first()?;
    if first == 0x80 {
        return Some((0, after));
    }
    if first == 0x00 {
        return None;
    }
    if first < 0x80 {
        return Some((u64::from(first), after));
    }
    let (bytes, rest) = rlp_split_bytes(input)?;
    if bytes.is_empty() || bytes.len() > 8 || bytes.first() == Some(&0) {
        return None;
    }
    let mut val = 0u64;
    for &b in bytes {
        val = (val << 8) | u64::from(b);
    }
    Some((val, rest))
}

#[inline]
fn rlp_skip_canonical_uint(input: &[u8], max_bytes: usize) -> Option<&[u8]> {
    let (&first, after) = input.split_first()?;
    if first == 0x80 {
        return Some(after);
    }
    if first == 0x00 {
        return None;
    }
    if first < 0x80 {
        return Some(after);
    }
    let (bytes, rest) = rlp_split_bytes(input)?;
    if bytes.is_empty() || bytes.len() > max_bytes || bytes.first() == Some(&0) {
        return None;
    }
    Some(rest)
}

#[inline]
fn rlp_skip_nonzero_u256(input: &[u8]) -> Option<&[u8]> {
    let (&first, after) = input.split_first()?;
    if first == 0x00 || first == 0x80 {
        return None;
    }
    if first < 0x80 {
        return Some(after);
    }
    let (bytes, rest) = rlp_split_bytes(input)?;
    if bytes.is_empty() || bytes.len() > 32 || bytes.first() == Some(&0) {
        return None;
    }
    Some(rest)
}

#[inline]
fn rlp_read_tx_kind(input: &[u8]) -> Option<(Option<Address>, &[u8])> {
    let (bytes, rest) = rlp_split_bytes(input)?;
    match bytes.len() {
        0 => Some((None, rest)),
        20 => Some((Some(Address::from_slice(bytes)), rest)),
        _ => None,
    }
}

#[inline]
fn rlp_skip_access_list(input: &[u8]) -> Option<&[u8]> {
    if input.first() == Some(&0xc0) {
        return input.get(1..);
    }
    let (mut items, rest) = rlp_split_list(input)?;
    while !items.is_empty() {
        let (entry, next_items) = rlp_split_list(items)?;
        let (addr_bytes, after_addr) = rlp_split_bytes(entry)?;
        if addr_bytes.len() != 20 {
            return None;
        }
        let (mut keys, after_keys) = rlp_split_list(after_addr)?;
        if !after_keys.is_empty() {
            return None;
        }
        while !keys.is_empty() {
            let (slot_bytes, next_keys) = rlp_split_bytes(keys)?;
            if slot_bytes.len() != 32 {
                return None;
            }
            keys = next_keys;
        }
        items = next_items;
    }
    Some(rest)
}

/// Zero-allocation single-pass consensus RLP validator & metadata extractor for canonical
/// Legacy, EIP-2930 (`0x01`), and EIP-1559 (`0x02`) signed transactions under
/// [`SenderRecoveryMode::Skip`]. Returns `None` on any non-canonical byte, edge-case signature
/// (`r == 0`, `s == 0`, non-standard legacy `v`), or newer EIP-4844/EIP-7702 envelope so callers
/// fall back fail-closed to [`EthereumTxEnvelope::decode_2718_exact`].
fn try_decode_eip2718_meta_streaming(raw: &[u8]) -> Option<StreamingEip2718Meta> {
    let (&first, tail) = raw.split_first()?;
    match first {
        0x01 | 0x02 => {
            let (body, trailing) = rlp_split_list(tail)?;
            if !trailing.is_empty() {
                return None;
            }
            let rest = rlp_skip_canonical_uint(body, 8)?;
            let (nonce, rest) = rlp_read_canonical_u64(rest)?;
            let rest = rlp_skip_canonical_uint(rest, 16)?;
            let rest = if first == 0x02 {
                rlp_skip_canonical_uint(rest, 16)?
            } else {
                rest
            };
            let (gas_limit, rest) = rlp_read_canonical_u64(rest)?;
            let (to, rest) = rlp_read_tx_kind(rest)?;
            let rest = rlp_skip_canonical_uint(rest, 32)?;
            let (_, rest) = rlp_split_bytes(rest)?;
            let rest = rlp_skip_access_list(rest)?;
            let (y_parity, rest) = rlp_read_canonical_u64(rest)?;
            if y_parity > 1 {
                return None;
            }
            let rest = rlp_skip_nonzero_u256(rest)?;
            let rest = rlp_skip_nonzero_u256(rest)?;
            rest.is_empty().then_some(StreamingEip2718Meta {
                to,
                nonce,
                gas_limit,
            })
        }
        0xc0..=0xff => {
            let (body, trailing) = rlp_split_list(raw)?;
            if !trailing.is_empty() {
                return None;
            }
            let (nonce, rest) = rlp_read_canonical_u64(body)?;
            let rest = rlp_skip_canonical_uint(rest, 16)?;
            let (gas_limit, rest) = rlp_read_canonical_u64(rest)?;
            let (to, rest) = rlp_read_tx_kind(rest)?;
            let rest = rlp_skip_canonical_uint(rest, 32)?;
            let (_, rest) = rlp_split_bytes(rest)?;
            let (v, rest) = rlp_read_canonical_u64(rest)?;
            if v != 27 && v != 28 && v < 35 {
                return None;
            }
            let rest = rlp_skip_nonzero_u256(rest)?;
            let rest = rlp_skip_nonzero_u256(rest)?;
            rest.is_empty().then_some(StreamingEip2718Meta {
                to,
                nonce,
                gas_limit,
            })
        }
        _ => None,
    }
}

/// Validates exact EIP-2718 framing and computes `tx_hash` without running `k256` ECDSA recovery.
///
/// Sets `sender: None` to eliminate per-transaction secp256k1 point recovery overhead on
/// speculative preconfirmation feed streams.
///
/// # Errors
///
/// Returns [`NitroAdapterError::Decode`] (`E9007`) if `raw` is empty or fails strict EIP-2718
/// decoding.
pub fn decode_signed_eip2718_tx_fast(raw: &[u8]) -> Result<DecodedNitroTx, NitroAdapterError> {
    decode_signed_eip2718_tx_with_mode(raw, None, SignedTxEncoding::Plain, SenderRecoveryMode::Skip)
}

fn decode_signed_eip2718_tx_with_mode(
    raw: &[u8],
    owner: Option<&Bytes>,
    encoding: SignedTxEncoding,
    recovery: SenderRecoveryMode,
) -> Result<DecodedNitroTx, NitroAdapterError> {
    if raw.is_empty() {
        return Err(NitroAdapterError::Decode(
            "empty SignedTx payload in Nitro l2Msg".to_owned(),
        ));
    }
    if matches!(recovery, SenderRecoveryMode::Skip)
        && let Some(meta) = try_decode_eip2718_meta_streaming(raw)
    {
        let tx_hash = keccak256(raw);
        return Ok(DecodedNitroTx::SignedEip2718 {
            raw_eip2718: bytes_from_slice_or_owner(owner, raw),
            tx_hash,
            sender: None,
            to: meta.to,
            nonce: meta.nonce,
            gas_limit: meta.gas_limit,
            compressed: matches!(encoding, SignedTxEncoding::BrotliCompressed),
        });
    }
    let envelope = EthereumTxEnvelope::<TxEip4844>::decode_2718_exact(raw).map_err(|err| {
        NitroAdapterError::Decode(format!("invalid EIP-2718 SignedTx in Nitro l2Msg: {err}"))
    })?;
    let sender = match recovery {
        SenderRecoveryMode::Recover => envelope.recover_signer().ok(),
        SenderRecoveryMode::Skip => None,
    };
    let to = match envelope.kind() {
        TxKind::Call(addr) => Some(addr),
        TxKind::Create => None,
    };
    let nonce = envelope.nonce();
    let gas_limit = envelope.gas_limit();
    let tx_hash = keccak256(raw);
    Ok(DecodedNitroTx::SignedEip2718 {
        raw_eip2718: bytes_from_slice_or_owner(owner, raw),
        tx_hash,
        sender,
        to,
        nonce,
        gas_limit,
        compressed: matches!(encoding, SignedTxEncoding::BrotliCompressed),
    })
}

fn decode_unsigned_user_tx(
    sender: Address,
    body: &[u8],
    owner: Option<&Bytes>,
) -> Result<DecodedNitroTx, NitroAdapterError> {
    let (gas_limit_u256, rest) = read_u256_be(body, "UnsignedUserTx.gas_limit")?;
    let (max_fee_u256, rest) = read_u256_be(rest, "UnsignedUserTx.max_fee_per_gas")?;
    let (nonce_u256, rest) = read_u256_be(rest, "UnsignedUserTx.nonce")?;
    let (to_word, rest) = read_word32(rest, "UnsignedUserTx.to")?;
    let (value, data) = read_u256_be(rest, "UnsignedUserTx.value")?;

    let gas_limit = u64::try_from(gas_limit_u256).map_err(|_| {
        NitroAdapterError::Decode("UnsignedUserTx gas_limit exceeds u64".to_owned())
    })?;
    let max_fee_per_gas = u128::try_from(max_fee_u256).map_err(|_| {
        NitroAdapterError::Decode("UnsignedUserTx max_fee_per_gas exceeds u128".to_owned())
    })?;
    let nonce = u64::try_from(nonce_u256)
        .map_err(|_| NitroAdapterError::Decode("UnsignedUserTx nonce exceeds u64".to_owned()))?;
    let to = address_from_word32_optional(&to_word);

    Ok(DecodedNitroTx::UnsignedUserTx {
        sender,
        gas_limit,
        max_fee_per_gas,
        nonce,
        to,
        value,
        data: bytes_from_slice_or_owner(owner, data),
    })
}

fn decode_contract_tx(
    sender: Address,
    body: &[u8],
    owner: Option<&Bytes>,
) -> Result<DecodedNitroTx, NitroAdapterError> {
    let (gas_limit_u256, rest) = read_u256_be(body, "ContractTx.gas_limit")?;
    let (max_fee_u256, rest) = read_u256_be(rest, "ContractTx.max_fee_per_gas")?;
    let (to_word, rest) = read_word32(rest, "ContractTx.to")?;
    let (value, data) = read_u256_be(rest, "ContractTx.value")?;

    let gas_limit = u64::try_from(gas_limit_u256)
        .map_err(|_| NitroAdapterError::Decode("ContractTx gas_limit exceeds u64".to_owned()))?;
    let max_fee_per_gas = u128::try_from(max_fee_u256).map_err(|_| {
        NitroAdapterError::Decode("ContractTx max_fee_per_gas exceeds u128".to_owned())
    })?;
    let to = address_from_word32_optional(&to_word);

    Ok(DecodedNitroTx::ContractTx {
        sender,
        gas_limit,
        max_fee_per_gas,
        to,
        value,
        data: bytes_from_slice_or_owner(owner, data),
    })
}

fn decode_submit_retryable(
    header: &L1IncomingMessageHeader,
    body: &[u8],
    owner: Option<&Bytes>,
) -> Result<DecodedNitroTx, NitroAdapterError> {
    let (dest_word, rest) = read_word32(body, "SubmitRetryable.dest")?;
    let (l2_call_value, rest) = read_u256_be(rest, "SubmitRetryable.l2_call_value")?;
    let (l1_value, rest) = read_u256_be(rest, "SubmitRetryable.l1_value")?;
    let (max_submission_fee, rest) = read_u256_be(rest, "SubmitRetryable.max_submission_fee")?;
    let (excess_refund_word, rest) = read_word32(rest, "SubmitRetryable.excess_refund")?;
    let (call_value_refund_word, rest) = read_word32(rest, "SubmitRetryable.call_value_refund")?;
    let (gas_limit_u256, rest) = read_u256_be(rest, "SubmitRetryable.gas_limit")?;
    let (max_fee_u256, rest) = read_u256_be(rest, "SubmitRetryable.max_fee_per_gas")?;
    let (data_len_u256, rest) = read_u256_be(rest, "SubmitRetryable.data_len")?;

    let gas_limit = u64::try_from(gas_limit_u256).map_err(|_| {
        NitroAdapterError::Decode("SubmitRetryable gas_limit exceeds u64".to_owned())
    })?;
    let max_fee_per_gas = u128::try_from(max_fee_u256).map_err(|_| {
        NitroAdapterError::Decode("SubmitRetryable max_fee_per_gas exceeds u128".to_owned())
    })?;
    let data_len = usize::try_from(data_len_u256).map_err(|_| {
        NitroAdapterError::Decode("SubmitRetryable data_len exceeds platform usize".to_owned())
    })?;
    let Some((data_slice, _trailing)) = rest.split_at_checked(data_len) else {
        return Err(NitroAdapterError::Decode(format!(
            "truncated SubmitRetryable data: expected {data_len} bytes, got {}",
            rest.len()
        )));
    };

    Ok(DecodedNitroTx::RetryableTicket(Box::new(
        RetryableTicketTx {
            request_id: header.request_id,
            sender: header.sender,
            dest_address: address_from_word32_optional(&dest_word),
            l2_call_value,
            l1_value,
            max_submission_fee,
            excess_fee_refund_address: address_from_word32(&excess_refund_word),
            call_value_refund_address: address_from_word32(&call_value_refund_word),
            gas_limit,
            max_fee_per_gas,
            data: bytes_from_slice_or_owner(owner, data_slice),
        },
    )))
}

fn decode_eth_deposit(
    header: &L1IncomingMessageHeader,
    body: &[u8],
) -> Result<DecodedNitroTx, NitroAdapterError> {
    let Some((dest_bytes, rest)) = body.split_at_checked(20) else {
        return Err(NitroAdapterError::Decode(format!(
            "truncated EthDeposit payload: expected 52 bytes, got {}",
            body.len()
        )));
    };
    let (amount, trailing) = read_u256_be(rest, "EthDeposit.amount")?;
    if !trailing.is_empty() {
        return Err(NitroAdapterError::Decode(format!(
            "unexpected {} trailing bytes in EthDeposit payload",
            trailing.len()
        )));
    }
    Ok(DecodedNitroTx::EthDeposit {
        request_id: header.request_id,
        sender: header.sender,
        dest: Address::from_slice(dest_bytes),
        amount,
    })
}

fn read_word32<'a>(
    input: &'a [u8],
    field: &'static str,
) -> Result<([u8; 32], &'a [u8]), NitroAdapterError> {
    let Some((head, rest)) = input.split_at_checked(32) else {
        return Err(NitroAdapterError::Decode(format!(
            "truncated 32-byte field {field}: only {} bytes remaining",
            input.len()
        )));
    };
    let word = <[u8; 32]>::try_from(head)
        .map_err(|_| NitroAdapterError::Decode(format!("invalid 32-byte field {field}")))?;
    Ok((word, rest))
}

fn read_u256_be<'a>(
    input: &'a [u8],
    field: &'static str,
) -> Result<(U256, &'a [u8]), NitroAdapterError> {
    let (word, rest) = read_word32(input, field)?;
    Ok((U256::from_be_bytes(word), rest))
}

fn address_from_word32(word: &[u8; 32]) -> Address {
    let mut addr = [0u8; 20];
    if let Some(tail) = word.get(12..32) {
        addr.copy_from_slice(tail);
    }
    Address::from(addr)
}

fn address_from_word32_optional(word: &[u8; 32]) -> Option<Address> {
    let addr = address_from_word32(word);
    if addr.is_zero() { None } else { Some(addr) }
}

// =================================================================================================
// ArbOS v60+ ArbGasInfo / ArbOwnerPublic PGA Fee-Mode Probe & ABI Helpers
// =================================================================================================

/// Active Arbitrum One sequencer transaction ordering mode (`SPEC-14 §2.3`, `ADR-030`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed two-mode Arbitrum ordering ontology (PGA 125ms vs FCFS fallback)"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ArbitrumOrderingMode {
    /// `ArbOS` v60+ Priority Gas Auction rounds (`125 ms` rounds post-Timeboost sunset).
    PriorityGasAuction {
        /// Ordering round interval in milliseconds (`125` on Arbitrum One).
        round_interval_ms: u64,
    },
    /// Graceful First-Come-First-Served fallback when `collects_tips == false`.
    FirstComeFirstServed,
}

impl ArbitrumOrderingMode {
    /// Returns `true` iff priority fee tips influence sequencer ordering (PGA mode).
    #[must_use]
    pub const fn is_pga(self) -> bool {
        matches!(self, Self::PriorityGasAuction { .. })
    }
}

/// Decoded 6-tuple returned by `ArbGasInfo.getPricesInWei()` (`0x0000...006c`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArbGasPricesInWei {
    /// Estimated wei per L2 transaction overhead.
    pub per_l2_tx_wei: u128,
    /// Wei per compressed L1 calldata byte.
    pub per_l1_calldata_byte_wei: u128,
    /// Wei per storage allocation unit.
    pub per_storage_allocation_wei: u128,
    /// Base `ArbGas` price in wei.
    pub per_arb_gas_base_wei: u128,
    /// Congestion component of `ArbGas` price in wei.
    pub per_arb_gas_congestion_wei: u128,
    /// Total `ArbGas` price (`base + congestion`) in wei.
    pub per_arb_gas_total_wei: u128,
}

/// Complete Arbitrum One fee & ordering mode snapshot combining `ArbSys`, `ArbGasInfo`, and
/// `ArbOwnerPublic` probes into [`RollupDaModel::ArbitrumNitro`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArbitrumFeeModeSnapshot {
    /// Raw `ArbSys.arbOSVersion()` value (`55 + internal_protocol_version`).
    pub arbos_version: u64,
    /// Internal `ArbOS` protocol version (`arbos_version.saturating_sub(55)`).
    pub arbos_protocol_version: u64,
    /// Effective `collects_tips` setting (`true` -> PGA, `false` -> FCFS fallback).
    pub collects_tips: bool,
    /// Classified sequencer ordering mode (`125 ms` PGA vs FCFS fallback).
    pub ordering_mode: ArbitrumOrderingMode,
    /// Exact `hpm-rpc` [`RollupDaModel::ArbitrumNitro`] ready for protection/routing fee math.
    pub da_model: RollupDaModel,
}

/// ABI-encodes `getCollectTips()` calldata (`0x...`, 4 bytes).
#[must_use]
pub fn encode_get_collect_tips_call() -> Bytes {
    Bytes::copy_from_slice(&getCollectTipsCall::SELECTOR)
}

/// ABI-encodes `getPricesInWei()` calldata (4 bytes).
#[must_use]
pub fn encode_get_prices_in_wei_call() -> Bytes {
    Bytes::copy_from_slice(&getPricesInWeiCall::SELECTOR)
}

/// ABI-encodes `getL1BaseFeeEstimate()` calldata (4 bytes).
#[must_use]
pub fn encode_get_l1_base_fee_estimate_call() -> Bytes {
    Bytes::copy_from_slice(&getL1BaseFeeEstimateCall::SELECTOR)
}

/// ABI-encodes `arbOSVersion()` calldata (4 bytes).
#[must_use]
pub fn encode_arbos_version_call() -> Bytes {
    Bytes::copy_from_slice(&arbOSVersionCall::SELECTOR)
}

/// ABI-encodes `getBrotliCompressionLevel()` calldata (4 bytes).
#[must_use]
pub fn encode_get_brotli_compression_level_call() -> Bytes {
    Bytes::copy_from_slice(&getBrotliCompressionLevelCall::SELECTOR)
}

/// ABI-decodes the `bool` return payload of `getCollectTips()`.
///
/// # Errors
///
/// Returns [`NitroAdapterError::Decode`] (`E9007`) if `data` is not a valid ABI-encoded `bool`.
pub fn decode_collect_tips_return(data: &[u8]) -> Result<bool, NitroAdapterError> {
    getCollectTipsCall::abi_decode_returns_validate(data).map_err(|err| {
        NitroAdapterError::Decode(format!("invalid getCollectTips() return data: {err}"))
    })
}

/// ABI-decodes the 6-tuple `uint256` return payload of `ArbGasInfo.getPricesInWei()`.
///
/// # Errors
///
/// Returns [`NitroAdapterError::Decode`] (`E9007`) if ABI decoding fails or any component overflows
/// `u128`.
pub fn decode_prices_in_wei_return(data: &[u8]) -> Result<ArbGasPricesInWei, NitroAdapterError> {
    let decoded = getPricesInWeiCall::abi_decode_returns_validate(data).map_err(|err| {
        NitroAdapterError::Decode(format!("invalid getPricesInWei() return data: {err}"))
    })?;
    Ok(ArbGasPricesInWei {
        per_l2_tx_wei: narrow_u256_u128(decoded.perL2Tx, "perL2Tx")?,
        per_l1_calldata_byte_wei: narrow_u256_u128(decoded.perL1CalldataByte, "perL1CalldataByte")?,
        per_storage_allocation_wei: narrow_u256_u128(
            decoded.perStorageAllocation,
            "perStorageAllocation",
        )?,
        per_arb_gas_base_wei: narrow_u256_u128(decoded.perArbGasBase, "perArbGasBase")?,
        per_arb_gas_congestion_wei: narrow_u256_u128(
            decoded.perArbGasCongestion,
            "perArbGasCongestion",
        )?,
        per_arb_gas_total_wei: narrow_u256_u128(decoded.perArbGasTotal, "perArbGasTotal")?,
    })
}

/// ABI-decodes the `uint256` return payload of `ArbGasInfo.getL1BaseFeeEstimate()`.
///
/// # Errors
///
/// Returns [`NitroAdapterError::Decode`] (`E9007`) on invalid ABI bytes or `u128` overflow.
pub fn decode_l1_base_fee_estimate_return(data: &[u8]) -> Result<u128, NitroAdapterError> {
    let val = getL1BaseFeeEstimateCall::abi_decode_returns_validate(data).map_err(|err| {
        NitroAdapterError::Decode(format!("invalid getL1BaseFeeEstimate() return data: {err}"))
    })?;
    narrow_u256_u128(val, "getL1BaseFeeEstimate")
}

/// ABI-decodes the `uint256` return payload of `ArbSys.arbOSVersion()`.
///
/// # Errors
///
/// Returns [`NitroAdapterError::Decode`] (`E9007`) on invalid ABI bytes or `u64` overflow.
pub fn decode_arbos_version_return(data: &[u8]) -> Result<u64, NitroAdapterError> {
    let val = arbOSVersionCall::abi_decode_returns_validate(data).map_err(|err| {
        NitroAdapterError::Decode(format!("invalid arbOSVersion() return data: {err}"))
    })?;
    u64::try_from(val)
        .map_err(|_| NitroAdapterError::Decode("arbOSVersion() exceeds u64".to_owned()))
}

/// ABI-decodes the `uint64` return payload of `ArbOwnerPublic.getBrotliCompressionLevel()`.
///
/// # Errors
///
/// Returns [`NitroAdapterError::Decode`] (`E9007`) on invalid ABI bytes or quality `> 11`.
pub fn decode_brotli_level_return(data: &[u8]) -> Result<u8, NitroAdapterError> {
    let raw = getBrotliCompressionLevelCall::abi_decode_returns_validate(data).map_err(|err| {
        NitroAdapterError::Decode(format!(
            "invalid getBrotliCompressionLevel() return data: {err}"
        ))
    })?;
    u8::try_from(raw)
        .ok()
        .filter(|&level| level <= MAX_NITRO_BROTLI_LEVEL)
        .ok_or_else(|| {
            NitroAdapterError::Decode(format!(
                "invalid Nitro Brotli compression level {raw} (expected 0..={MAX_NITRO_BROTLI_LEVEL})"
            ))
        })
}

/// Classifies Arbitrum One's ordering mode (125 ms PGA vs graceful FCFS fallback) and constructs a
/// pinned [`ArbitrumFeeModeSnapshot`].
///
/// Resolution rules matching `crates/hpm-rpc/src/fees.rs` and `ADR-030`:
/// - When `collects_tips_return` is `Some(bytes)`, decodes the `bool` directly (`true` -> 125 ms
///   PGA, `false` -> FCFS fallback).
/// - When `collects_tips_return` is `None` (e.g. `getCollectTips()` reverted on pre-v60 `ArbOS`),
///   falls back to `arbos_version == ARBOS_V9_VERSION_NUMBER` (`64`), otherwise graceful
///   [`ArbitrumOrderingMode::FirstComeFirstServed`].
///
/// # Errors
///
/// Returns [`NitroAdapterError::Decode`] (`E9007`) if `collects_tips_return` is present but
/// malformed or if `brotli_level > 11`.
pub fn classify_arbitrum_fee_mode(
    arbos_version: u64,
    collects_tips_return: Option<&[u8]>,
    l1_base_fee_estimate_wei: u128,
    prices: ArbGasPricesInWei,
    brotli_level: u8,
) -> Result<ArbitrumFeeModeSnapshot, NitroAdapterError> {
    if brotli_level > MAX_NITRO_BROTLI_LEVEL {
        return Err(NitroAdapterError::Decode(format!(
            "invalid Nitro Brotli compression level {brotli_level} (expected 0..={MAX_NITRO_BROTLI_LEVEL})"
        )));
    }
    let collects_tips = match collects_tips_return {
        Some(raw) => decode_collect_tips_return(raw)?,
        None => arbos_version == ARBOS_V9_VERSION_NUMBER,
    };
    let ordering_mode = if collects_tips {
        ArbitrumOrderingMode::PriorityGasAuction {
            round_interval_ms: ARBITRUM_PGA_ROUND_INTERVAL_MS,
        }
    } else {
        ArbitrumOrderingMode::FirstComeFirstServed
    };
    let arbos_protocol_version = arbos_version.saturating_sub(ARBOS_VERSION_OFFSET);
    Ok(ArbitrumFeeModeSnapshot {
        arbos_version,
        arbos_protocol_version,
        collects_tips,
        ordering_mode,
        da_model: RollupDaModel::ArbitrumNitro {
            l1_base_fee_estimate_wei,
            per_l1_calldata_byte_wei: prices.per_l1_calldata_byte_wei,
            l2_base_fee_wei: prices.per_arb_gas_total_wei,
            brotli_level,
            collects_tips,
        },
    })
}

fn narrow_u256_u128(value: U256, field: &'static str) -> Result<u128, NitroAdapterError> {
    u128::try_from(value)
        .map_err(|_| NitroAdapterError::Decode(format!("ArbGasInfo field {field} exceeds u128")))
}

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

fn deserialize_optional_u256_flexible<'de, D>(deserializer: D) -> Result<Option<U256>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum FlexibleU256 {
        U64(u64),
        Str(String),
    }

    let Some(val) = Option::<FlexibleU256>::deserialize(deserializer)? else {
        return Ok(None);
    };
    match val {
        FlexibleU256::U64(n) => Ok(Some(U256::from(n))),
        FlexibleU256::Str(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            trimmed
                .strip_prefix("0x")
                .or_else(|| trimmed.strip_prefix("0X"))
                .map_or_else(
                    || {
                        U256::from_str_radix(trimmed, 10)
                            .map(Some)
                            .map_err(de::Error::custom)
                    },
                    |hex_digits| {
                        U256::from_str_radix(hex_digits, 16)
                            .map(Some)
                            .map_err(de::Error::custom)
                    },
                )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::{SignableTransaction as _, TxEip1559};
    use alloy_eips::eip2718::Encodable2718 as _;
    use alloy_eips::eip2930::AccessList;
    use alloy_primitives::Signature as AlloySignature;
    use hpm_domain::DiagCode;
    use k256::ecdsa::SigningKey;

    fn test_signing_key(seed_byte: u8) -> (SigningKey, Address) {
        let mut key_bytes = [seed_byte; 32];
        if let Some(first) = key_bytes.first_mut() {
            *first = seed_byte.max(1);
        }
        let sk = SigningKey::from_slice(&key_bytes).expect("valid test secp256k1 key");
        let addr = address_from_verifying_key(sk.verifying_key()).expect("address from vk");
        (sk, addr)
    }

    fn sign_digest_65(sk: &SigningKey, digest: B256) -> Vec<u8> {
        let (sig, rec_id) = sk
            .sign_prehash_recoverable(digest.as_slice())
            .expect("sign prehash");
        let mut out = Vec::with_capacity(65);
        out.extend_from_slice(&sig.to_bytes());
        out.push(rec_id.to_byte());
        out
    }

    fn build_signed_eip1559_bytes(nonce: u64, to: Address, seed_byte: u8) -> (Bytes, Address) {
        let (sk, sender) = test_signing_key(seed_byte);
        let tx = TxEip1559 {
            chain_id: Chain::ArbitrumOne.chain_id().0,
            nonce,
            gas_limit: 120_000,
            max_fee_per_gas: 100_000_000,
            max_priority_fee_per_gas: 10_000_000,
            to: TxKind::Call(to),
            value: U256::from(1_000u64),
            input: Bytes::from_static(&[0xde, 0xad, 0xbe, 0xef]),
            access_list: AccessList::default(),
        };
        let sighash = tx.signature_hash();
        let (sig, rec_id) = sk
            .sign_prehash_recoverable(sighash.as_slice())
            .expect("sign eip1559");
        let sig_bytes = sig.to_bytes();
        let r = U256::from_be_slice(sig_bytes.get(0..32).expect("r slice"));
        let s = U256::from_be_slice(sig_bytes.get(32..64).expect("s slice"));
        let alloy_sig = AlloySignature::new(r, s, rec_id.is_y_odd());
        let signed = tx.into_signed(alloy_sig);
        let envelope = EthereumTxEnvelope::<TxEip4844>::Eip1559(signed);
        (Bytes::from(envelope.encoded_2718()), sender)
    }

    fn word32_from_address(addr: Address) -> [u8; 32] {
        let mut word = [0u8; 32];
        if let Some(tail) = word.get_mut(12..32) {
            tail.copy_from_slice(addr.as_slice());
        }
        word
    }

    fn build_batch_payload(items: &[Vec<u8>]) -> Vec<u8> {
        let mut out = vec![L2MessageKind::Batch.as_u8()];
        for item in items {
            let len = u64::try_from(item.len()).expect("len u64");
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(item);
        }
        out
    }

    fn build_unsigned_user_tx_payload(target: Address, nonce: u64, value: u64) -> Vec<u8> {
        let mut out = vec![L2MessageKind::UnsignedUserTx.as_u8()];
        out.extend_from_slice(&U256::from(250_000u64).to_be_bytes::<32>());
        out.extend_from_slice(&U256::from(100_000_000u64).to_be_bytes::<32>());
        out.extend_from_slice(&U256::from(nonce).to_be_bytes::<32>());
        out.extend_from_slice(&word32_from_address(target));
        out.extend_from_slice(&U256::from(value).to_be_bytes::<32>());
        out.extend_from_slice(&[0xaa, 0xbb]);
        out
    }

    fn build_retryable_payload(target: Address, refund: Address) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&word32_from_address(target));
        out.extend_from_slice(&U256::from(10u64).to_be_bytes::<32>());
        out.extend_from_slice(&U256::from(500u64).to_be_bytes::<32>());
        out.extend_from_slice(&U256::from(25u64).to_be_bytes::<32>());
        out.extend_from_slice(&word32_from_address(refund));
        out.extend_from_slice(&word32_from_address(refund));
        out.extend_from_slice(&U256::from(500_000u64).to_be_bytes::<32>());
        out.extend_from_slice(&U256::from(100_000_000u64).to_be_bytes::<32>());
        out.extend_from_slice(&U256::from(4u64).to_be_bytes::<32>());
        out.extend_from_slice(&[0x01, 0x02, 0x03, 0x04]);
        out
    }

    fn make_feed_msg(
        seq: u64,
        delayed_read: u64,
        kind: L1MessageKind,
        sender: Address,
        l2_raw: &[u8],
        signer: Option<&SigningKey>,
    ) -> BroadcastFeedMessage {
        let mut msg = BroadcastFeedMessage {
            sequence_number: seq,
            message: MessageWithMetadata {
                message: L1IncomingMessage {
                    header: L1IncomingMessageHeader {
                        kind: kind.as_u8(),
                        sender,
                        block_number: 21_500_000,
                        timestamp: 1_796_340_000u64.saturating_add(seq),
                        request_id: (kind != L1MessageKind::L2Message)
                            .then_some(B256::repeat_byte(0xAA)),
                        base_fee_l1: Some(U256::from(15_000_000_000u64)),
                    },
                    l2_msg: BASE64_STANDARD.encode(l2_raw),
                },
                delayed_messages_read: delayed_read,
            },
            signature: None,
            block_hash: None,
            block_metadata: None,
        };
        if let Some(sk) = signer {
            let digest = compute_feed_message_hash(
                Chain::ArbitrumOne.chain_id().0,
                &msg,
                l2_raw,
                SignatureHashMode::NitroFeedV2,
            );
            let sig = sign_digest_65(sk, digest);
            msg.signature = Some(BASE64_STANDARD.encode(sig));
        }
        msg
    }

    fn build_full_broadcast_fixture(
        seq_sk: &SigningKey,
        target: Address,
        refund: Address,
    ) -> (BroadcastMessage, Bytes, Address, Bytes, Address) {
        let (raw_tx1, sender1) = build_signed_eip1559_bytes(0, target, 0x31);
        let mut l2_single = vec![L2MessageKind::SignedCompressedTx.as_u8()];
        l2_single.extend_from_slice(&compress_brotli_nitro(&raw_tx1, 4).expect("compress tx1"));

        let (raw_tx2, sender2) = build_signed_eip1559_bytes(1, target, 0x32);
        let mut item_signed = vec![L2MessageKind::SignedTx.as_u8()];
        item_signed.extend_from_slice(&raw_tx2);
        let batch_raw = build_batch_payload(&[
            item_signed,
            build_unsigned_user_tx_payload(target, 7, 555),
            vec![L2MessageKind::Heartbeat.as_u8()],
        ]);
        let mut l2_batch = vec![L2MessageKind::BrotliCompressed.as_u8()];
        l2_batch.extend_from_slice(&compress_brotli_nitro(&batch_raw, 4).expect("compress batch"));

        let retryable_raw = build_retryable_payload(target, refund);
        let mut eth_deposit_raw = Vec::with_capacity(52);
        eth_deposit_raw.extend_from_slice(refund.as_slice());
        eth_deposit_raw
            .extend_from_slice(&U256::from(1_000_000_000_000_000_000u64).to_be_bytes::<32>());

        let frame = BroadcastMessage {
            version: NITRO_BROADCAST_FEED_VERSION,
            messages: vec![
                make_feed_msg(
                    100,
                    10,
                    L1MessageKind::L2Message,
                    Address::ZERO,
                    &l2_single,
                    Some(seq_sk),
                ),
                make_feed_msg(
                    101,
                    10,
                    L1MessageKind::L2Message,
                    Address::repeat_byte(0x99),
                    &l2_batch,
                    Some(seq_sk),
                ),
                make_feed_msg(
                    102,
                    11,
                    L1MessageKind::SubmitRetryable,
                    Address::repeat_byte(0x55),
                    &retryable_raw,
                    Some(seq_sk),
                ),
                make_feed_msg(
                    103,
                    12,
                    L1MessageKind::EthDeposit,
                    Address::repeat_byte(0x66),
                    &eth_deposit_raw,
                    Some(seq_sk),
                ),
            ],
            confirmed_sequence_number_message: Some(ConfirmedSequenceNumberMessage {
                sequence_number: 99,
            }),
        };
        (frame, raw_tx1, sender1, raw_tx2, sender2)
    }

    #[test]
    fn decodes_brotli_signed_tx_batch_heartbeat_and_delayed_l1_messages() {
        let (seq_sk, seq_addr) = test_signing_key(0x21);
        let target = Address::repeat_byte(0x42);
        let refund = Address::repeat_byte(0x77);
        let (frame, raw_tx1, sender1, raw_tx2, sender2) =
            build_full_broadcast_fixture(&seq_sk, target, refund);

        let raw_json = serde_json::to_string(&frame).expect("serialize BroadcastMessage");
        let mut frame_decoder = NitroFrameDecoder::new(NitroDecoderConfig {
            signature_verifier: Some(NitroSignatureVerifier::new(seq_addr)),
            initial_sequence_number: Some(100),
            ..NitroDecoderConfig::default()
        });
        let items = frame_decoder
            .decode_json_frame(&raw_json)
            .expect("decode valid signed Nitro feed frame");
        assert_eq!(items.len(), 4);
        assert_eq!(frame_decoder.tracker().expected_next_seq(), Some(104));
        assert_eq!(frame_decoder.tracker().last_confirmed_seq(), Some(99));

        let msg0 = items.first().expect("msg 0");
        assert_eq!(msg0.verified_signer, Some(seq_addr));
        assert!(!msg0.requires_canonical_reconciliation);
        assert_eq!(msg0.signed_eip2718_payloads(), vec![raw_tx1]);
        assert!(matches!(
            msg0.transactions.first(),
            Some(DecodedNitroTx::SignedEip2718 {
                sender,
                compressed: true,
                to,
                ..
            }) if *sender == Some(sender1) && *to == Some(target)
        ));

        let msg1 = items.get(1).expect("msg 1");
        assert_eq!(msg1.heartbeat_count, 1);
        assert_eq!(msg1.transactions.len(), 2);
        assert!(msg1.requires_canonical_reconciliation);
        assert_eq!(msg1.signed_eip2718_payloads(), vec![raw_tx2]);
        assert!(matches!(
            msg1.transactions.first(),
            Some(DecodedNitroTx::SignedEip2718 { sender, .. }) if *sender == Some(sender2)
        ));
        assert!(matches!(
            msg1.transactions.get(1),
            Some(DecodedNitroTx::UnsignedUserTx { nonce: 7, value, data, .. })
                if *value == U256::from(555u64) && data.as_ref() == [0xaa, 0xbb]
        ));

        let msg2 = items.get(2).expect("msg 2");
        assert_eq!(msg2.delayed_inbox_delta, 1);
        assert!(msg2.requires_canonical_reconciliation);
        assert!(matches!(
            msg2.transactions.first(),
            Some(DecodedNitroTx::RetryableTicket(ticket))
                if ticket.dest_address == Some(target)
                    && ticket.gas_limit == 500_000
                    && ticket.data.as_ref() == [0x01, 0x02, 0x03, 0x04]
        ));

        let msg3 = items.get(3).expect("msg 3");
        assert_eq!(msg3.delayed_inbox_delta, 1);
        assert!(matches!(
            msg3.transactions.first(),
            Some(DecodedNitroTx::EthDeposit { dest, amount, .. })
                if *dest == refund && *amount == U256::from(1_000_000_000_000_000_000u64)
        ));
    }

    #[test]
    fn rejects_high_s_malleable_sig_and_verifies_eip191_mode() {
        let (seq_sk, seq_addr) = test_signing_key(0x55);
        let heartbeat = vec![L2MessageKind::Heartbeat.as_u8()];
        let mut msg = make_feed_msg(
            1,
            0,
            L1MessageKind::L2Message,
            Address::ZERO,
            &heartbeat,
            None,
        );
        let digest = compute_feed_message_hash(
            Chain::ArbitrumOne.chain_id().0,
            &msg,
            &heartbeat,
            SignatureHashMode::Eip191PersonalSign,
        );
        let valid_sig = sign_digest_65(&seq_sk, digest);
        msg.signature = Some(format!("0x{}", hex::encode(&valid_sig)));

        let verifier =
            NitroSignatureVerifier::with_mode(seq_addr, SignatureHashMode::Eip191PersonalSign);
        let recovered = verifier
            .verify_feed_message(Chain::ArbitrumOne.chain_id().0, &msg, &heartbeat)
            .expect("valid EIP-191 signature");
        assert_eq!(recovered, seq_addr);

        // Replace s with n - s (secp256k1 order) to craft a high-s malleable signature.
        let secp_n = U256::from_str_radix(
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141",
            16,
        )
        .expect("secp256k1 order");
        let s_low = U256::from_be_slice(valid_sig.get(32..64).expect("s bytes"));
        let s_high = secp_n.saturating_sub(s_low);
        let mut high_s_sig = valid_sig;
        if let Some(s_slice) = high_s_sig.get_mut(32..64) {
            s_slice.copy_from_slice(&s_high.to_be_bytes::<32>());
        }
        if let Some(v_slot) = high_s_sig.get_mut(64) {
            *v_slot ^= 1;
        }
        let err = verify_ecdsa_signature_bytes(digest, &high_s_sig, seq_addr)
            .expect_err("high-s malleable signature must fail closed");
        assert_eq!(err.diag_code(), DiagCode::E9006);
    }

    #[test]
    fn rejects_delayed_inbox_regression_and_excessive_batch_depth() {
        let heartbeat = vec![L2MessageKind::Heartbeat.as_u8()];
        let mut frame_decoder = NitroFrameDecoder::new(NitroDecoderConfig {
            max_batch_depth: 1,
            ..NitroDecoderConfig::default()
        });
        let msg0 = make_feed_msg(
            10,
            5,
            L1MessageKind::L2Message,
            Address::ZERO,
            &heartbeat,
            None,
        );
        frame_decoder
            .decode_single_feed_message(&msg0)
            .expect("initial message");

        let regressed = make_feed_msg(
            11,
            4,
            L1MessageKind::L2Message,
            Address::ZERO,
            &heartbeat,
            None,
        );
        let err = frame_decoder
            .decode_single_feed_message(&regressed)
            .expect_err("delayedMessagesRead regression must fail with E9004");
        assert_eq!(err.diag_code(), DiagCode::E9004);
        assert!(matches!(
            err,
            NitroAdapterError::DelayedMessagesRegression {
                previous: 5,
                observed: 4
            }
        ));

        // Nested batch exceeding max_batch_depth = 1 fails with E9007.
        let inner = build_batch_payload(&[heartbeat]);
        let outer = build_batch_payload(&[inner]);
        let deep_msg = make_feed_msg(11, 5, L1MessageKind::L2Message, Address::ZERO, &outer, None);
        let err = frame_decoder
            .decode_single_feed_message(&deep_msg)
            .expect_err("excessive batch depth must fail");
        assert_eq!(err.diag_code(), DiagCode::E9007);
    }

    #[test]
    fn rejects_sequence_gap_with_e9004_and_tampered_signature_with_e9006() {
        let (seq_sk, seq_addr) = test_signing_key(0x44);
        let heartbeat = vec![L2MessageKind::Heartbeat.as_u8()];

        let mut frame_decoder = NitroFrameDecoder::new(NitroDecoderConfig {
            signature_verifier: Some(NitroSignatureVerifier::new(seq_addr)),
            initial_sequence_number: Some(50),
            ..NitroDecoderConfig::default()
        });

        // Tampered signature MUST fail closed with E9006 without advancing sequence tracker!
        let mut tampered = make_feed_msg(
            50,
            1,
            L1MessageKind::L2Message,
            Address::ZERO,
            &heartbeat,
            Some(&seq_sk),
        );
        let mut sig_bytes = BASE64_STANDARD
            .decode(tampered.signature.as_ref().expect("sig"))
            .expect("decode sig");
        if let Some(byte) = sig_bytes.get_mut(10) {
            *byte ^= 0xff;
        }
        tampered.signature = Some(BASE64_STANDARD.encode(sig_bytes));

        let err = frame_decoder
            .decode_single_feed_message(&tampered)
            .expect_err("tampered sig must fail closed");
        assert_eq!(err.diag_code(), DiagCode::E9006);
        assert!(err.is_signature_failure());
        assert_eq!(frame_decoder.tracker().expected_next_seq(), Some(50));

        // Missing signature when verifier configured also fails closed with E9006.
        let unsigned = make_feed_msg(
            50,
            1,
            L1MessageKind::L2Message,
            Address::ZERO,
            &heartbeat,
            None,
        );
        let err = frame_decoder
            .decode_single_feed_message(&unsigned)
            .expect_err("missing sig must fail closed");
        assert_eq!(err.diag_code(), DiagCode::E9006);

        // Valid seq 50 succeeds, then jumping to seq 52 triggers E9004!
        let valid_50 = make_feed_msg(
            50,
            1,
            L1MessageKind::L2Message,
            Address::ZERO,
            &heartbeat,
            Some(&seq_sk),
        );
        frame_decoder
            .decode_single_feed_message(&valid_50)
            .expect("seq 50 valid");
        assert_eq!(frame_decoder.tracker().expected_next_seq(), Some(51));

        let gap_52 = make_feed_msg(
            52,
            1,
            L1MessageKind::L2Message,
            Address::ZERO,
            &heartbeat,
            Some(&seq_sk),
        );
        let err = frame_decoder
            .decode_single_feed_message(&gap_52)
            .expect_err("sequence gap 51 -> 52 must emit E9004");
        assert_eq!(err.diag_code(), DiagCode::E9004);
        assert!(matches!(
            err,
            NitroAdapterError::SequenceGap {
                expected: 51,
                observed: 52
            }
        ));
    }

    #[test]
    fn enforces_brotli_decompression_bomb_limit() {
        let zeros = vec![0u8; 64 * 1024];
        let compressed = compress_brotli_nitro(&zeros, 6).expect("compress zeros");
        assert!(compressed.len() < 128, "zeros compress tiny");

        let err = decompress_brotli_bounded(&compressed, 1024)
            .expect_err("decompression exceeding 1024 bytes must fail");
        assert_eq!(err.diag_code(), DiagCode::E9007);
        assert!(matches!(
            err,
            NitroAdapterError::DecompressionLimitExceeded { max_bytes: 1024 }
        ));
    }

    #[test]
    fn classifies_arbos_v60_pga_vs_fcfs_fallback() {
        let prices = ArbGasPricesInWei {
            per_l2_tx_wei: 0,
            per_l1_calldata_byte_wei: 1_500_000_000,
            per_storage_allocation_wei: 2_000_000_000,
            per_arb_gas_base_wei: 10_000_000,
            per_arb_gas_congestion_wei: 5_000_000,
            per_arb_gas_total_wei: 15_000_000,
        };

        let true_encoded = getCollectTipsCall::abi_encode_returns(&true);
        let pga = classify_arbitrum_fee_mode(
            ARBOS_V60_VERSION_NUMBER,
            Some(&true_encoded),
            20_000_000_000,
            prices,
            1,
        )
        .expect("classify PGA");
        assert!(pga.collects_tips);
        assert_eq!(pga.arbos_protocol_version, 60);
        assert_eq!(
            pga.ordering_mode,
            ArbitrumOrderingMode::PriorityGasAuction {
                round_interval_ms: ARBITRUM_PGA_ROUND_INTERVAL_MS
            }
        );
        assert!(pga.ordering_mode.is_pga());
        assert_eq!(
            pga.da_model,
            RollupDaModel::ArbitrumNitro {
                l1_base_fee_estimate_wei: 20_000_000_000,
                per_l1_calldata_byte_wei: 1_500_000_000,
                l2_base_fee_wei: 15_000_000,
                brotli_level: 1,
                collects_tips: true,
            }
        );

        let false_encoded = getCollectTipsCall::abi_encode_returns(&false);
        let fcfs = classify_arbitrum_fee_mode(
            ARBOS_V60_VERSION_NUMBER,
            Some(&false_encoded),
            20_000_000_000,
            prices,
            1,
        )
        .expect("classify FCFS");
        assert!(!fcfs.collects_tips);
        assert_eq!(
            fcfs.ordering_mode,
            ArbitrumOrderingMode::FirstComeFirstServed
        );
        assert!(!fcfs.ordering_mode.is_pga());

        // Pre-v60 revert fallback: None on v55 -> graceful FCFS.
        let fallback_fcfs = classify_arbitrum_fee_mode(110, None, 20_000_000_000, prices, 1)
            .expect("fallback fcfs");
        assert!(!fallback_fcfs.collects_tips);
        assert_eq!(
            fallback_fcfs.ordering_mode,
            ArbitrumOrderingMode::FirstComeFirstServed
        );
    }

    #[test]
    fn parses_spec14_flattened_broadcast_feed_message_json() {
        let heartbeat_b64 = BASE64_STANDARD.encode([L2MessageKind::Heartbeat.as_u8()]);
        let json = format!(
            r#"{{
                "version": 1,
                "messages": [
                    {{
                        "sequenceNumber": 7,
                        "message": {{
                            "header": {{
                                "kind": 3,
                                "sender": "0x0000000000000000000000000000000000000000",
                                "blockNumber": 22000000,
                                "timestamp": 1796340100,
                                "requestId": null,
                                "baseFeeL1": "0x3b9aca00"
                            }},
                            "l2Msg": "{heartbeat_b64}"
                        }},
                        "delayedMessagesRead": 42
                    }}
                ]
            }}"#
        );
        let mut frame_decoder = NitroFrameDecoder::new(NitroDecoderConfig::default());
        let items = frame_decoder
            .decode_json_frame(&json)
            .expect("parse flat JSON");
        assert_eq!(items.len(), 1);
        let first = items.first().expect("first decoded item");
        assert_eq!(first.sequence_number, 7);
        assert_eq!(first.delayed_messages_read, 42);
        assert_eq!(first.heartbeat_count, 1);
        assert_eq!(first.header.base_fee_l1, Some(U256::from(1_000_000_000u64)));
    }

    #[test]
    fn l1_message_kinds_match_upstream_go_nitro_incomingmessage_constants() {
        let expected = [
            (3u8, L1MessageKind::L2Message),
            (6u8, L1MessageKind::EndOfBlock),
            (7u8, L1MessageKind::L2FundedByL1),
            (8u8, L1MessageKind::RollupEvent),
            (9u8, L1MessageKind::SubmitRetryable),
            (10u8, L1MessageKind::BatchForGasEstimation),
            (11u8, L1MessageKind::Initialize),
            (12u8, L1MessageKind::EthDeposit),
            (13u8, L1MessageKind::BatchPostingReport),
            (0xffu8, L1MessageKind::Invalid),
        ];
        for (discriminant, kind) in expected {
            assert_eq!(
                L1MessageKind::from_u8(discriminant),
                kind,
                "from_u8({discriminant}) mismatch"
            );
            assert_eq!(kind.as_u8(), discriminant, "as_u8({kind:?}) mismatch");
        }
        // Previously misassigned values 4 and 14 must NOT map to L2FundedByL1 / Invalid!
        assert_eq!(L1MessageKind::from_u8(4), L1MessageKind::Unknown(4));
        assert_eq!(L1MessageKind::from_u8(5), L1MessageKind::Unknown(5));
        assert_eq!(L1MessageKind::from_u8(14), L1MessageKind::Unknown(14));
    }

    #[test]
    fn go_nitro_signature_v2_wire_format_and_exact_signature_hash_golden_vector() {
        let sk = SigningKey::from_bytes(&[0x42u8; 32].into()).expect("signing key");
        let signer_addr = address_from_verifying_key(sk.verifying_key()).expect("addr");
        let chain_id = Chain::ArbitrumOne.chain_id().0;
        let seq = 123_456u64;
        let delayed = 789u64;
        let block_hash = B256::repeat_byte(0xab);
        let block_meta = Bytes::from_static(&[0xde, 0xad, 0xbe, 0xef]);
        let sender = address!("0x1111111111111111111111111111111111111111");
        let l1_block = 22_000_001u64;
        let ts = 1_796_340_999u64;
        let base_fee_l1 = U256::from(0x03b9_aca0u64); // 62_500_000 -> minimal BE = [0x03, 0xb9, 0xac, 0xa0]
        let raw_l2_msg = [L2MessageKind::Heartbeat.as_u8()];

        // Compute independent golden byte-for-byte digest per Go Nitro broadcaster/message/message.go:
        // keccak256("Arbitrum Nitro Feed:" || chainId || seq || blockHash || blockMetadata ||
        //           delayedMessagesRead || kind || poster || blockNumber || timestamp ||
        //           [requestId omitted when nil] || minimalBE(baseFeeL1) || raw_l2_msg)
        let mut expected_preimage = Vec::new();
        expected_preimage.extend_from_slice(b"Arbitrum Nitro Feed:");
        expected_preimage.extend_from_slice(&chain_id.to_be_bytes());
        expected_preimage.extend_from_slice(&seq.to_be_bytes());
        expected_preimage.extend_from_slice(block_hash.as_slice());
        expected_preimage.extend_from_slice(block_meta.as_ref());
        expected_preimage.extend_from_slice(&delayed.to_be_bytes());
        expected_preimage.push(L1MessageKind::L2Message.as_u8());
        expected_preimage.extend_from_slice(sender.as_slice());
        expected_preimage.extend_from_slice(&l1_block.to_be_bytes());
        expected_preimage.extend_from_slice(&ts.to_be_bytes());
        // requestId is None -> omitted (NOT 32 zero bytes!)
        expected_preimage.extend_from_slice(&[0x03, 0xb9, 0xac, 0xa0]); // Go (*big.Int).Bytes()
        expected_preimage.extend_from_slice(&raw_l2_msg); // raw l2Msg directly, NOT keccak256(l2Msg)!
        let golden_digest = keccak256(&expected_preimage);

        let sig_bytes = sign_digest_65(&sk, golden_digest);
        let sig_b64 = BASE64_STANDARD.encode(sig_bytes);
        let meta_b64 = BASE64_STANDARD.encode(block_meta.as_ref());
        let l2_b64 = BASE64_STANDARD.encode(raw_l2_msg);

        // Parse canonical Go Nitro JSON with "signatureV2", "blockHash", and "blockMetadata"!
        let wire_json = format!(
            r#"{{
                "version": 1,
                "messages": [
                    {{
                        "sequenceNumber": {seq},
                        "message": {{
                            "message": {{
                                "header": {{
                                    "kind": 3,
                                    "sender": "{sender:#x}",
                                    "blockNumber": {l1_block},
                                    "timestamp": {ts},
                                    "requestId": null,
                                    "baseFeeL1": "0x3b9aca0"
                                }},
                                "l2Msg": "{l2_b64}"
                            }},
                            "delayedMessagesRead": {delayed}
                        }},
                        "signatureV2": "{sig_b64}",
                        "blockHash": "{block_hash:#x}",
                        "blockMetadata": "{meta_b64}"
                    }}
                ]
            }}"#
        );

        let parsed: BroadcastMessage =
            serde_json::from_str(&wire_json).expect("deserialize Go Nitro signatureV2 frame");
        let first_msg = parsed.messages.first().expect("one parsed message");
        let computed = compute_feed_message_hash(
            chain_id,
            first_msg,
            &raw_l2_msg,
            SignatureHashMode::NitroFeedV2,
        );
        assert_eq!(
            computed, golden_digest,
            "compute_feed_message_hash must match Go Nitro SignatureHash byte-for-byte"
        );
        assert_eq!(first_msg.block_hash, Some(block_hash));
        assert_eq!(first_msg.block_metadata, Some(block_meta));
        assert_eq!(
            first_msg.message.message.header.base_fee_l1,
            Some(base_fee_l1)
        );

        // Verify serialization emits canonical "signatureV2" field!
        let re_encoded = serde_json::to_string(first_msg).expect("serialize");
        assert!(
            re_encoded.contains("\"signatureV2\""),
            "serialized BroadcastFeedMessage must use canonical Go Nitro field name signatureV2"
        );

        // Full NitroFrameDecoder signature verification succeeds end-to-end!
        let mut decoder = NitroFrameDecoder::new(NitroDecoderConfig {
            chain_id,
            signature_verifier: Some(NitroSignatureVerifier::new(signer_addr)),
            ..NitroDecoderConfig::default()
        });
        let parsed_msgs = decoder
            .decode_json_frame(&wire_json)
            .expect("verified Go Nitro signatureV2 frame must decode");
        assert_eq!(parsed_msgs.len(), 1);
        let decoded_first = parsed_msgs.first().expect("one decoded msg");
        assert_eq!(decoded_first.sequence_number, seq);
        assert_eq!(decoded_first.verified_signer, Some(signer_addr));
    }

    #[test]
    fn decodes_base64_signatures_starting_with_0x_and_0x_upper_and_rejects_malformed() {
        // 1. Direct `decode_signature_bytes` round-trip for 65-byte signatures whose standard
        //    Base64 naturally begins with `"0x"` (first 12 bits 0xD31) and `"0X"` (0xD17).
        let mut raw_lower = [0x42u8; 65];
        if let Some(prefix) = raw_lower.get_mut(0..2) {
            prefix.copy_from_slice(&[0xD3, 0x10]);
        }
        let b64_lower = BASE64_STANDARD.encode(raw_lower);
        assert!(
            b64_lower.starts_with("0x"),
            "expected Base64 starting with '0x', got {b64_lower}"
        );
        assert_eq!(
            decode_signature_bytes(&b64_lower).expect("0x-prefixed Base64 must decode"),
            raw_lower.to_vec()
        );

        let mut raw_upper = [0x24u8; 65];
        if let Some(prefix) = raw_upper.get_mut(0..2) {
            prefix.copy_from_slice(&[0xD1, 0x70]);
        }
        let b64_upper = BASE64_STANDARD.encode(raw_upper);
        assert!(
            b64_upper.starts_with("0X"),
            "expected Base64 starting with '0X', got {b64_upper}"
        );
        assert_eq!(
            decode_signature_bytes(&b64_upper).expect("0X-prefixed Base64 must decode"),
            raw_upper.to_vec()
        );

        // 2. Valid 0x / 0X + 130-char hex 65-byte signatures still decode cleanly.
        let hex_lower = format!("0x{}", hex::encode(raw_lower));
        let hex_upper = format!("0X{}", hex::encode_upper(raw_upper));
        assert_eq!(
            decode_signature_bytes(&hex_lower).expect("0x hex sig must decode"),
            raw_lower.to_vec()
        );
        assert_eq!(
            decode_signature_bytes(&hex_upper).expect("0X hex sig must decode"),
            raw_upper.to_vec()
        );

        // 3. Malformed and wrong-length hex/Base64 inputs MUST fail closed with E9006.
        let invalid_cases = [
            String::new(),
            "   ".to_owned(),
            "0xdeadbeef".to_owned(),
            "0x123456".to_owned(), // valid 6-byte Base64 starting with 0x, wrong length != 65
            format!("0x{}", "aa".repeat(64)), // 64 bytes hex
            format!("0x{}gg", "aa".repeat(64)), // 130 chars with non-hex
            "0xnot!!valid!!base64".to_owned(),
            BASE64_STANDARD.encode([0x11u8; 64]), // valid 64-byte Base64
            BASE64_STANDARD.encode([0x22u8; 66]), // valid 66-byte Base64
            "0x".to_owned(),
            hex::encode(raw_lower), // 130 raw hex without 0x prefix
        ];
        for bad in invalid_cases {
            let err = decode_signature_bytes(&bad)
                .expect_err("malformed or wrong-length signature must fail closed");
            assert_eq!(
                err.diag_code(),
                DiagCode::E9006,
                "expected E9006 for invalid input '{bad}'"
            );
        }
    }

    #[test]
    fn verifies_real_k256_base64_signatures_starting_with_0x_and_0x_upper() {
        let (seq_sk, seq_addr) = test_signing_key(0x55);
        let verifier = NitroSignatureVerifier::new(seq_addr);
        let heartbeat = [L2MessageKind::Heartbeat.as_u8()];
        let chain_id = Chain::ArbitrumOne.chain_id().0;

        for (seq, expected_prefix) in [(17_539u64, "0x"), (1_817u64, "0X")] {
            let mut msg = BroadcastFeedMessage {
                sequence_number: seq,
                message: MessageWithMetadata {
                    message: L1IncomingMessage {
                        header: L1IncomingMessageHeader {
                            kind: L1MessageKind::L2Message.as_u8(),
                            sender: Address::ZERO,
                            block_number: 22_000_000,
                            timestamp: 1_796_340_000u64.saturating_add(seq),
                            request_id: None,
                            base_fee_l1: Some(U256::from(1_000_000_000u64)),
                        },
                        l2_msg: BASE64_STANDARD.encode(heartbeat),
                    },
                    delayed_messages_read: 0,
                },
                signature: None,
                block_hash: None,
                block_metadata: None,
            };
            let digest = compute_feed_message_hash(
                chain_id,
                &msg,
                &heartbeat,
                SignatureHashMode::NitroFeedV2,
            );
            let sig_bytes = sign_digest_65(&seq_sk, digest);
            let sig_b64 = BASE64_STANDARD.encode(&sig_bytes);
            assert!(
                sig_b64.starts_with(expected_prefix),
                "expected real k256 Base64 signature at seq={seq} to start with '{expected_prefix}', got {sig_b64}"
            );
            msg.signature = Some(sig_b64);

            let recovered = verifier
                .verify_feed_message(chain_id, &msg, &heartbeat)
                .expect("valid real k256 Base64 signature starting with 0x/0X must verify");
            assert_eq!(recovered, seq_addr);
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum FastPathExpectation {
        FastHit,
        Fallback,
    }

    fn assert_fast_matches_serde(json: &str, expect: FastPathExpectation) {
        let serde_parsed: BroadcastMessage =
            serde_json::from_str(json).expect("reference serde_json::from_str must succeed");
        let mut fast_msgs = Vec::new();
        let fast_hit = nitro_fast_json::try_parse_broadcast_into::<true, _>(
            json,
            &mut fast_msgs,
            nitro_fast_json::FastBroadcastFeedMessage::into_owned,
        );
        assert_eq!(
            fast_hit.is_some(),
            expect == FastPathExpectation::FastHit,
            "fast-path hit mismatch for json: {json}"
        );
        let parsed = parse_broadcast_message(json).expect("parse_broadcast_message must succeed");
        assert_eq!(parsed, serde_parsed, "parse_broadcast_message parity");

        let mut d_fast = NitroFrameDecoder::new(NitroDecoderConfig::default());
        let mut d_ref = NitroFrameDecoder::new(NitroDecoderConfig::default());
        let out_fast = d_fast.decode_json_frame_fast(json);
        let out_ref =
            d_ref.decode_broadcast_message_with_recovery(&serde_parsed, SenderRecoveryMode::Skip);
        assert_eq!(
            out_fast.is_ok(),
            out_ref.is_ok(),
            "decode_json_frame_fast Ok/Err parity for json: {json}"
        );
        if let (Ok(a), Ok(b)) = (out_fast, out_ref) {
            assert_eq!(a, b, "decode_json_frame_fast output parity");
        }
        assert_eq!(d_fast.tracker(), d_ref.tracker(), "tracker parity");
    }

    #[test]
    fn fast_json_matches_serde_across_nested_flat_and_optional_field_matrix() {
        let hb_b64 = BASE64_STANDARD.encode([L2MessageKind::Heartbeat.as_u8()]);
        let sig_b64 = BASE64_STANDARD.encode([0x42u8; 65]);
        let req_id = format!("0x{}", hex::encode([0x77u8; 32]));
        let bhash = format!("0x{}", hex::encode([0x88u8; 32]));
        let meta_32 = BASE64_STANDARD.encode([0xABu8; 32]);
        let meta_96 = BASE64_STANDARD.encode([0xCDu8; 96]);
        let addr = "0x2222222222222222222222222222222222222222";

        // Omitted / null / empty messages and confirmed watermarks.
        for frame in [
            r#"{"version":1}"#,
            r#"{"version":1,"messages":null}"#,
            r#"{"version":1,"messages":[]}"#,
            r#"{"version":1,"messages":[],"confirmedSequenceNumberMessage":null}"#,
            r#"{"version":1,"messages":[],"confirmedSequenceNumberMessage":{"sequenceNumber":0}}"#,
            r#"{"version":1,"messages":[],"confirmedSequenceNumberMessage":{"sequenceNumber":18446744073709551615}}"#,
        ] {
            assert_fast_matches_serde(frame, FastPathExpectation::FastHit);
        }

        // All baseFeeL1 encodings: null, u64 (0 & MAX), decimal (1..19, 20, U256::MAX), hex (1..16, 17, 64), empty/whitespace.
        let max_u256_dec = U256::MAX.to_string();
        let max_u256_hex = format!("0x{}", hex::encode([0xFFu8; 32]));
        let base_fees = [
            "null",
            "0",
            "1000000000",
            "18446744073709551615",
            r#""""#,
            r#""   ""#,
            r#""0""#,
            r#""9999999999999999999""#,
            r#""18446744073709551615""#,
            &format!(r#""{max_u256_dec}""#),
            r#""0x0""#,
            r#""0x3b9aca00""#,
            r#""0Xdeadbeef""#,
            r#""0xffffffffffffffff""#,
            r#""0x10000000000000000""#,
            r#"" 0x1234 ""#,
            &format!(r#""{max_u256_hex}""#),
        ];
        for (idx, bf) in base_fees.iter().enumerate() {
            let nested = format!(
                r#"{{"version":1,"messages":[{{"sequenceNumber":{idx},"message":{{"message":{{"header":{{"kind":3,"sender":"{addr}","blockNumber":21000000,"timestamp":1710000000,"requestId":"{req_id}","baseFeeL1":{bf}}},"l2Msg":"{hb_b64}"}},"delayedMessagesRead":7}},"signatureV2":"{sig_b64}","blockHash":"{bhash}","blockMetadata":"{meta_32}"}}]}}"#
            );
            assert_fast_matches_serde(&nested, FastPathExpectation::FastHit);
            let flat = format!(
                r#"{{"version":1,"messages":[{{"sequenceNumber":{idx},"message":{{"header":{{"kind":3,"sender":"{addr}","blockNumber":21000000,"timestamp":1710000000,"requestId":null,"baseFeeL1":{bf}}},"l2Msg":"{hb_b64}"}},"delayedMessagesRead":7,"signature":"{sig_b64}","blockHash":null,"blockMetadata":"{meta_96}"}}]}}"#
            );
            assert_fast_matches_serde(&flat, FastPathExpectation::FastHit);
        }

        // blockMetadata encodings + signatureV2:null falling back to legacy signature.
        for meta in [
            "null",
            r#""""#,
            r#""   ""#,
            r#""0x""#,
            r#""0xdeadbeef""#,
            r#""0XCAFEBABE""#,
            &format!(r#""{meta_32}""#),
            &format!(r#""{meta_96}""#),
        ] {
            let json = format!(
                r#"{{"version":1,"messages":[{{"sequenceNumber":0,"message":{{"message":{{"header":{{"kind":3,"sender":"{addr}","blockNumber":1,"timestamp":2}},"l2Msg":"{hb_b64}"}}}},"signatureV2":null,"signature":"{sig_b64}","blockMetadata":{meta}}}]}}"#
            );
            assert_fast_matches_serde(&json, FastPathExpectation::FastHit);
        }
    }

    #[test]
    fn fast_json_falls_back_cleanly_on_non_canonical_valid_json() {
        let hb_b64 = BASE64_STANDARD.encode([L2MessageKind::Heartbeat.as_u8()]);
        let addr = "0x2222222222222222222222222222222222222222";
        // JSON-escaped slash (`\/`) is valid JSON representing `/` (valid base64 char).
        let slash_bytes = [L2MessageKind::Heartbeat.as_u8(), 0x3F, 0xFF];
        let b64_with_slash = BASE64_STANDARD.encode(slash_bytes);
        assert!(b64_with_slash.contains('/'), "expected slash in base64");
        let escaped_b64 = b64_with_slash.replace('/', r"\/");

        let cases = [
            // Pretty-printed whitespace.
            format!(
                r#" {{ "version": 1, "messages": [ {{ "sequenceNumber": 0, "message": {{ "header": {{ "kind": 3, "sender": "{addr}", "blockNumber": 1, "timestamp": 2 }}, "l2Msg": "{hb_b64}" }} }} ] }} "#
            ),
            // Reordered header optional keys (baseFeeL1 before requestId).
            format!(
                r#"{{"version":1,"messages":[{{"sequenceNumber":0,"message":{{"header":{{"kind":3,"sender":"{addr}","blockNumber":1,"timestamp":2,"baseFeeL1":42,"requestId":null}},"l2Msg":"{hb_b64}"}}}}]}}"#
            ),
            // Reordered inner message keys (l2Msg before header).
            format!(
                r#"{{"version":1,"messages":[{{"sequenceNumber":0,"message":{{"l2Msg":"{hb_b64}","header":{{"kind":3,"sender":"{addr}","blockNumber":1,"timestamp":2}}}}}}]}}"#
            ),
            // Unknown extra field ignored by serde.
            format!(
                r#"{{"version":1,"extraIgnored":true,"messages":[{{"sequenceNumber":0,"cumulativeSumMsgSize":123,"message":{{"header":{{"kind":3,"sender":"{addr}","blockNumber":1,"timestamp":2}},"l2Msg":"{hb_b64}"}}}}]}}"#
            ),
            // Escaped slash in l2Msg and signatureV2.
            format!(
                r#"{{"version":1,"messages":[{{"sequenceNumber":0,"message":{{"header":{{"kind":6,"sender":"{addr}","blockNumber":1,"timestamp":2}},"l2Msg":"{escaped_b64}"}},"signatureV2":"{escaped_b64}"}}]}}"#
            ),
            // Address without 0x prefix or with uppercase 0X prefix (accepted by alloy Address serde).
            format!(
                r#"{{"version":1,"messages":[{{"sequenceNumber":0,"message":{{"header":{{"kind":3,"sender":"2222222222222222222222222222222222222222","blockNumber":1,"timestamp":2}},"l2Msg":"{hb_b64}"}}}}]}}"#
            ),
            format!(
                r#"{{"version":1,"messages":[{{"sequenceNumber":0,"message":{{"header":{{"kind":3,"sender":"0X2222222222222222222222222222222222222222","blockNumber":1,"timestamp":2}},"l2Msg":"{hb_b64}"}}}}]}}"#
            ),
            // Empty "0x" baseFeeL1 (ruint::Uint::from_str_radix("", 16) yields 0 via serde fallback).
            format!(
                r#"{{"version":1,"messages":[{{"sequenceNumber":0,"message":{{"header":{{"kind":3,"sender":"{addr}","blockNumber":1,"timestamp":2,"baseFeeL1":"0x"}},"l2Msg":"{hb_b64}"}}}}]}}"#
            ),
        ];
        for json in &cases {
            assert_fast_matches_serde(json, FastPathExpectation::Fallback);
        }
    }

    #[test]
    fn fast_json_rejects_malformed_and_rfc8259_violations_identically_to_serde() {
        let hb_b64 = BASE64_STANDARD.encode([L2MessageKind::Heartbeat.as_u8()]);
        let addr = "0x2222222222222222222222222222222222222222";
        let malformed = [
            // Leading zeros, floats, negatives, overflow.
            r#"{"version":01,"messages":[]}"#.to_owned(),
            r#"{"version":1.0,"messages":[]}"#.to_owned(),
            r#"{"version":1e0,"messages":[]}"#.to_owned(),
            r#"{"version":-1,"messages":[]}"#.to_owned(),
            r#"{"version":4294967296,"messages":[]}"#.to_owned(),
            // Trailing commas & trailing garbage.
            r#"{"version":1,"messages":[],}"#.to_owned(),
            r#"{"version":1,"messages":[]}trailing"#.to_owned(),
            r#"{"version":1,"messages":nullify}"#.to_owned(),
            format!(
                r#"{{"version":1,"messages":[{{"sequenceNumber":0,"message":{{"header":{{"kind":3,"sender":"{addr}","blockNumber":1,"timestamp":2}},"l2Msg":"{hb_b64}"}}}},]}}"#
            ),
            // Duplicate keys.
            r#"{"version":1,"version":1,"messages":[]}"#.to_owned(),
            format!(
                r#"{{"version":1,"messages":[{{"sequenceNumber":0,"message":{{"header":{{"kind":3,"sender":"{addr}","blockNumber":1,"timestamp":2}},"l2Msg":"{hb_b64}"}},"signatureV2":"a","signatureV2":"b"}}]}}"#
            ),
            // Malformed Address length and non-hex characters.
            format!(
                r#"{{"version":1,"messages":[{{"sequenceNumber":0,"message":{{"header":{{"kind":3,"sender":"0x2222","blockNumber":1,"timestamp":2}},"l2Msg":"{hb_b64}"}}}}]}}"#
            ),
            format!(
                r#"{{"version":1,"messages":[{{"sequenceNumber":0,"message":{{"header":{{"kind":3,"sender":"0xzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz","blockNumber":1,"timestamp":2}},"l2Msg":"{hb_b64}"}}}}]}}"#
            ),
            // Non-nullable fields set to null.
            format!(
                r#"{{"version":1,"messages":[{{"sequenceNumber":0,"message":{{"message":{{"header":{{"kind":3,"sender":"{addr}","blockNumber":1,"timestamp":2}},"l2Msg":null}},"delayedMessagesRead":0}}}}]}}"#
            ),
            format!(
                r#"{{"version":1,"messages":[{{"sequenceNumber":0,"message":{{"message":{{"header":{{"kind":3,"sender":"{addr}","blockNumber":1,"timestamp":2}},"l2Msg":"{hb_b64}"}},"delayedMessagesRead":null}}}}]}}"#
            ),
            // Invalid blockMetadata (must still fail closed even when signature_verifier is None).
            format!(
                r#"{{"version":1,"messages":[{{"sequenceNumber":0,"message":{{"header":{{"kind":3,"sender":"{addr}","blockNumber":1,"timestamp":2}},"l2Msg":"{hb_b64}"}},"blockMetadata":"0x123"}}]}}"#
            ),
            format!(
                r#"{{"version":1,"messages":[{{"sequenceNumber":0,"message":{{"header":{{"kind":3,"sender":"{addr}","blockNumber":1,"timestamp":2}},"l2Msg":"{hb_b64}"}},"blockMetadata":"0x12zz"}}]}}"#
            ),
            format!(
                r#"{{"version":1,"messages":[{{"sequenceNumber":0,"message":{{"header":{{"kind":3,"sender":"{addr}","blockNumber":1,"timestamp":2}},"l2Msg":"{hb_b64}"}},"blockMetadata":"!!!invalid-b64!!!"}}]}}"#
            ),
            // Unescaped control character inside string.
            format!(
                "{{\"version\":1,\"messages\":[{{\"sequenceNumber\":0,\"message\":{{\"header\":{{\"kind\":3,\"sender\":\"{addr}\",\"blockNumber\":1,\"timestamp\":2}},\"l2Msg\":\"Bg==\n\"}}}}]}}"
            ),
            // Invalid baseFeeL1 (non-hex, negative, overflow > U256::MAX).
            format!(
                r#"{{"version":1,"messages":[{{"sequenceNumber":0,"message":{{"header":{{"kind":3,"sender":"{addr}","blockNumber":1,"timestamp":2,"baseFeeL1":"0xzz"}},"l2Msg":"{hb_b64}"}}}}]}}"#
            ),
            format!(
                r#"{{"version":1,"messages":[{{"sequenceNumber":0,"message":{{"header":{{"kind":3,"sender":"{addr}","blockNumber":1,"timestamp":2,"baseFeeL1":"-1"}},"l2Msg":"{hb_b64}"}}}}]}}"#
            ),
            format!(
                r#"{{"version":1,"messages":[{{"sequenceNumber":0,"message":{{"header":{{"kind":3,"sender":"{addr}","blockNumber":1,"timestamp":2,"baseFeeL1":"0x10000000000000000000000000000000000000000000000000000000000000000"}},"l2Msg":"{hb_b64}"}}}}]}}"#
            ),
            // kind > u8::MAX.
            format!(
                r#"{{"version":1,"messages":[{{"sequenceNumber":0,"message":{{"header":{{"kind":256,"sender":"{addr}","blockNumber":1,"timestamp":2}},"l2Msg":"{hb_b64}"}}}}]}}"#
            ),
        ];

        for bad in &malformed {
            let mut fast_msgs = Vec::new();
            let fast_hit =
                nitro_fast_json::try_parse_broadcast_into::<false, _>(bad, &mut fast_msgs, |m| m);
            assert!(
                fast_hit.is_none(),
                "fast path must NEVER accept malformed input: {bad}"
            );
            assert!(
                serde_json::from_str::<BroadcastMessage>(bad).is_err(),
                "serde_json must reject: {bad}"
            );
            assert!(
                parse_broadcast_message(bad).is_err(),
                "parse_broadcast_message must reject: {bad}"
            );
            let mut dec = NitroFrameDecoder::new(NitroDecoderConfig::default());
            assert!(
                dec.decode_json_frame_fast(bad).is_err(),
                "decode_json_frame_fast must reject: {bad}"
            );
        }
    }

    #[test]
    fn fast_json_signature_verification_and_stack_sig_decoder_boundaries() {
        let (seq_sk, seq_addr) = test_signing_key(0x73);
        let chain_id = Chain::ArbitrumOne.chain_id().0;
        let (raw_tx, _sender) = build_signed_eip1559_bytes(
            1,
            address!("0x3333333333333333333333333333333333333333"),
            0x21,
        );
        let mut l2 = vec![L2MessageKind::SignedTx.as_u8()];
        l2.extend_from_slice(&raw_tx);

        for mode in [
            SignatureHashMode::NitroFeedV2,
            SignatureHashMode::Eip191PersonalSign,
        ] {
            let mut msg = BroadcastFeedMessage {
                sequence_number: 42,
                message: MessageWithMetadata {
                    message: L1IncomingMessage {
                        header: L1IncomingMessageHeader {
                            kind: L1MessageKind::L2Message.as_u8(),
                            sender: Address::ZERO,
                            block_number: 22_000_000,
                            timestamp: 1_796_340_042,
                            request_id: Some(B256::repeat_byte(0xAA)),
                            base_fee_l1: Some(U256::from(1_500_000_000u64)),
                        },
                        l2_msg: BASE64_STANDARD.encode(&l2),
                    },
                    delayed_messages_read: 9,
                },
                signature: None,
                block_hash: Some(B256::repeat_byte(0xBB)),
                block_metadata: Some(Bytes::from_static(&[0x11, 0x22, 0x33, 0x44])),
            };
            let digest = compute_feed_message_hash(chain_id, &msg, &l2, mode);
            msg.signature = Some(BASE64_STANDARD.encode(sign_digest_65(&seq_sk, digest)));
            let frame = BroadcastMessage {
                version: NITRO_BROADCAST_FEED_VERSION,
                messages: vec![msg],
                confirmed_sequence_number_message: Some(ConfirmedSequenceNumberMessage {
                    sequence_number: 41,
                }),
            };
            let json = serde_json::to_string(&frame).expect("serialize frame");

            let cfg = NitroDecoderConfig {
                chain_id,
                signature_verifier: Some(NitroSignatureVerifier::with_mode(seq_addr, mode)),
                ..NitroDecoderConfig::default()
            };
            let mut dec = NitroFrameDecoder::new(cfg);
            let decoded = dec
                .decode_json_frame_fast(&json)
                .expect("signed compact frame must verify via fast path");
            assert_eq!(decoded.len(), 1);
            assert_eq!(
                decoded.first().and_then(|m| m.verified_signer),
                Some(seq_addr)
            );
            assert_eq!(dec.tracker().expected_next_seq(), Some(43));

            // Tampered blockMetadata must fail closed with E9006 without advancing tracker.
            let tampered = json.replace("ESIzRA==", "ESIzRQ==");
            let mut dec_bad = NitroFrameDecoder::new(NitroDecoderConfig {
                initial_sequence_number: Some(42),
                ..cfg
            });
            let err = dec_bad
                .decode_json_frame_fast(&tampered)
                .expect_err("tampered blockMetadata must fail E9006");
            assert_eq!(err.diag_code(), DiagCode::E9006);
            assert_eq!(dec_bad.tracker().expected_next_seq(), Some(42));
        }

        // Stack-buffer signature decoder length boundaries (64B, 65B, 66B, 96B).
        for bad_len in [1usize, 64, 66, 69, 96] {
            let b64 = BASE64_STANDARD.encode(vec![0x5Au8; bad_len]);
            let err = decode_signature_bytes(&b64).expect_err("non-65B sig must fail");
            assert_eq!(err.diag_code(), DiagCode::E9006);
            assert!(
                err.to_string().contains(&format!("got {bad_len} bytes")),
                "expected exact byte length in error for len={bad_len}, got {err}"
            );
        }
    }

    fn build_random_nitro_frame(
        rng: &mut u64,
        frame_idx: u64,
        signed_b64: &str,
        hb_b64: &str,
        eob_b64: &str,
    ) -> String {
        use std::fmt::Write as _;

        let mut next = || -> u64 {
            *rng ^= *rng << 13;
            *rng ^= *rng >> 7;
            *rng ^= *rng << 17;
            *rng
        };

        let msg_count = usize::try_from(next() % 6).unwrap_or(0);
        let mut json = String::from(r#"{"version":1,"messages":["#);
        let mut delayed = 10u64;
        for i in 0..msg_count {
            if i > 0 {
                json.push(',');
            }
            delayed = delayed.saturating_add(next() % 3);
            let seq = frame_idx
                .saturating_mul(10)
                .saturating_add(u64::try_from(i).unwrap_or(0));
            let nested = (next() & 1) == 0;
            let (l1_kind, l2_b64) = match next() % 3 {
                0 => (L1MessageKind::L2Message.as_u8(), signed_b64),
                1 => (L1MessageKind::L2Message.as_u8(), hb_b64),
                _ => (L1MessageKind::EndOfBlock.as_u8(), eob_b64),
            };
            let sender_hex = hex::encode([u8::try_from(next() & 0xFF).unwrap_or(0); 20]);
            let mut hdr = format!(
                r#"{{"kind":{l1_kind},"sender":"0x{sender_hex}","blockNumber":{},"timestamp":{}"#,
                20_000_000u64.saturating_add(next() % 1_000_000),
                1_700_000_000u64.saturating_add(next() % 1_000_000)
            );
            match next() % 3 {
                0 => {}
                1 => hdr.push_str(r#","requestId":null"#),
                _ => {
                    let rb = u8::try_from(next() & 0xFF).unwrap_or(0);
                    let _ = write!(hdr, r#","requestId":"0x{}""#, hex::encode([rb; 32]));
                }
            }
            match next() % 5 {
                0 => {}
                1 => hdr.push_str(r#","baseFeeL1":null"#),
                2 => {
                    let _ = write!(hdr, r#","baseFeeL1":{}"#, next() % 100_000_000_000);
                }
                3 => {
                    let _ = write!(hdr, r#","baseFeeL1":"0x{:x}""#, next());
                }
                _ => {
                    let _ = write!(hdr, r#","baseFeeL1":"{}""#, next());
                }
            }
            hdr.push('}');
            if nested {
                let _ = write!(
                    json,
                    r#"{{"sequenceNumber":{seq},"message":{{"message":{{"header":{hdr},"l2Msg":"{l2_b64}"}},"delayedMessagesRead":{delayed}}}"#
                );
            } else {
                let _ = write!(
                    json,
                    r#"{{"sequenceNumber":{seq},"message":{{"header":{hdr},"l2Msg":"{l2_b64}"}},"delayedMessagesRead":{delayed}"#
                );
            }
            if (next() & 1) != 0 {
                let sig = BASE64_STANDARD.encode([u8::try_from(next() & 0xFF).unwrap_or(0); 65]);
                let field = if (next() & 1) == 0 {
                    "signatureV2"
                } else {
                    "signature"
                };
                let _ = write!(json, r#","{field}":"{sig}""#);
            }
            if (next() & 1) != 0 {
                let bb = u8::try_from(next() & 0xFF).unwrap_or(0);
                let _ = write!(json, r#","blockHash":"0x{}""#, hex::encode([bb; 32]));
            }
            if (next() & 1) != 0 {
                let mlen = usize::try_from(next() % 80).unwrap_or(0);
                let mvec = vec![u8::try_from(next() & 0xFF).unwrap_or(0); mlen];
                if (next() & 1) == 0 {
                    let _ = write!(
                        json,
                        r#","blockMetadata":"{}""#,
                        BASE64_STANDARD.encode(&mvec)
                    );
                } else {
                    let _ = write!(json, r#","blockMetadata":"0x{}""#, hex::encode(&mvec));
                }
            }
            json.push('}');
        }
        json.push(']');
        if (next() & 1) != 0 {
            let _ = write!(
                json,
                r#","confirmedSequenceNumberMessage":{{"sequenceNumber":{frame_idx}}}"#
            );
        }
        json.push('}');
        json
    }

    #[test]
    fn fast_json_randomized_differential_parity_against_serde() {
        let mut rng = 0x9E37_79B9_7F4A_7C15u64;
        let (raw_tx, _) = build_signed_eip1559_bytes(
            7,
            address!("0x4444444444444444444444444444444444444444"),
            0x31,
        );
        let mut signed_l2 = vec![L2MessageKind::SignedTx.as_u8()];
        signed_l2.extend_from_slice(&raw_tx);
        let signed_b64 = BASE64_STANDARD.encode(&signed_l2);
        let hb_b64 = BASE64_STANDARD.encode([L2MessageKind::Heartbeat.as_u8()]);
        let eob_b64 = BASE64_STANDARD.encode([0x05u8; 12]);

        for frame_idx in 0..160u64 {
            let json =
                build_random_nitro_frame(&mut rng, frame_idx, &signed_b64, &hb_b64, &eob_b64);
            assert_fast_matches_serde(&json, FastPathExpectation::FastHit);
        }
    }

    #[test]
    fn parallel_frame_and_batch_decode_match_sequential_and_preserve_error_order() {
        let (seq_sk, seq_addr) = test_signing_key(0x71);
        let target = address!("0x3333333333333333333333333333333333333333");
        let mut msgs = Vec::with_capacity(16);
        let mut batch_items = Vec::with_capacity(16);
        for i in 0..16u64 {
            let (raw_tx, _sender) =
                build_signed_eip1559_bytes(i, target, u8::try_from(i + 1).unwrap());
            let mut l2 = vec![L2MessageKind::SignedTx.as_u8()];
            l2.extend_from_slice(&raw_tx);
            batch_items.push(l2.clone());
            msgs.push(make_feed_msg(
                i,
                5,
                L1MessageKind::L2Message,
                target,
                &l2,
                Some(&seq_sk),
            ));
        }

        // Parallel frame decode vs sequential single-message decode.
        let cfg = NitroDecoderConfig {
            signature_verifier: Some(NitroSignatureVerifier::new(seq_addr)),
            ..NitroDecoderConfig::default()
        };
        let frame = BroadcastMessage {
            version: 1,
            messages: msgs.clone(),
            confirmed_sequence_number_message: None,
        };
        let json = serde_json::to_string(&frame).expect("serialize frame");
        let mut par_dec = NitroFrameDecoder::new(cfg);
        let par_out = par_dec.decode_json_frame(&json).expect("parallel frame");
        let mut seq_dec = NitroFrameDecoder::new(cfg);
        let seq_out: Vec<DecodedFeedMessage> = msgs
            .iter()
            .map(|m| seq_dec.decode_single_feed_message(m).expect("seq msg"))
            .collect();
        assert_eq!(par_out, seq_out);

        // Zero-copy Bytes sharing: each decoded SignedTx slices raw_l2_msg directly.
        for msg in &par_out {
            let base = msg.raw_l2_msg.as_ptr_range();
            for tx in &msg.transactions {
                if let DecodedNitroTx::SignedEip2718 { raw_eip2718, .. } = tx {
                    assert!(base.contains(&raw_eip2718.as_ptr()));
                }
            }
        }

        // Mid-frame error ordering: E9006 on msg 6 must fire even if msg 8 has E9004 gap,
        // and msg 0..6 must have advanced the tracker identically to sequential decode.
        let mut bad_msgs = msgs.clone();
        bad_msgs[6].signature = Some(BASE64_STANDARD.encode([0x42u8; 65]));
        bad_msgs[8].sequence_number = 999;
        let bad_frame = BroadcastMessage {
            version: 1,
            messages: bad_msgs,
            confirmed_sequence_number_message: None,
        };
        let mut err_dec = NitroFrameDecoder::new(cfg);
        let err = err_dec
            .decode_broadcast_message(&bad_frame)
            .expect_err("must fail closed on E9006");
        assert!(matches!(err, NitroAdapterError::InvalidSignature(_)));
        assert_eq!(err_dec.tracker().last_sequence_number(), Some(5));

        // Parallel batch decode vs sequential decode_l2_inner (with ParallelMode::Inline).
        let batch_l2 = build_batch_payload(&batch_items);
        let hdr = msgs[0].message.message.header;
        let (par_txs, par_hb) = decode_l2_message_payload(&hdr, &batch_l2, 4 * 1024 * 1024, 16, 64)
            .expect("parallel batch");
        let (seq_txs, seq_hb) = decode_l2_message_payload_internal(
            &hdr,
            &batch_l2,
            None,
            L2DecodeLimits {
                max_decompressed_bytes: 4 * 1024 * 1024,
                max_batch_depth: 16,
                max_batch_items: 64,
                recovery: SenderRecoveryMode::Recover,
                parallel: ParallelMode::Inline,
            },
        )
        .expect("sequential batch");
        assert_eq!(par_txs, seq_txs);
        assert_eq!(par_hb, seq_hb);
    }

    #[test]
    fn streaming_eip2718_meta_matches_alloy_decode_across_valid_and_malformed_inputs() {
        use alloy_consensus::{TxEip2930, TxLegacy};
        use alloy_eips::eip2930::AccessListItem;

        let (sk, _) = test_signing_key(0x29);
        let to = address!("0x7777777777777777777777777777777777777777");
        let al = AccessList(vec![AccessListItem {
            address: to,
            storage_keys: vec![B256::repeat_byte(0xAA)],
        }]);
        let sign = |sighash: B256| {
            let (sig, rec) = sk.sign_prehash_recoverable(sighash.as_slice()).unwrap();
            let b = sig.to_bytes();
            AlloySignature::new(
                U256::from_be_slice(&b[0..32]),
                U256::from_be_slice(&b[32..64]),
                rec.is_y_odd(),
            )
        };

        let tx_1559_call = TxEip1559 {
            chain_id: 42_161,
            nonce: 0,
            gas_limit: 210_000,
            max_fee_per_gas: 100_000_000,
            max_priority_fee_per_gas: 0,
            to: TxKind::Call(to),
            value: U256::ZERO,
            input: Bytes::from(vec![0xaa; 120]),
            access_list: al.clone(),
        };
        let tx_1559_create = TxEip1559 {
            to: TxKind::Create,
            nonce: 128,
            access_list: AccessList::default(),
            ..tx_1559_call.clone()
        };
        let tx_2930 = TxEip2930 {
            chain_id: 42_161,
            nonce: 7,
            gas_limit: 90_000,
            gas_price: 50_000_000,
            to: TxKind::Call(to),
            value: U256::from(123u64),
            input: Bytes::new(),
            access_list: al,
        };
        let tx_legacy_eip155 = TxLegacy {
            chain_id: Some(42_161),
            nonce: 42,
            gas_limit: 21_000,
            gas_price: 1_000_000_000,
            to: TxKind::Call(to),
            value: U256::from(1u64),
            input: Bytes::from_static(&[1, 2, 3]),
        };
        let tx_legacy_pre = TxLegacy {
            chain_id: None,
            to: TxKind::Create,
            ..tx_legacy_eip155.clone()
        };

        let valid_raws: Vec<Vec<u8>> = vec![
            EthereumTxEnvelope::<TxEip4844>::Eip1559(
                tx_1559_call
                    .clone()
                    .into_signed(sign(tx_1559_call.signature_hash())),
            )
            .encoded_2718(),
            EthereumTxEnvelope::<TxEip4844>::Eip1559(
                tx_1559_create
                    .clone()
                    .into_signed(sign(tx_1559_create.signature_hash())),
            )
            .encoded_2718(),
            EthereumTxEnvelope::<TxEip4844>::Eip2930(
                tx_2930.clone().into_signed(sign(tx_2930.signature_hash())),
            )
            .encoded_2718(),
            EthereumTxEnvelope::<TxEip4844>::Legacy(
                tx_legacy_eip155
                    .clone()
                    .into_signed(sign(tx_legacy_eip155.signature_hash())),
            )
            .encoded_2718(),
            EthereumTxEnvelope::<TxEip4844>::Legacy(
                tx_legacy_pre
                    .clone()
                    .into_signed(sign(tx_legacy_pre.signature_hash())),
            )
            .encoded_2718(),
        ];

        for raw in &valid_raws {
            let meta = try_decode_eip2718_meta_streaming(raw).expect("streaming hit");
            let env = EthereumTxEnvelope::<TxEip4844>::decode_2718_exact(raw).expect("alloy");
            assert_eq!(meta.nonce, env.nonce());
            assert_eq!(meta.gas_limit, env.gas_limit());
            let env_to = match env.kind() {
                TxKind::Call(a) => Some(a),
                TxKind::Create => None,
            };
            assert_eq!(meta.to, env_to);

            // Trailing byte must be rejected by streaming validator AND decode_signed_eip2718_tx_fast.
            let mut with_trailing = raw.clone();
            with_trailing.push(0x00);
            assert!(try_decode_eip2718_meta_streaming(&with_trailing).is_none());
            assert!(decode_signed_eip2718_tx_fast(&with_trailing).is_err());

            // Truncated payload must be rejected.
            let truncated = &raw[..raw.len() - 1];
            assert!(try_decode_eip2718_meta_streaming(truncated).is_none());
            assert!(decode_signed_eip2718_tx_fast(truncated).is_err());
        }

        // Stack signature decoder parity (base64, 0x-hex, short, and oversized >65 bytes).
        let sig65 = [0xABu8; 65];
        assert_eq!(
            decode_signature_bytes(&BASE64_STANDARD.encode(sig65)).expect("b64 65"),
            sig65
        );
        assert_eq!(
            decode_signature_bytes(&format!("0x{}", hex::encode(sig65))).expect("hex 65"),
            sig65
        );
        let short_err = decode_signature_bytes(&BASE64_STANDARD.encode([0x11u8; 64]))
            .expect_err("64-byte sig rejected");
        assert!(short_err.to_string().contains("got 64 bytes"));
        let long_err = decode_signature_bytes(&BASE64_STANDARD.encode([0x11u8; 70]))
            .expect_err("70-byte sig rejected");
        assert!(long_err.to_string().contains("got 70 bytes"));
    }
}
