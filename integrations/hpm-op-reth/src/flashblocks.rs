//! Optimism Mainnet 200 ms Flashblocks WebSocket client, `FlashblocksPayloadV1` wire schema,
//! and contiguous `(payload_id, index 0..10)` + Layer-0 parent-hash validator (`SPEC-14 §2.2–§2.4`,
//! `ADR-030`).
//!
//! Because raw Optimism Flashblocks `ExecutionPayloadFlashblockDeltaV1` frames zero `state_root`
//! and `block_hash`, validated subblocks emit [`ChainFeedEvent::PreconfDelta`] into
//! `hpm-exex-sentinel` for local `evm2` derivation (`hpm_sim::derive_subblock_overlay`) over
//! Layer-0 canonical state — while canonical WAL & `ExExEvent::FinishedHeight` advance strictly
//! on 2-second canonical `ChainCommitted`.

use std::time::Duration;

use alloy_primitives::{Address, B256, Bytes, U256};
use futures_util::{SinkExt, StreamExt};
use hpm_domain::{Chain, DiagCode};
use hpm_exex_core::{ChainFeedEvent, MAX_PRECONF_SUBBLOCK_COUNT};
use serde::{Deserialize, Deserializer, Serialize};
use thiserror::Error;
use tokio::sync::{mpsc, watch};
use tokio_tungstenite::tungstenite::Message;
use tracing::{debug, warn};
use url::Url;

/// Canonical Optimism Mainnet public Flashblocks WebSocket feed (`SPEC-14 §2.3`).
pub const DEFAULT_OP_FLASHBLOCKS_WS_URL: &str = "wss://op-mainnet-fb-ws-pub.optimism.io/ws";

/// Nominal Optimism Flashblocks subblock cadence in milliseconds (`200 ms`, `index 0..10`).
pub const OP_FLASHBLOCK_CADENCE_MS: u64 = 200;

/// Maximum buffered time (milliseconds) an out-of-order `index == 0` flashblock may await its
/// canonical Layer-0 parent seal before emitting `W9152` (`SPEC-14 §2.4`).
pub const FLASHBLOCKS_BASE_MISMATCH_BUFFER_MS: u64 = 500;

/// Default WebSocket idle timeout before reconnecting to the Flashblocks sequencer relay.
pub const DEFAULT_WS_IDLE_TIMEOUT: Duration = Duration::from_secs(5);

/// Initial WebSocket reconnect backoff duration.
pub const DEFAULT_WS_RECONNECT_BACKOFF: Duration = Duration::from_millis(250);

/// Maximum WebSocket reconnect backoff duration.
pub const MAX_WS_RECONNECT_BACKOFF: Duration = Duration::from_secs(5);

/// Errors returned while configuring, decoding, or streaming OP Flashblocks WebSocket frames.
#[derive(Debug, Error)]
pub enum FlashblocksError {
    /// WebSocket URL is invalid or uses an unsupported scheme (must be `ws://` or `wss://`).
    #[error("invalid Optimism Flashblocks WebSocket URL `{url}`: {reason}")]
    InvalidUrl {
        /// Supplied URL string.
        url: String,
        /// Validation failure detail.
        reason: String,
    },
    /// Malformed JSON payload received on the Flashblocks WebSocket stream.
    #[error("failed to decode FlashblocksPayloadV1 JSON frame: {0}")]
    Decode(#[from] serde_json::Error),
    /// WebSocket transport failure.
    #[error("Optimism Flashblocks WebSocket transport error: {0}")]
    Transport(Box<tokio_tungstenite::tungstenite::Error>),
}

/// Immutable base block metadata carried strictly on Optimism Flashblock `index == 0`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionPayloadBaseV1 {
    /// Canonical Layer-0 parent block hash that this 2-second OP block builds upon.
    pub parent_hash: B256,
    /// Block fee recipient / sequencer coinbase.
    #[serde(default)]
    pub fee_recipient: Address,
    /// Target L2 block number (`0x...` hex quantity or integer).
    #[serde(deserialize_with = "deserialize_u64_hex_or_dec")]
    pub block_number: u64,
    /// L2 block gas limit (`0x...` hex quantity or integer).
    #[serde(default, deserialize_with = "deserialize_u64_hex_or_dec")]
    pub gas_limit: u64,
    /// Block Unix timestamp in seconds (`0x...` hex quantity or integer).
    #[serde(deserialize_with = "deserialize_u64_hex_or_dec")]
    pub timestamp: u64,
    /// Extra data bytes.
    #[serde(default)]
    pub extra_data: Bytes,
    /// EIP-1559 block base fee per gas in wei.
    #[serde(default)]
    pub base_fee_per_gas: U256,
    /// EIP-4399 `prev_randao` / mix hash.
    #[serde(default)]
    pub prev_randao: B256,
    /// Optional EIP-4788 parent beacon block root carried on Optimism Ecotone+ Flashblock 0.
    #[serde(default)]
    pub parent_beacon_block_root: Option<B256>,
}

/// Incremental subblock execution delta carried on every Optimism Flashblock (`index 0..10`).
///
/// Note: Optimism Flashblocks intentionally zero `state_root` and `block_hash` before the 2 s
/// canonical seal; HPM derives exact post-subblock state locally via `evm2`
/// (`hpm_sim::derive_subblock_overlay`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionPayloadFlashblockDeltaV1 {
    /// Post-subblock state root (zeroed on preconfirmation deltas).
    #[serde(default)]
    pub state_root: B256,
    /// Post-subblock receipts root.
    #[serde(default)]
    pub receipts_root: B256,
    /// Post-subblock logs bloom bytes.
    #[serde(default)]
    pub logs_bloom: Bytes,
    /// Cumulative subblock gas used (`0x...` hex quantity or integer).
    #[serde(default, deserialize_with = "deserialize_u64_hex_or_dec")]
    pub gas_used: u64,
    /// Post-subblock block hash (zeroed on preconfirmation deltas).
    #[serde(default)]
    pub block_hash: B256,
    /// Ordered raw EIP-2718 (and OP `0x7e` deposit) transactions newly appended in this subblock.
    #[serde(default)]
    pub transactions: Vec<Bytes>,
    /// Optional withdrawals root (zeroed on preconfirmation deltas).
    #[serde(default)]
    pub withdrawals_root: Option<B256>,
}

/// Wire payload emitted every ~200 ms by Optimism Flashblocks (`index 0..10`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlashblocksPayloadV1 {
    /// Sequencer payload identifier shared across contiguous subblocks `0..10`.
    ///
    /// Accepts both standard 8-byte OP `PayloadId` hex (`0x<16 hex chars>`, zero-left-padded into
    /// `B256`) and full 32-byte `B256` hex strings.
    #[serde(deserialize_with = "deserialize_payload_id_b256")]
    pub payload_id: B256,
    /// Zero-based contiguous subblock index (`0..10`, i.e., `0..=9`).
    pub index: u32,
    /// Base block header fields (present strictly on `index == 0`).
    #[serde(default)]
    pub base: Option<ExecutionPayloadBaseV1>,
    /// Incremental subblock transaction delta.
    pub diff: ExecutionPayloadFlashblockDeltaV1,
    /// Optional millisecond subblock timestamp (falls back to `base.timestamp * 1000 + index * 200`).
    #[serde(default)]
    pub timestamp_ms: Option<u64>,
}

impl FlashblocksPayloadV1 {
    /// Returns `true` when `state_root` or `block_hash` is zeroed, confirming local `evm2`
    /// `derive_subblock_overlay` is mandatory (`SPEC-14 §2.2`).
    #[must_use]
    pub fn requires_local_evm2_derivation(&self) -> bool {
        self.diff.state_root.is_zero() || self.diff.block_hash.is_zero()
    }
}

/// Structured outcome produced by [`FlashblocksSequenceValidator::validate_and_translate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FlashblocksValidationOutcome {
    /// Subblock passed parent-hash and contiguous `(payload_id, index 0..10)` validation and is
    /// ready to drive `StateOverlayStack::apply_preconf_subblock` -> `derive_subblock_overlay`.
    Accepted(Box<ChainFeedEvent>),
    /// Parent-hash mismatch, payload switch, out-of-range index (`>= 10`), missing/unexpected
    /// `base`, or sequence gap (`W9152`). Layer-0 canonical state remains untouched.
    Discontinuity {
        /// Canonical HPM diagnostic warning code ([`DiagCode::W9152`]).
        code: DiagCode,
        /// Human-readable discontinuity explanation.
        reason: String,
    },
}

/// Stateful Optimism Flashblocks sequence validator enforcing Layer-0 parent-hash alignment and
/// contiguous `(payload_id, index 0..10)` ordering (`SPEC-14 §2.4`).
#[derive(Clone, Debug)]
pub struct FlashblocksSequenceValidator {
    canonical_block_number: u64,
    canonical_block_hash: B256,
    canonical_timestamp: Option<u64>,
    canonical_timestamp_ms: Option<u64>,
    active_payload_id: Option<B256>,
    active_base: Option<ExecutionPayloadBaseV1>,
    last_applied_index: Option<u32>,
}

impl FlashblocksSequenceValidator {
    /// Initializes the validator anchored to the active Layer-0 canonical tip.
    #[must_use]
    pub const fn new(canonical_block_number: u64, canonical_block_hash: B256) -> Self {
        Self {
            canonical_block_number,
            canonical_block_hash,
            canonical_timestamp: None,
            canonical_timestamp_ms: None,
            active_payload_id: None,
            active_base: None,
            last_applied_index: None,
        }
    }

    /// Initializes the validator anchored to the active Layer-0 canonical tip and its exact
    /// canonical Unix timestamp (seconds and optional milliseconds) so invalidation restores
    /// Layer-0 time cleanly (`W2-07`).
    #[must_use]
    pub const fn new_with_timestamp(
        canonical_block_number: u64,
        canonical_block_hash: B256,
        canonical_timestamp: u64,
        canonical_timestamp_ms: Option<u64>,
    ) -> Self {
        Self {
            canonical_block_number,
            canonical_block_hash,
            canonical_timestamp: Some(canonical_timestamp),
            canonical_timestamp_ms,
            active_payload_id: None,
            active_base: None,
            last_applied_index: None,
        }
    }

    /// Returns the currently tracked canonical Layer-0 block number.
    #[must_use]
    pub const fn canonical_block_number(&self) -> u64 {
        self.canonical_block_number
    }

    /// Returns the currently tracked canonical Layer-0 block hash.
    #[must_use]
    pub const fn canonical_block_hash(&self) -> B256 {
        self.canonical_block_hash
    }

    /// Returns the currently tracked canonical Layer-0 Unix timestamp in seconds, if known.
    #[must_use]
    pub const fn canonical_timestamp(&self) -> Option<u64> {
        self.canonical_timestamp
    }

    /// Returns the currently tracked canonical Layer-0 Unix timestamp in milliseconds, if known.
    #[must_use]
    pub const fn canonical_timestamp_ms(&self) -> Option<u64> {
        self.canonical_timestamp_ms
    }

    /// Records the canonical Layer-0 block timestamp when the active overlay is strictly at Layer 0.
    pub const fn remember_canonical_timestamp(
        &mut self,
        timestamp_secs: u64,
        timestamp_ms: Option<u64>,
    ) {
        self.canonical_timestamp = Some(timestamp_secs);
        self.canonical_timestamp_ms = timestamp_ms;
    }

    /// Returns the active Flashblocks `payload_id`, if a contiguous sequence is in flight.
    #[must_use]
    pub const fn active_payload_id(&self) -> Option<B256> {
        self.active_payload_id
    }

    /// Returns the immutable [`ExecutionPayloadBaseV1`] announced on Flashblock index 0 and
    /// carried across subblocks `0..=9` of the active pending block (`W2-06`).
    #[must_use]
    pub const fn active_base(&self) -> Option<&ExecutionPayloadBaseV1> {
        self.active_base.as_ref()
    }

    /// Returns the highest contiguous subblock index applied on top of Layer 0, if any.
    #[must_use]
    pub const fn last_applied_index(&self) -> Option<u32> {
        self.last_applied_index
    }

    /// Advances the Layer-0 canonical tip on 2-second `ChainCommitted` and drops superseded
    /// subblock state immediately (`SPEC-14 §2.4`).
    pub fn on_canonical_committed(&mut self, block_number: u64, block_hash: B256) {
        self.canonical_block_number = block_number;
        self.canonical_block_hash = block_hash;
        self.canonical_timestamp = None;
        self.canonical_timestamp_ms = None;
        self.invalidate_sequence();
    }

    /// Advances the Layer-0 canonical tip on 2-second `ChainCommitted` along with its canonical
    /// timestamp and drops superseded subblock state immediately.
    pub fn on_canonical_committed_with_timestamp(
        &mut self,
        block_number: u64,
        block_hash: B256,
        timestamp_secs: u64,
        timestamp_ms: Option<u64>,
    ) {
        self.canonical_block_number = block_number;
        self.canonical_block_hash = block_hash;
        self.canonical_timestamp = Some(timestamp_secs);
        self.canonical_timestamp_ms = timestamp_ms;
        self.invalidate_sequence();
    }

    /// Resets Layer-0 canonical tip and discards all active Flashblocks state on reorg or revert.
    pub fn on_canonical_reorg_or_revert(&mut self, block_number: u64, block_hash: B256) {
        self.canonical_block_number = block_number;
        self.canonical_block_hash = block_hash;
        self.canonical_timestamp = None;
        self.canonical_timestamp_ms = None;
        self.invalidate_sequence();
    }

    /// Resets Layer-0 canonical tip and canonical timestamp and discards all active Flashblocks
    /// state on reorg or revert.
    pub fn on_canonical_reorg_or_revert_with_timestamp(
        &mut self,
        block_number: u64,
        block_hash: B256,
        timestamp_secs: u64,
        timestamp_ms: Option<u64>,
    ) {
        self.canonical_block_number = block_number;
        self.canonical_block_hash = block_hash;
        self.canonical_timestamp = Some(timestamp_secs);
        self.canonical_timestamp_ms = timestamp_ms;
        self.invalidate_sequence();
    }

    /// Clears active subblock sequence tracking without mutating Layer-0 canonical anchors.
    pub fn invalidate_sequence(&mut self) {
        self.active_payload_id = None;
        self.active_base = None;
        self.last_applied_index = None;
    }

    /// Validates `payload` against the active Layer-0 canonical tip and sequence invariants,
    /// translating valid subblocks into [`ChainFeedEvent::PreconfDelta`] or returning
    /// [`FlashblocksValidationOutcome::Discontinuity`] with [`DiagCode::W9152`].
    #[must_use]
    pub fn validate_and_translate(
        &mut self,
        payload: FlashblocksPayloadV1,
    ) -> FlashblocksValidationOutcome {
        if payload.index >= MAX_PRECONF_SUBBLOCK_COUNT {
            self.invalidate_sequence();
            return FlashblocksValidationOutcome::Discontinuity {
                code: DiagCode::W9152,
                reason: format!(
                    "OP Flashblock index {} exceeds allowed contiguous window 0..{MAX_PRECONF_SUBBLOCK_COUNT}",
                    payload.index
                ),
            };
        }

        if payload.index == 0 {
            return self.validate_index_zero(payload);
        }

        if payload.base.is_some() {
            self.invalidate_sequence();
            return FlashblocksValidationOutcome::Discontinuity {
                code: DiagCode::W9152,
                reason: format!(
                    "OP Flashblock index {} unexpectedly carried `base` header (only index 0 may set `base`)",
                    payload.index
                ),
            };
        }

        let expected_index = self.last_applied_index.and_then(|idx| idx.checked_add(1));
        if self.active_payload_id != Some(payload.payload_id)
            || expected_index != Some(payload.index)
        {
            let reason = format!(
                "OP Flashblock discontinuity: expected payload {:?} index {:?}, got payload {} index {}",
                self.active_payload_id, expected_index, payload.payload_id, payload.index
            );
            self.invalidate_sequence();
            return FlashblocksValidationOutcome::Discontinuity {
                code: DiagCode::W9152,
                reason,
            };
        }

        let Some(active_base) = self.active_base.as_ref() else {
            self.invalidate_sequence();
            return FlashblocksValidationOutcome::Discontinuity {
                code: DiagCode::W9152,
                reason: "OP Flashblock follow-up arrived without active Layer-0 base anchor"
                    .to_owned(),
            };
        };

        let parent_block_hash = active_base.parent_hash;
        let base_ts = active_base.timestamp;
        let timestamp_ms = payload.timestamp_ms.unwrap_or_else(|| {
            base_ts
                .saturating_mul(1_000)
                .saturating_add(u64::from(payload.index).saturating_mul(OP_FLASHBLOCK_CADENCE_MS))
        });

        self.last_applied_index = Some(payload.index);

        FlashblocksValidationOutcome::Accepted(Box::new(ChainFeedEvent::PreconfDelta {
            chain: Chain::Optimism,
            parent_block_hash,
            payload_id: payload.payload_id,
            preconf_index: payload.index,
            timestamp_ms,
            txs_raw_rlp: payload.diff.transactions,
        }))
    }

    fn validate_index_zero(
        &mut self,
        payload: FlashblocksPayloadV1,
    ) -> FlashblocksValidationOutcome {
        let Some(base) = payload.base else {
            self.invalidate_sequence();
            return FlashblocksValidationOutcome::Discontinuity {
                code: DiagCode::W9152,
                reason: "OP Flashblock index 0 missing mandatory `base` payload".to_owned(),
            };
        };

        if base.parent_hash != self.canonical_block_hash {
            self.invalidate_sequence();
            return FlashblocksValidationOutcome::Discontinuity {
                code: DiagCode::W9152,
                reason: format!(
                    "OP Flashblock index 0 parent_hash {} != Layer-0 canonical tip {} (height {})",
                    base.parent_hash, self.canonical_block_hash, self.canonical_block_number
                ),
            };
        }

        let expected_block_number = self.canonical_block_number.saturating_add(1);
        if base.block_number != expected_block_number {
            self.invalidate_sequence();
            return FlashblocksValidationOutcome::Discontinuity {
                code: DiagCode::W9152,
                reason: format!(
                    "OP Flashblock index 0 block_number {} != expected Layer-0 child height {expected_block_number}",
                    base.block_number
                ),
            };
        }

        let parent_block_hash = base.parent_hash;
        let timestamp_ms = payload
            .timestamp_ms
            .unwrap_or_else(|| base.timestamp.saturating_mul(1_000));
        self.active_payload_id = Some(payload.payload_id);
        self.active_base = Some(base);
        self.last_applied_index = Some(0);

        FlashblocksValidationOutcome::Accepted(Box::new(ChainFeedEvent::PreconfDelta {
            chain: Chain::Optimism,
            parent_block_hash,
            payload_id: payload.payload_id,
            preconf_index: 0,
            timestamp_ms,
            txs_raw_rlp: payload.diff.transactions,
        }))
    }
}

/// Decodes a single UTF-8 JSON WebSocket frame into [`FlashblocksPayloadV1`].
///
/// # Errors
///
/// Returns [`FlashblocksError::Decode`] if the frame is not valid `FlashblocksPayloadV1` JSON.
pub fn parse_flashblock_json(bytes: &[u8]) -> Result<FlashblocksPayloadV1, FlashblocksError> {
    serde_json::from_slice(bytes).map_err(FlashblocksError::Decode)
}

/// Configuration for the asynchronous Optimism 200 ms Flashblocks WebSocket client.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlashblocksWsConfig {
    /// Target Flashblocks WebSocket URL (`ws://` or `wss://`).
    pub ws_url: Url,
    /// Idle read timeout before assuming the upstream feed stalled and reconnecting.
    pub idle_timeout: Duration,
    /// Initial reconnect backoff delay.
    pub initial_backoff: Duration,
    /// Maximum reconnect backoff delay.
    pub max_backoff: Duration,
}

impl FlashblocksWsConfig {
    /// Parses and validates a WebSocket URL (`ws://` or `wss://`).
    ///
    /// # Errors
    ///
    /// Returns [`FlashblocksError::InvalidUrl`] if parsing fails or the scheme is not `ws`/`wss`.
    pub fn parse(url: &str) -> Result<Self, FlashblocksError> {
        let parsed = Url::parse(url).map_err(|err| FlashblocksError::InvalidUrl {
            url: url.to_owned(),
            reason: err.to_string(),
        })?;
        match parsed.scheme() {
            "ws" | "wss" => Ok(Self {
                ws_url: parsed,
                idle_timeout: DEFAULT_WS_IDLE_TIMEOUT,
                initial_backoff: DEFAULT_WS_RECONNECT_BACKOFF,
                max_backoff: MAX_WS_RECONNECT_BACKOFF,
            }),
            other => Err(FlashblocksError::InvalidUrl {
                url: url.to_owned(),
                reason: format!("unsupported scheme `{other}` (expected `ws` or `wss`)"),
            }),
        }
    }
}

/// Connects once to `config.ws_url`, decodes incoming [`FlashblocksPayloadV1`] frames, and
/// forwards them into `tx` until the peer closes, `shutdown` fires, or `tx` is dropped.
///
/// # Errors
///
/// Returns [`FlashblocksError::Transport`] if the initial WebSocket handshake fails or the stream
/// terminates with a transport error.
pub async fn stream_flashblocks_once(
    config: &FlashblocksWsConfig,
    tx: &mpsc::Sender<FlashblocksPayloadV1>,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<usize, FlashblocksError> {
    let (ws_stream, _resp) = tokio_tungstenite::connect_async(config.ws_url.as_str())
        .await
        .map_err(|err| FlashblocksError::Transport(Box::new(err)))?;
    let (mut sink, mut stream) = ws_stream.split();
    let mut delivered: usize = 0;

    loop {
        tokio::select! {
            biased;
            res = shutdown.changed() => {
                if res.is_err() || *shutdown.borrow() {
                    let _ = sink.close().await;
                    break;
                }
            }
            next_msg = tokio::time::timeout(config.idle_timeout, stream.next()) => {
                match next_msg {
                    Err(_elapsed) => {
                        warn!(
                            target: "hpm::op_reth::flashblocks",
                            url = %config.ws_url,
                            idle_ms = config.idle_timeout.as_millis(),
                            "Flashblocks WebSocket idle timeout reached; closing for reconnect"
                        );
                        let _ = sink.close().await;
                        break;
                    }
                    Ok(None) => break,
                    Ok(Some(Err(err))) => {
                        return Err(FlashblocksError::Transport(Box::new(err)));
                    }
                    Ok(Some(Ok(msg))) => match msg {
                        Message::Text(text) => {
                            match parse_flashblock_json(text.as_bytes()) {
                                Ok(payload) => {
                                    if tx.send(payload).await.is_err() {
                                        break;
                                    }
                                    delivered = delivered.saturating_add(1);
                                }
                                Err(err) => {
                                    warn!(
                                        target: "hpm::op_reth::flashblocks",
                                        error = %err,
                                        "skipping malformed Flashblocks text frame"
                                    );
                                }
                            }
                        }
                        Message::Binary(bin) => {
                            match parse_flashblock_json(bin.as_ref()) {
                                Ok(payload) => {
                                    if tx.send(payload).await.is_err() {
                                        break;
                                    }
                                    delivered = delivered.saturating_add(1);
                                }
                                Err(err) => {
                                    warn!(
                                        target: "hpm::op_reth::flashblocks",
                                        error = %err,
                                        "skipping malformed Flashblocks binary frame"
                                    );
                                }
                            }
                        }
                        Message::Ping(data) => {
                            let _ = sink.send(Message::Pong(data)).await;
                        }
                        Message::Pong(_) | Message::Frame(_) => {}
                        Message::Close(_) => break,
                    },
                }
            }
        }
    }

    Ok(delivered)
}

/// Runs a resilient reconnecting Optimism 200 ms Flashblocks WebSocket client loop until
/// `shutdown` becomes `true` or `tx` closes.
pub async fn run_flashblocks_ws_loop(
    config: FlashblocksWsConfig,
    tx: mpsc::Sender<FlashblocksPayloadV1>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut backoff = config.initial_backoff;

    loop {
        if *shutdown.borrow() || tx.is_closed() {
            break;
        }

        match stream_flashblocks_once(&config, &tx, &mut shutdown).await {
            Ok(count) => {
                debug!(
                    target: "hpm::op_reth::flashblocks",
                    url = %config.ws_url,
                    delivered = count,
                    "Flashblocks WebSocket session ended cleanly"
                );
                if count > 0 {
                    backoff = config.initial_backoff;
                }
            }
            Err(err) => {
                warn!(
                    target: "hpm::op_reth::flashblocks",
                    url = %config.ws_url,
                    error = %err,
                    retry_ms = backoff.as_millis(),
                    "Flashblocks WebSocket error; backing off before reconnect"
                );
            }
        }

        if *shutdown.borrow() || tx.is_closed() {
            break;
        }

        tokio::select! {
            biased;
            res = shutdown.changed() => {
                if res.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            () = tokio::time::sleep(backoff) => {}
        }

        backoff = backoff
            .checked_mul(2)
            .map_or(config.max_backoff, |next| next.min(config.max_backoff));
    }
}

fn deserialize_u64_hex_or_dec<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum U64Repr {
        Num(u64),
        Str(String),
    }

    match U64Repr::deserialize(deserializer)? {
        U64Repr::Num(n) => Ok(n),
        U64Repr::Str(s) => {
            if let Some(hex_part) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                u64::from_str_radix(hex_part, 16).map_err(serde::de::Error::custom)
            } else {
                s.parse::<u64>().map_err(serde::de::Error::custom)
            }
        }
    }
}

fn deserialize_payload_id_b256<'de, D>(deserializer: D) -> Result<B256, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = String::deserialize(deserializer)?;
    let hex_part = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
        .unwrap_or(raw.as_str());
    let decoded = hex::decode(hex_part).map_err(serde::de::Error::custom)?;
    match decoded.len() {
        32 => Ok(B256::from_slice(&decoded)),
        len if len > 0 && len < 32 => {
            let mut buf = [0u8; 32];
            let start = 32usize.saturating_sub(len);
            if let Some(dst) = buf.get_mut(start..) {
                dst.copy_from_slice(&decoded);
            }
            Ok(B256::from(buf))
        }
        _ => Err(serde::de::Error::custom(format!(
            "payload_id must be 1..=32 bytes hex, got {} bytes",
            decoded.len()
        ))),
    }
}
