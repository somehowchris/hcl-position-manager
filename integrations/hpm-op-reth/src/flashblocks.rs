//! Optimism Mainnet 200 ms Flashblocks WebSocket client, `FlashblocksPayloadV1` wire schema,
//! and contiguous `(payload_id, index 0..10)` + Layer-0 parent-hash validator (`SPEC-14 §2.2–§2.4`,
//! `ADR-030`).
//!
//! Because raw Optimism Flashblocks `ExecutionPayloadFlashblockDeltaV1` frames zero `state_root`
//! and `block_hash`, validated subblocks emit [`ChainFeedEvent::PreconfDelta`] into
//! `hpm-exex-sentinel` for local `evm2` derivation (`hpm_sim::derive_subblock_overlay`) over
//! Layer-0 canonical state — while canonical WAL & `ExExEvent::FinishedHeight` advance strictly
//! on 2-second canonical `ChainCommitted`.

use std::fmt;
use std::time::Duration;

use alloy_primitives::{Address, B256, Bytes, U256};
use futures_util::{SinkExt, StreamExt};
use hpm_domain::{Chain, DiagCode};
use hpm_exex_core::{ChainFeedEvent, MAX_PRECONF_SUBBLOCK_COUNT};
use serde::{Deserialize, Deserializer, Serialize, de};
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
/// Uses a zero-DOM SWAR ASCII fast path with single-pass SIMD hex decoding, falling back to
/// `serde_json::from_slice` on escaped strings, unknown/duplicate keys, non-canonical encodings,
/// or malformed JSON so every valid payload and error matches 1:1.
///
/// # Errors
///
/// Returns [`FlashblocksError::Decode`] if the frame is not valid `FlashblocksPayloadV1` JSON.
pub fn parse_flashblock_json(bytes: &[u8]) -> Result<FlashblocksPayloadV1, FlashblocksError> {
    if let Some(payload) = try_parse_flashblock_fast(bytes) {
        return Ok(payload);
    }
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

// Repeated false watch updates must leave an in-progress operation intact.
async fn wait_for_stop(
    tx: &mpsc::Sender<FlashblocksPayloadV1>,
    shutdown: &mut watch::Receiver<bool>,
) {
    tokio::select! {
        () = tx.closed() => {}
        _ = shutdown.wait_for(|stop| *stop) => {}
    }
}

/// Connects once to `config.ws_url`, decodes incoming [`FlashblocksPayloadV1`] frames, and
/// forwards them into `tx` until the peer closes, `shutdown` fires, or the receiver closes.
/// Stopping cancels a pending handshake or queue send. Only successfully
/// enqueued payloads count toward the returned total.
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
    let stop = wait_for_stop(tx, shutdown);
    tokio::pin!(stop);
    let (mut stream, _) = tokio::select! {
        biased;
        () = &mut stop => return Ok(0),
        res = tokio_tungstenite::connect_async(config.ws_url.as_str()) => {
            res.map_err(|err| FlashblocksError::Transport(Box::new(err)))?
        }
    };
    let mut delivered: usize = 0;

    loop {
        let next_msg = tokio::select! {
            biased;
            () = &mut stop => break,
            msg = tokio::time::timeout(config.idle_timeout, stream.next()) => msg,
        };
        let msg = match next_msg {
            Err(_elapsed) => {
                warn!(
                    target: "hpm::op_reth::flashblocks",
                    url = %config.ws_url,
                    idle_ms = config.idle_timeout.as_millis(),
                    "Flashblocks WebSocket idle timeout reached; closing for reconnect"
                );
                break;
            }
            Ok(None) => return Ok(delivered),
            Ok(Some(Err(err))) => return Err(FlashblocksError::Transport(Box::new(err))),
            Ok(Some(Ok(msg))) => msg,
        };

        let (parsed, kind) = match msg {
            Message::Text(text) => (parse_flashblock_json(text.as_bytes()), "text"),
            Message::Binary(bin) => (parse_flashblock_json(bin.as_ref()), "binary"),
            Message::Ping(data) => {
                tokio::select! {
                    biased;
                    () = &mut stop => return Ok(delivered),
                    _ = stream.send(Message::Pong(data)) => {}
                }
                continue;
            }
            Message::Pong(_) | Message::Frame(_) => continue,
            Message::Close(_) => return Ok(delivered),
        };
        match parsed {
            Ok(payload) => {
                tokio::select! {
                    biased;
                    () = &mut stop => break,
                    res = tx.send(payload) => {
                        if res.is_err() {
                            break;
                        }
                        delivered = delivered.saturating_add(1);
                    }
                }
            }
            Err(err) => {
                warn!(
                    target: "hpm::op_reth::flashblocks",
                    error = %err,
                    "skipping malformed Flashblocks {kind} frame"
                );
            }
        }
    }
    let _ = stream.close(None).await;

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
            () = wait_for_stop(&tx, &mut shutdown) => break,
            () = tokio::time::sleep(backoff) => {}
        }

        backoff = backoff
            .checked_mul(2)
            .map_or(config.max_backoff, |next| next.min(config.max_backoff));
    }
}

const HEX_INVALID: u8 = 0x80;

const HEX_LUT: [u8; 256] = {
    const X: u8 = HEX_INVALID;
    [
        X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X,
        X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, X, X,
        X, X, X, X, X, 10, 11, 12, 13, 14, 15, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X,
        X, X, X, X, X, X, X, X, X, 10, 11, 12, 13, 14, 15, X, X, X, X, X, X, X, X, X, X, X, X, X,
        X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X,
        X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X,
        X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X,
        X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X,
        X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X,
    ]
};

#[inline]
fn hex_nibble(byte: u8) -> u8 {
    HEX_LUT
        .get(usize::from(byte))
        .copied()
        .unwrap_or(HEX_INVALID)
}

#[inline]
fn has_no_hex_prefix(hex: &[u8]) -> bool {
    !matches!(hex.get(..2), Some(b"0x" | b"0X"))
}

#[inline]
fn decode_hex_exact(hex: &[u8], out: &mut [u8]) -> bool {
    hex.len() == out.len().saturating_mul(2)
        && has_no_hex_prefix(hex)
        && alloy_primitives::hex::decode_to_slice(hex, out).is_ok()
}

#[inline(always)]
const fn swar_quote_mask(chunk: [u8; 8]) -> u64 {
    const QUOTE_MASK: u64 = 0x2222_2222_2222_2222;
    const LO_BITS: u64 = 0x0101_0101_0101_0101;
    const HI_BITS: u64 = 0x8080_8080_8080_8080;
    let x = u64::from_le_bytes(chunk) ^ QUOTE_MASK;
    x.wrapping_sub(LO_BITS) & !x & HI_BITS
}

#[inline]
fn find_short_quote(haystack: &[u8]) -> Option<usize> {
    let mut offset = 0usize;
    let (chunks, tail) = haystack.as_chunks::<8>();
    for &w in chunks {
        let m = swar_quote_mask(w);
        if m != 0 {
            return Some(
                offset.saturating_add(usize::try_from(m.trailing_zeros() >> 3).unwrap_or(0)),
            );
        }
        offset = offset.saturating_add(8);
    }
    for &b in tail {
        if b == b'"' {
            return Some(offset);
        }
        offset = offset.saturating_add(1);
    }
    None
}

#[inline]
fn find_in_64(block: &[u8; 64]) -> usize {
    let (words, _) = block.as_chunks::<8>();
    let mut off = 0usize;
    for &w in words {
        let m = swar_quote_mask(w);
        if m != 0 {
            return off.wrapping_add(usize::try_from(m.trailing_zeros() >> 3).unwrap_or(0));
        }
        off = off.wrapping_add(8);
    }
    0
}

#[inline(never)]
fn find_closing_quote(haystack: &[u8]) -> Option<usize> {
    let (chunks, rem) = haystack.as_chunks::<64>();
    let mut offset = 0usize;
    for block in chunks {
        let mut acc = 0u8;
        for &b in block {
            acc |= u8::from(b == b'"');
        }
        if acc != 0 {
            return Some(offset.wrapping_add(find_in_64(block)));
        }
        offset = offset.wrapping_add(64);
    }
    find_short_quote(rem).map(|rel| offset.wrapping_add(rel))
}

#[inline]
fn parse_hex_u64_slice(hex: &[u8]) -> Option<u64> {
    if hex.is_empty() || hex.len() > 16 {
        return None;
    }
    let mut val = 0u64;
    let mut err = 0u8;
    for &b in hex {
        let d = hex_nibble(b);
        err |= d;
        val = (val << 4) | u64::from(d);
    }
    ((err & HEX_INVALID) == 0).then_some(val)
}

#[cold]
fn parse_u256_wide_hex(hex: &[u8]) -> Option<U256> {
    if hex.is_empty() || hex.len() > 64 {
        return None;
    }
    let mut limbs = [0u64; 4];
    let mut end = hex.len();
    for limb in &mut limbs {
        if end == 0 {
            break;
        }
        let start = end.saturating_sub(16);
        *limb = parse_hex_u64_slice(hex.get(start..end)?)?;
        end = start;
    }
    Some(U256::from_limbs(limbs))
}

#[inline]
fn parse_payload_id_slice(raw: &[u8]) -> Option<B256> {
    let hex = match raw.get(..2) {
        Some(b"0x" | b"0X") => raw.get(2..)?,
        _ => raw,
    };
    if hex.is_empty() || !hex.len().is_multiple_of(2) || hex.len() > 64 {
        return None;
    }
    let byte_len = hex.len() / 2;
    let mut buf = [0u8; 32];
    let dst = buf.get_mut(32usize.saturating_sub(byte_len)..)?;
    decode_hex_exact(hex, dst).then(|| B256::from(buf))
}

#[inline]
fn assign_bit<T>(dst: &mut T, val: Option<T>, bit: u16) -> Option<u16> {
    *dst = val?;
    Some(bit)
}

struct JsonCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonCursor<'a> {
    #[inline]
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    #[inline]
    fn skip_ws(&mut self) {
        if let Some(&b) = self.bytes.get(self.pos)
            && b <= b' '
        {
            self.skip_ws_slow();
        }
    }

    #[cold]
    fn skip_ws_slow(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos = self.pos.saturating_add(1);
            } else {
                break;
            }
        }
    }

    #[inline]
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    #[inline]
    fn consume_byte(&mut self, expected: u8) -> bool {
        if self.peek() == Some(expected) {
            self.pos = self.pos.saturating_add(1);
            true
        } else {
            false
        }
    }

    #[inline]
    fn consume_null(&mut self) -> bool {
        let end = self.pos.saturating_add(4);
        if self.bytes.get(self.pos..end) == Some(b"null") {
            self.pos = end;
            true
        } else {
            false
        }
    }

    #[inline]
    fn next_key(&mut self) -> Option<&'a [u8]> {
        if !self.consume_byte(b'"') {
            return None;
        }
        let rest = self.bytes.get(self.pos..)?;
        let rel_end = find_short_quote(rest)?;
        let key = rest.get(..rel_end)?;
        self.pos = self.pos.saturating_add(rel_end).saturating_add(1);
        self.skip_ws();
        self.consume_byte(b':').then(|| {
            self.skip_ws();
            key
        })
    }

    #[inline]
    fn next_json_u64(&mut self) -> Option<u64> {
        let first = self.peek()?;
        if !first.is_ascii_digit() {
            return None;
        }
        self.pos = self.pos.saturating_add(1);
        if first == b'0' {
            if let Some(next) = self.peek()
                && (next.is_ascii_digit() || matches!(next, b'.' | b'e' | b'E'))
            {
                return None;
            }
            return Some(0);
        }
        let mut val = u64::from(first.wrapping_sub(b'0'));
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                val = val
                    .checked_mul(10)?
                    .checked_add(u64::from(b.wrapping_sub(b'0')))?;
                self.pos = self.pos.saturating_add(1);
            } else if matches!(b, b'.' | b'e' | b'E') {
                return None;
            } else {
                break;
            }
        }
        Some(val)
    }

    /// Reads up to 16 hex digits starting at `start` until a closing `'"'`.
    /// Returns `Some(Ok(val))` on valid `1..=16` hex digits, `Some(Err(()))` if `> 16` digits
    /// follow before `'"'`, or `None` on empty/invalid hex or EOF.
    #[inline]
    fn scan_hex_u64(&mut self, start: usize) -> Option<Result<u64, ()>> {
        let mut p = start;
        let mut val = 0u64;
        let mut err = 0u8;
        let mut digits = 0usize;
        while let Some(&b) = self.bytes.get(p) {
            if b == b'"' {
                self.pos = p.saturating_add(1);
                return (digits > 0 && (err & HEX_INVALID) == 0).then_some(Ok(val));
            }
            if digits == 16 {
                return Some(Err(()));
            }
            let d = hex_nibble(b);
            err |= d;
            val = (val << 4) | u64::from(d);
            digits = digits.saturating_add(1);
            p = p.saturating_add(1);
        }
        None
    }

    #[inline]
    fn next_u64_hex_or_dec(&mut self) -> Option<u64> {
        if self.peek() != Some(b'"') {
            return self.next_json_u64();
        }
        if matches!(
            self.bytes.get(self.pos..self.pos.saturating_add(3)),
            Some(b"\"0x" | b"\"0X")
        ) {
            return self.scan_hex_u64(self.pos.saturating_add(3))?.ok();
        }
        let mut p = self.pos.saturating_add(1);
        let mut val = 0u64;
        let mut digits = 0usize;
        while let Some(&b) = self.bytes.get(p) {
            if b == b'"' {
                self.pos = p.saturating_add(1);
                return (digits > 0).then_some(val);
            }
            let d = b.checked_sub(b'0')?;
            if d > 9 || digits == 20 {
                return None;
            }
            val = val.checked_mul(10)?.checked_add(u64::from(d))?;
            digits = digits.saturating_add(1);
            p = p.saturating_add(1);
        }
        None
    }

    #[inline]
    fn next_fixed_hex<const N: usize>(&mut self) -> Option<[u8; N]> {
        let hex_len = N.saturating_mul(2);
        let end = self.pos.checked_add(hex_len.saturating_add(4))?;
        let token = self.bytes.get(self.pos..end)?;
        if token.get(..3) != Some(b"\"0x") || token.last().copied() != Some(b'"') {
            return None;
        }
        let mut out = [0u8; N];
        if !decode_hex_exact(token.get(3..hex_len.saturating_add(3))?, &mut out) {
            return None;
        }
        self.pos = end;
        Some(out)
    }

    #[inline]
    fn next_payload_id(&mut self) -> Option<B256> {
        if let Some(end20) = self.pos.checked_add(20)
            && let Some(tok) = self.bytes.get(self.pos..end20)
            && matches!(tok.get(..3), Some(b"\"0x" | b"\"0X"))
            && tok.last().copied() == Some(b'"')
            && let Some(hex) = tok.get(3..19)
            && let Some(val) = parse_hex_u64_slice(hex)
        {
            self.pos = end20;
            let mut buf = [0u8; 32];
            if let Some(dst) = buf.get_mut(24..) {
                dst.copy_from_slice(&val.to_be_bytes());
            }
            return Some(B256::from(buf));
        }
        if !self.consume_byte(b'"') {
            return None;
        }
        let rest = self.bytes.get(self.pos..)?;
        let rel_end = find_short_quote(rest)?;
        let raw = rest.get(..rel_end)?;
        self.pos = self.pos.saturating_add(rel_end).saturating_add(1);
        parse_payload_id_slice(raw)
    }

    #[inline]
    fn next_u256(&mut self) -> Option<U256> {
        let hex_start = self.pos.saturating_add(3);
        if self.bytes.get(self.pos..hex_start) != Some(b"\"0x") {
            return None;
        }
        if let Ok(val) = self.scan_hex_u64(hex_start)? {
            Some(U256::from(val))
        } else {
            let rest = self.bytes.get(hex_start..)?;
            let rel_end = find_short_quote(rest)?;
            let hex = rest.get(..rel_end)?;
            self.pos = hex_start.saturating_add(rel_end).saturating_add(1);
            parse_u256_wide_hex(hex)
        }
    }

    #[inline]
    fn next_hex_bytes(&mut self) -> Option<Bytes> {
        let hex_start = self.pos.saturating_add(3);
        if self.bytes.get(self.pos..hex_start) != Some(b"\"0x") {
            return None;
        }
        let rest = self.bytes.get(hex_start..)?;
        let rel_end = find_closing_quote(rest)?;
        let hex = rest.get(..rel_end)?;
        self.pos = hex_start.saturating_add(rel_end).saturating_add(1);
        if hex.is_empty() {
            return Some(Bytes::new());
        }
        if !hex.len().is_multiple_of(2) || !has_no_hex_prefix(hex) {
            return None;
        }
        alloy_primitives::hex::decode(hex).ok().map(Bytes::from)
    }

    #[inline]
    fn next_logs_bloom(&mut self) -> Option<Bytes> {
        // Canonical Ethereum/OP Stack logs bloom is 256 bytes (`"0x"` + 512 hex chars + `"`).
        if let Some(end) = self.pos.checked_add(516)
            && let Some(tok) = self.bytes.get(self.pos..end)
            && tok.get(..3) == Some(b"\"0x")
            && tok.last().copied() == Some(b'"')
            && let Some(hex) = tok.get(3..515)
            && has_no_hex_prefix(hex)
            && let Ok(decoded) = alloy_primitives::hex::decode(hex)
        {
            self.pos = end;
            return Some(Bytes::from(decoded));
        }
        self.next_hex_bytes()
    }

    #[inline]
    fn next_object_sep(&mut self, close: u8) -> Option<bool> {
        self.skip_ws();
        if self.consume_byte(b',') {
            self.skip_ws();
            Some(true)
        } else if self.consume_byte(close) {
            Some(false)
        } else {
            None
        }
    }

    #[inline]
    fn next_b256(&mut self) -> Option<B256> {
        self.next_fixed_hex::<32>().map(B256::from)
    }

    #[inline]
    fn assign_nullable_bit<T>(
        &mut self,
        dst: &mut Option<T>,
        f: impl FnOnce(&mut Self) -> Option<T>,
        bit: u16,
    ) -> Option<u16> {
        *dst = if self.consume_null() {
            None
        } else {
            Some(f(self)?)
        };
        Some(bit)
    }

    fn next_transactions(&mut self) -> Option<Vec<Bytes>> {
        if !self.consume_byte(b'[') {
            return None;
        }
        self.skip_ws();
        if self.consume_byte(b']') {
            return Some(Vec::new());
        }
        let est_cap = (self.bytes.len().saturating_sub(self.pos) / 512).clamp(8, 256);
        let mut txs = Vec::with_capacity(est_cap);
        loop {
            txs.push(self.next_hex_bytes()?);
            if !self.next_object_sep(b']')? {
                break;
            }
        }
        Some(txs)
    }

    fn next_base(&mut self) -> Option<ExecutionPayloadBaseV1> {
        const REQUIRED_BASE: u16 = (1 << 0) | (1 << 2) | (1 << 4);
        if !self.consume_byte(b'{') {
            return None;
        }
        self.skip_ws();
        if self.peek() == Some(b'}') {
            return None;
        }
        let mut seen = 0u16;
        let mut base = ExecutionPayloadBaseV1 {
            parent_hash: B256::ZERO,
            fee_recipient: Address::ZERO,
            block_number: 0,
            gas_limit: 0,
            timestamp: 0,
            extra_data: Bytes::new(),
            base_fee_per_gas: U256::ZERO,
            prev_randao: B256::ZERO,
            parent_beacon_block_root: None,
        };
        loop {
            let bit = match self.next_key()? {
                b"parent_hash" => assign_bit(&mut base.parent_hash, self.next_b256(), 1 << 0)?,
                b"fee_recipient" => assign_bit(
                    &mut base.fee_recipient,
                    self.next_fixed_hex::<20>().map(Address::from),
                    1 << 1,
                )?,
                b"block_number" => {
                    assign_bit(&mut base.block_number, self.next_u64_hex_or_dec(), 1 << 2)?
                }
                b"gas_limit" => {
                    assign_bit(&mut base.gas_limit, self.next_u64_hex_or_dec(), 1 << 3)?
                }
                b"timestamp" => {
                    assign_bit(&mut base.timestamp, self.next_u64_hex_or_dec(), 1 << 4)?
                }
                b"extra_data" => assign_bit(&mut base.extra_data, self.next_hex_bytes(), 1 << 5)?,
                b"base_fee_per_gas" => {
                    assign_bit(&mut base.base_fee_per_gas, self.next_u256(), 1 << 6)?
                }
                b"prev_randao" => assign_bit(&mut base.prev_randao, self.next_b256(), 1 << 7)?,
                b"parent_beacon_block_root" => self.assign_nullable_bit(
                    &mut base.parent_beacon_block_root,
                    Self::next_b256,
                    1 << 8,
                )?,
                _ => return None,
            };
            if (seen & bit) != 0 {
                return None;
            }
            seen |= bit;
            if !self.next_object_sep(b'}')? {
                break;
            }
        }
        ((seen & REQUIRED_BASE) == REQUIRED_BASE).then_some(base)
    }

    fn next_diff(&mut self) -> Option<ExecutionPayloadFlashblockDeltaV1> {
        if !self.consume_byte(b'{') {
            return None;
        }
        self.skip_ws();
        let mut diff = ExecutionPayloadFlashblockDeltaV1::default();
        if self.consume_byte(b'}') {
            return Some(diff);
        }
        let mut seen = 0u16;
        loop {
            let bit = match self.next_key()? {
                b"state_root" => assign_bit(&mut diff.state_root, self.next_b256(), 1 << 0)?,
                b"receipts_root" => assign_bit(&mut diff.receipts_root, self.next_b256(), 1 << 1)?,
                b"logs_bloom" => assign_bit(&mut diff.logs_bloom, self.next_logs_bloom(), 1 << 2)?,
                b"gas_used" => assign_bit(&mut diff.gas_used, self.next_u64_hex_or_dec(), 1 << 3)?,
                b"block_hash" => assign_bit(&mut diff.block_hash, self.next_b256(), 1 << 4)?,
                b"transactions" => {
                    assign_bit(&mut diff.transactions, self.next_transactions(), 1 << 5)?
                }
                b"withdrawals_root" => {
                    self.assign_nullable_bit(&mut diff.withdrawals_root, Self::next_b256, 1 << 6)?
                }
                _ => return None,
            };
            if (seen & bit) != 0 {
                return None;
            }
            seen |= bit;
            if !self.next_object_sep(b'}')? {
                break;
            }
        }
        Some(diff)
    }
}

fn try_parse_flashblock_fast(bytes: &[u8]) -> Option<FlashblocksPayloadV1> {
    const REQUIRED_TOP: u16 = (1 << 0) | (1 << 1) | (1 << 3);
    let mut cur = JsonCursor::new(bytes);
    cur.skip_ws();
    if !cur.consume_byte(b'{') {
        return None;
    }
    cur.skip_ws();
    if cur.peek() == Some(b'}') {
        return None;
    }
    let mut seen = 0u16;
    let (mut payload_id, mut index) = (B256::ZERO, 0u32);
    let (mut base, mut diff, mut timestamp_ms) = (None, None, None);
    loop {
        let bit = match cur.next_key()? {
            b"payload_id" => assign_bit(&mut payload_id, cur.next_payload_id(), 1 << 0)?,
            b"index" => assign_bit(
                &mut index,
                cur.next_json_u64().and_then(|v| u32::try_from(v).ok()),
                1 << 1,
            )?,
            b"base" => cur.assign_nullable_bit(&mut base, JsonCursor::next_base, 1 << 2)?,
            b"diff" => assign_bit(&mut diff, cur.next_diff().map(Some), 1 << 3)?,
            b"timestamp_ms" => {
                cur.assign_nullable_bit(&mut timestamp_ms, JsonCursor::next_json_u64, 1 << 4)?
            }
            _ => return None,
        };
        if (seen & bit) != 0 {
            return None;
        }
        seen |= bit;
        if !cur.next_object_sep(b'}')? {
            break;
        }
    }
    cur.skip_ws();
    if cur.pos != bytes.len() || (seen & REQUIRED_TOP) != REQUIRED_TOP {
        return None;
    }
    Some(FlashblocksPayloadV1 {
        payload_id,
        index,
        base,
        diff: diff?,
        timestamp_ms,
    })
}

fn deserialize_u64_hex_or_dec<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: Deserializer<'de>,
{
    struct U64HexOrDecVisitor;

    impl de::Visitor<'_> for U64HexOrDecVisitor {
        type Value = u64;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a u64 integer or hex/decimal u64 string")
        }

        fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
            Ok(value)
        }

        fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
            u64::try_from(value).map_err(|_| de::Error::custom("negative integer for u64 field"))
        }

        fn visit_str<E: de::Error>(self, s: &str) -> Result<Self::Value, E> {
            if let Some(hex_part) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                u64::from_str_radix(hex_part, 16).map_err(de::Error::custom)
            } else {
                s.parse::<u64>().map_err(de::Error::custom)
            }
        }
    }

    deserializer.deserialize_any(U64HexOrDecVisitor)
}

fn deserialize_payload_id_b256<'de, D>(deserializer: D) -> Result<B256, D::Error>
where
    D: Deserializer<'de>,
{
    struct PayloadIdVisitor;

    impl de::Visitor<'_> for PayloadIdVisitor {
        type Value = B256;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a 1..=32 byte hex-encoded payload_id string")
        }

        fn visit_str<E: de::Error>(self, raw: &str) -> Result<Self::Value, E> {
            parse_payload_id_slice(raw.as_bytes())
                .ok_or_else(|| de::Error::custom("payload_id must be valid 1..=32 byte hex string"))
        }
    }

    deserializer.deserialize_str(PayloadIdVisitor)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn stop_during_upgrade_releases_the_socket() -> std::io::Result<()> {
        use std::io::Error;
        use tokio::io::AsyncReadExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("ws://{}", listener.local_addr()?);
        let config = FlashblocksWsConfig::parse(&url).map_err(Error::other)?;
        let (stop, shutdown) = watch::channel(false);
        let (tx, _rx) = mpsc::channel(1);
        let worker = tokio::spawn(run_flashblocks_ws_loop(config, tx, shutdown));
        let (mut socket, _) = listener.accept().await?;
        // Hold the upgrade open after receiving the client's request.
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            header.push(socket.read_u8().await?);
        }
        stop.send(true).map_err(Error::other)?;
        tokio::time::timeout(Duration::from_secs(1), worker)
            .await
            .map_err(Error::other)??;
        assert_eq!(socket.read(&mut [0; 1]).await?, 0);
        Ok(())
    }

    #[tokio::test]
    async fn subscriber_close_stops_idle_session_after_delivery() -> std::io::Result<()> {
        use std::io::Error;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("ws://{}", listener.local_addr()?);
        let config = FlashblocksWsConfig::parse(&url).map_err(Error::other)?;
        let (stop, mut shutdown) = watch::channel(false);
        let (tx, mut rx) = mpsc::channel(1);
        let worker =
            tokio::spawn(async move { stream_flashblocks_once(&config, &tx, &mut shutdown).await });
        let (socket, _) = listener.accept().await?;
        stop.send(false).map_err(Error::other)?;
        let mut peer = tokio_tungstenite::accept_async(socket)
            .await
            .map_err(Error::other)?;
        let frame = r#"{"payload_id":"0x0102030405060708","index":1,"diff":{}}"#;
        peer.send(Message::text(frame))
            .await
            .map_err(Error::other)?;
        assert_eq!(rx.recv().await.map(|payload| payload.index), Some(1));
        rx.close();
        let count = tokio::time::timeout(Duration::from_secs(1), worker)
            .await
            .map_err(Error::other)??
            .map_err(Error::other)?;
        assert_eq!(count, 1);
        assert!(matches!(peer.next().await, Some(Ok(Message::Close(_)))));
        Ok(())
    }

    #[derive(Clone, Copy)]
    enum HexCase {
        Lower,
        Upper,
    }

    #[derive(Clone, Copy)]
    enum FastPathMode {
        Required,
        AllowFallback,
    }

    fn hex_prefixed(bytes: &[u8], case: HexCase) -> String {
        let mut s = String::with_capacity(2usize.saturating_add(bytes.len().saturating_mul(2)));
        s.push_str("0x");
        match case {
            HexCase::Upper => s.push_str(&alloy_primitives::hex::encode_upper(bytes)),
            HexCase::Lower => s.push_str(&alloy_primitives::hex::encode(bytes)),
        }
        s
    }

    fn procedural_bytes(seed: usize, len: usize) -> Bytes {
        let mut out = Vec::with_capacity(len);
        for i in 0..len {
            let v = u8::try_from(
                i.wrapping_mul(37)
                    .wrapping_add(seed.wrapping_mul(17))
                    .wrapping_add(seed >> 3)
                    & 0xFF,
            )
            .unwrap_or(0);
            out.push(v);
        }
        Bytes::from(out)
    }

    fn assert_parse_parity(raw: &[u8], mode: FastPathMode) -> Result<(), String> {
        let fast = try_parse_flashblock_fast(raw);
        if matches!(mode, FastPathMode::Required) && fast.is_none() {
            let preview = String::from_utf8_lossy(raw);
            return Err(format!(
                "expected fast-path hit, got fallback on: {preview}"
            ));
        }
        let ours = parse_flashblock_json(raw);
        let reference: Result<FlashblocksPayloadV1, _> = serde_json::from_slice(raw);
        match (ours, reference) {
            (Ok(a), Ok(b)) => {
                if a != b {
                    return Err(format!("parsed payload mismatch:\nours={a:?}\nref={b:?}"));
                }
                Ok(())
            }
            (Err(_), Err(_)) => Ok(()),
            (Ok(a), Err(e)) => Err(format!(
                "fast path accepted invalid JSON (serde err: {e}): {a:?}"
            )),
            (Err(e), Ok(b)) => Err(format!(
                "fast path rejected valid JSON (our err: {e}): {b:?}"
            )),
        }
    }

    #[test]
    fn fast_path_matches_serde_across_canonical_index0_and_followups() -> Result<(), String> {
        let parent = B256::repeat_byte(0x41);
        let beacon = B256::repeat_byte(0x9b);
        let wroot = B256::repeat_byte(0x33);
        let bloom = procedural_bytes(5, 256);
        let txs = vec![
            procedural_bytes(1, 0),
            procedural_bytes(2, 1),
            procedural_bytes(3, 31),
            procedural_bytes(4, 32),
            procedural_bytes(5, 63),
            procedural_bytes(6, 64),
            procedural_bytes(7, 65),
            procedural_bytes(8, 257),
            procedural_bytes(9, 513),
        ];

        // 1. Canonical index 0 with full base, 256B logs_bloom, 8-byte payload_id, hex u64s, mixed-case hex
        let json_idx0 = format!(
            r#"{{"payload_id":"0x0102030405060708","index":0,"base":{{"parent_hash":"{p}","fee_recipient":"{f}","block_number":"0x7c187c0","gas_limit":"0x3938700","timestamp":1794123456,"extra_data":"0xdeadbeef","base_fee_per_gas":"0x12d687","prev_randao":"{r}","parent_beacon_block_root":"{b}"}},"diff":{{"state_root":"{z}","receipts_root":"{r}","logs_bloom":"{bl}","gas_used":"0xbc614e","block_hash":"{z}","transactions":[{tx_list}],"withdrawals_root":"{w}"}},"timestamp_ms":1794123456000}}"#,
            p = hex_prefixed(parent.as_slice(), HexCase::Lower),
            f = hex_prefixed(Address::repeat_byte(0xab).as_slice(), HexCase::Upper),
            r = hex_prefixed(B256::repeat_byte(0x7c).as_slice(), HexCase::Lower),
            b = hex_prefixed(beacon.as_slice(), HexCase::Upper),
            z = hex_prefixed(B256::ZERO.as_slice(), HexCase::Lower),
            bl = hex_prefixed(bloom.as_ref(), HexCase::Lower),
            w = hex_prefixed(wroot.as_slice(), HexCase::Lower),
            tx_list = txs
                .iter()
                .enumerate()
                .map(|(i, tx)| {
                    let case = if i % 2 == 1 {
                        HexCase::Upper
                    } else {
                        HexCase::Lower
                    };
                    format!("\"{}\"", hex_prefixed(tx.as_ref(), case))
                })
                .collect::<Vec<_>>()
                .join(","),
        );
        assert_parse_parity(json_idx0.as_bytes(), FastPathMode::Required)?;

        // 2. Follow-up with base=null, empty diff={}, whitespace/newlines, decimal strings, 0x0 U256, wide 256-bit U256
        let json_followup = format!(
            " \n\t {{ \"diff\" : {{}} , \"timestamp_ms\" : null , \"index\" : 9 , \"base\" : null , \"payload_id\" : \"0X{:064x}\" }} \r\n ",
            U256::from(0x0102_0304_0506_0708u64)
        );
        assert_parse_parity(json_followup.as_bytes(), FastPathMode::Required)?;

        // 3. Full 64-hex-char U256::MAX, leading-zero 64-char U256, 17-hex-char U256 boundary,
        //    mixed-case fee_recipient, 1-byte unprefixed payload_id, non-256-byte logs_bloom
        let leading_zero_64 = format!("0x{:064x}", 1u64);
        for fee_hex in [
            "0x0".to_owned(),
            "0x00".to_owned(),
            "0x10000000000000000".to_owned(),
            leading_zero_64,
            format!("{:#x}", U256::MAX),
        ] {
            let mixed_addr = format!("0x{}", "aBcDeF0123".repeat(4));
            let json_u256 = format!(
                r#"{{"payload_id":"ff","index":0,"base":{{"parent_hash":"{p}","fee_recipient":"{mixed_addr}","block_number":"130123456","gas_limit":0,"timestamp":"0X6af48980","base_fee_per_gas":"{fee_hex}","parent_beacon_block_root":null}},"diff":{{"logs_bloom":"0x0102","gas_used":0,"transactions":[],"withdrawals_root":null}}}}"#,
                p = hex_prefixed(parent.as_slice(), HexCase::Lower),
            );
            assert_parse_parity(json_u256.as_bytes(), FastPathMode::Required)?;
        }

        // 4. Truncated prefixes of a valid frame must ALL match serde_json error parity
        for cut in 0..json_idx0.len() {
            if let Some(prefix) = json_idx0.as_bytes().get(..cut) {
                assert_parse_parity(prefix, FastPathMode::AllowFallback)?;
            }
        }
        Ok(())
    }

    #[test]
    fn fallback_and_adversarial_malformed_inputs_match_serde_1_to_1() -> Result<(), String> {
        let p = hex_prefixed(B256::repeat_byte(0x11).as_slice(), HexCase::Lower);
        let valid_fallbacks = [
            // Extra unknown metadata object with escaped quotes
            r#"{"payload_id":"0x0102030405060708","index":1,"diff":{},"metadata":{"note":"escaped \"quote\" \\ slash","n":[1,2,3]}}"#.to_owned(),
            // Leading-zero >16-char hex u64 accepted by u64::from_str_radix
            format!(
                r#"{{"payload_id":"0x0102030405060708","index":0,"base":{{"parent_hash":"{p}","block_number":"0x0000000000000000001","timestamp":"0x1"}},"diff":{{}}}}"#
            ),
            // Decimal string U256 and empty-hex "0x" U256 (both accepted by ruint/serde fallback)
            format!(
                r#"{{"payload_id":"0x0102030405060708","index":0,"base":{{"parent_hash":"{p}","block_number":1,"timestamp":2,"base_fee_per_gas":"1000000"}},"diff":{{}}}}"#
            ),
            format!(
                r#"{{"payload_id":"0x0102030405060708","index":0,"base":{{"parent_hash":"{p}","block_number":1,"timestamp":2,"base_fee_per_gas":"0x"}},"diff":{{}}}}"#
            ),
            // 65-hex-char leading-zero U256 (handled by serde fallback)
            format!(
                r#"{{"payload_id":"0x0102030405060708","index":0,"base":{{"parent_hash":"{p}","block_number":1,"timestamp":2,"base_fee_per_gas":"0x{:065x}"}},"diff":{{}}}}"#,
                1u64
            ),
        ];
        for raw in &valid_fallbacks {
            assert_parse_parity(raw.as_bytes(), FastPathMode::AllowFallback)?;
            parse_flashblock_json(raw.as_bytes())
                .map_err(|e| format!("expected valid fallback to succeed: {e}"))?;
        }

        let malformed = [
            // Duplicate keys at top, base, and diff levels
            r#"{"payload_id":"0x01","payload_id":"0x02","index":0,"diff":{}}"#.to_owned(),
            format!(
                r#"{{"payload_id":"0x01","index":0,"base":{{"parent_hash":"{p}","block_number":1,"block_number":2,"timestamp":1}},"diff":{{}}}}"#
            ),
            r#"{"payload_id":"0x01","index":1,"diff":{"gas_used":1,"gas_used":2}}"#.to_owned(),
            // Missing required fields
            r#"{"payload_id":"0x01","index":0}"#.to_owned(),
            r#"{"payload_id":"0x01","index":0,"base":{},"diff":{}}"#.to_owned(),
            format!(
                r#"{{"payload_id":"0x01","index":0,"base":{{"parent_hash":"{p}","block_number":1}},"diff":{{}}}}"#
            ),
            // Trailing commas & trailing garbage
            r#"{"payload_id":"0x01","index":0,"diff":{},}"#.to_owned(),
            r#"{"payload_id":"0x01","index":0,"diff":{"transactions":["0x01",]}} "#.to_owned(),
            r#"{"payload_id":"0x01","index":0,"diff":{}} extra"#.to_owned(),
            // Null on non-Option fields
            r#"{"payload_id":"0x01","index":0,"diff":{"gas_used":null}}"#.to_owned(),
            r#"{"payload_id":"0x01","index":0,"diff":{"transactions":null}}"#.to_owned(),
            // Double 0x prefix, odd hex, empty payload_id, >32B payload_id
            r#"{"payload_id":"0x0x1234","index":0,"diff":{}}"#.to_owned(),
            r#"{"payload_id":"0x","index":0,"diff":{}}"#.to_owned(),
            r#"{"payload_id":"0x123","index":0,"diff":{}}"#.to_owned(),
            format!(
                r#"{{"payload_id":"{}","index":0,"diff":{{}}}}"#,
                hex_prefixed(&[0xaa; 33], HexCase::Lower)
            ),
            r#"{"payload_id":"0x01","index":0,"diff":{"transactions":["0x0x12"]}}"#.to_owned(),
            r#"{"payload_id":"0x01","index":0,"diff":{"transactions":["0x123"]}}"#.to_owned(),
            r#"{"payload_id":"0x01","index":0,"diff":{"transactions":["0x12zz"]}}"#.to_owned(),
            // Bad JSON numbers: negative, leading zero, float, exponent, u32 overflow
            r#"{"payload_id":"0x01","index":-1,"diff":{}}"#.to_owned(),
            r#"{"payload_id":"0x01","index":01,"diff":{}}"#.to_owned(),
            r#"{"payload_id":"0x01","index":1.0,"diff":{}}"#.to_owned(),
            r#"{"payload_id":"0x01","index":1e2,"diff":{}}"#.to_owned(),
            r#"{"payload_id":"0x01","index":4294967296,"diff":{}}"#.to_owned(),
            format!(
                r#"{{"payload_id":"0x01","index":0,"base":{{"parent_hash":"{p}","block_number":1,"timestamp":1,"base_fee_per_gas":"0xzz"}},"diff":{{}}}}"#
            ),
            format!(
                r#"{{"payload_id":"0x01","index":0,"base":{{"parent_hash":"{p}","block_number":1,"timestamp":1,"base_fee_per_gas":"0x1{:064x}"}},"diff":{{}}}}"#,
                0u64
            ),
            // Escaped quote inside tx hex string
            r#"{"payload_id":"0x01","index":0,"diff":{"transactions":["0x12\"34"]}}"#.to_owned(),
        ];
        for raw in &malformed {
            assert_parse_parity(raw.as_bytes(), FastPathMode::AllowFallback)?;
            if parse_flashblock_json(raw.as_bytes()).is_ok() {
                return Err(format!("malformed frame must fail: {raw}"));
            }
        }
        Ok(())
    }

    fn next_lcg(seed: &mut u64) -> u64 {
        *seed = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        *seed
    }

    fn build_fuzz_diff_json(case: usize, seed: &mut u64) -> String {
        let tx_count = usize::try_from(next_lcg(seed) % 24).unwrap_or(0);
        let mut txs_json = String::from("[");
        for t in 0..tx_count {
            if t > 0 {
                txs_json.push(',');
            }
            let tlen = usize::try_from(next_lcg(seed) % 180).unwrap_or(0);
            let tb = procedural_bytes(case.wrapping_mul(31).wrapping_add(t), tlen);
            let case_mode = if (next_lcg(seed) & 1) == 1 {
                HexCase::Upper
            } else {
                HexCase::Lower
            };
            txs_json.push('"');
            txs_json.push_str(&hex_prefixed(tb.as_ref(), case_mode));
            txs_json.push('"');
        }
        txs_json.push(']');

        let bloom_len = match next_lcg(seed) % 3 {
            0 => 256,
            1 => 0,
            _ => 16,
        };
        let bloom_case = if (next_lcg(seed) & 1) == 1 {
            HexCase::Upper
        } else {
            HexCase::Lower
        };
        let bloom_hex = hex_prefixed(
            procedural_bytes(case.wrapping_mul(7), bloom_len).as_ref(),
            bloom_case,
        );
        let gas_used_val = next_lcg(seed) % 30_000_000;
        let gas_used_json = match next_lcg(seed) % 3 {
            0 => format!("{gas_used_val}"),
            1 => format!("\"0x{gas_used_val:x}\""),
            _ => format!("\"{gas_used_val}\""),
        };
        let wroot_json = if (next_lcg(seed) & 1) == 0 {
            format!(
                "\"{}\"",
                hex_prefixed(procedural_bytes(case + 3, 32).as_ref(), HexCase::Lower)
            )
        } else {
            "null".to_owned()
        };
        format!(
            r#"{{"state_root":"{}","receipts_root":"{}","logs_bloom":"{bloom_hex}","gas_used":{gas_used_json},"block_hash":"{}","transactions":{txs_json},"withdrawals_root":{wroot_json}}}"#,
            hex_prefixed(B256::ZERO.as_slice(), HexCase::Lower),
            hex_prefixed(procedural_bytes(case + 1, 32).as_ref(), HexCase::Lower),
            hex_prefixed(B256::ZERO.as_slice(), HexCase::Lower),
        )
    }

    fn build_fuzz_base_json(case: usize, seed: &mut u64) -> String {
        if (next_lcg(seed) & 1) != 0 {
            return "null".to_owned();
        }
        let bn = next_lcg(seed) % 200_000_000;
        let ts = 1_700_000_000u64.saturating_add(next_lcg(seed) % 100_000_000);
        let fee_u256 = U256::from_limbs([
            next_lcg(seed),
            if case.is_multiple_of(5) {
                next_lcg(seed)
            } else {
                0
            },
            if case.is_multiple_of(11) {
                next_lcg(seed)
            } else {
                0
            },
            if case.is_multiple_of(17) {
                next_lcg(seed)
            } else {
                0
            },
        ]);
        let beacon = if (next_lcg(seed) & 1) == 0 {
            format!(
                "\"{}\"",
                hex_prefixed(procedural_bytes(case + 9, 32).as_ref(), HexCase::Lower)
            )
        } else {
            "null".to_owned()
        };
        format!(
            r#"{{"parent_hash":"{}","fee_recipient":"{}","block_number":"0x{bn:x}","gas_limit":{},"timestamp":"{ts}","extra_data":"{}","base_fee_per_gas":"{fee_u256:#x}","prev_randao":"{}","parent_beacon_block_root":{beacon}}}"#,
            hex_prefixed(procedural_bytes(case + 2, 32).as_ref(), HexCase::Lower),
            hex_prefixed(procedural_bytes(case + 4, 20).as_ref(), HexCase::Lower),
            next_lcg(seed) % 60_000_000,
            hex_prefixed(
                procedural_bytes(case + 5, usize::try_from(next_lcg(seed) % 32).unwrap_or(0))
                    .as_ref(),
                HexCase::Lower
            ),
            hex_prefixed(procedural_bytes(case + 6, 32).as_ref(), HexCase::Lower),
        )
    }

    #[test]
    fn randomized_differential_fuzz_500_frames_matches_serde_bit_exact() -> Result<(), String> {
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        for case in 0..500usize {
            let idx = u32::try_from(next_lcg(&mut seed) % 10).unwrap_or(0);
            let pid_len = usize::try_from((next_lcg(&mut seed) % 32) + 1).unwrap_or(8);
            let pid_bytes = procedural_bytes(case.wrapping_mul(13), pid_len);
            let pid_str = match next_lcg(&mut seed) % 3 {
                0 => hex_prefixed(pid_bytes.as_ref(), HexCase::Lower),
                1 => format!(
                    "0X{}",
                    alloy_primitives::hex::encode_upper(pid_bytes.as_ref())
                ),
                _ => alloy_primitives::hex::encode(pid_bytes.as_ref()),
            };
            let diff_json = build_fuzz_diff_json(case, &mut seed);
            let base_field = build_fuzz_base_json(case, &mut seed);
            let ts_ms = if (next_lcg(&mut seed) & 1) == 0 {
                format!(
                    "{}",
                    1_794_000_000_000u64.saturating_add(u64::from(idx) * 200)
                )
            } else {
                "null".to_owned()
            };
            let frame = match case % 3 {
                0 => format!(
                    r#"{{"payload_id":"{pid_str}","index":{idx},"base":{base_field},"diff":{diff_json},"timestamp_ms":{ts_ms}}}"#
                ),
                1 => format!(
                    r#"{{"diff":{diff_json},"timestamp_ms":{ts_ms},"payload_id":"{pid_str}","index":{idx},"base":{base_field}}}"#
                ),
                _ => format!(
                    r#"{{"index":{idx},"payload_id":"{pid_str}","diff":{diff_json},"base":{base_field}}}"#
                ),
            };
            assert_parse_parity(frame.as_bytes(), FastPathMode::Required)?;
        }
        Ok(())
    }
}
