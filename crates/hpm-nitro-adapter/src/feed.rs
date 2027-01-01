//! Self-hosted Arbitrum One Nitro sequencer `WebSocket` feed client (`ws://127.0.0.1:9642`).
//!
//! Streams live speculative sequencer updates as [`hpm_exex_core::ChainFeedEvent::PreconfDelta`]
//! and reconciled canonical commits/reorgs with bounded backpressure and exponential-backoff
//! `E9004` sequence-gap recovery (`ADR-001`, `ADR-030`, `SPEC-14 §2.3`).

use core::fmt;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use alloy_primitives::{Address, B256, Keccak256};
use futures_util::{SinkExt as _, StreamExt as _};
use hpm_domain::Chain;
use hpm_exex_core::{ChainFeedEvent, MAX_PRECONF_SUBBLOCK_COUNT};
use tokio::sync::{mpsc, watch};
use tokio::time;
use tokio_tungstenite::connect_async_with_config;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
use tokio_tungstenite::tungstenite::http::header::{AUTHORIZATION, HeaderName, HeaderValue};
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use url::Url;

use crate::decode::{
    ARBITRUM_PGA_ROUND_INTERVAL_MS, DEFAULT_MAX_DECOMPRESSED_L2_MSG_BYTES,
    DEFAULT_MAX_L2_BATCH_DEPTH, DEFAULT_MAX_L2_BATCH_ITEMS, DecodedFeedMessage, NitroDecoderConfig,
    NitroFrameDecoder, NitroSignatureVerifier, SignatureHashMode,
};
use crate::error::NitroAdapterError;
use crate::reconcile::{
    NitroCanonicalReconciler, NitroEndpointPolicy, ReconciliationSummary, redact_url_for_debug,
    validate_local_nitro_ws_url,
};

/// Default self-hosted Arbitrum Nitro sequencer feed relay WebSocket URL (`ADR-001`).
pub const DEFAULT_NITRO_FEED_URL: &str = "ws://127.0.0.1:9642";

/// Default bounded [`ChainFeedEvent`] output channel capacity.
pub const DEFAULT_FEED_EVENT_CAPACITY: usize = 1_024;

/// Default maximum permitted incoming WebSocket message / frame size (16 MiB).
pub const DEFAULT_MAX_WS_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Default WebSocket TCP/upgrade connect timeout.
pub const DEFAULT_FEED_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Default WebSocket read idle timeout before triggering an `E9004` disconnect/reconnect cycle.
pub const DEFAULT_FEED_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Default initial exponential-backoff delay after an `E9004` gap or disconnect (`100 ms`).
pub const DEFAULT_RECONNECT_INITIAL_BACKOFF: Duration = Duration::from_millis(100);

/// Default maximum exponential-backoff delay (`5_000 ms`).
pub const DEFAULT_RECONNECT_MAX_BACKOFF: Duration = Duration::from_secs(5);

/// Arbitrum Nitro Feed v2 upgrade handshake header naming the target chain ID.
pub const NITRO_HEADER_CHAIN_ID: &str = "arbitrum-chain-id";

/// Arbitrum Nitro Feed v2 upgrade handshake header naming the feed client protocol version (`2`).
pub const NITRO_HEADER_FEED_CLIENT_VERSION: &str = "arbitrum-feed-client-version";

/// Domain-separation prefix for deterministic Nitro Layer-1 `PreconfDelta` `payload_id` hashes.
const NITRO_PRECONF_PAYLOAD_DOMAIN: &[u8] = b"hpm.nitro.preconf.v1";

/// Active local Arbitrum Nitro feed relay stream kind.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed two-source Arbitrum Nitro relay topology (standard relay vs local Fast Feed)"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum NitroFeedSourceKind {
    /// Local Nitro standard sequencer feed relay (`ws://127.0.0.1:9642`).
    #[default]
    StandardRelay,
    /// Optional authenticated local Nitro Fast Feed relay.
    FastFeed,
}

/// Reason why Layer-1 Nitro preconfirmation emission is suspended awaiting Layer-0 canonical
/// catch-up (`D2-18`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed two-cause preconfirmation desynchronization taxonomy"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CanonicalSyncReason {
    /// Sequencer feed encountered an `E9004` sequence gap (`observed > expected`) and must not
    /// re-anchor or emit speculative deltas over an obsolete canonical parent.
    SequenceGap {
        /// Next expected sequence number before the gap.
        expected_sequence: u64,
        /// Observed sequence number that opened the gap.
        observed_sequence: u64,
    },
    /// Per-block Layer-1 preconfirmation window reached [`MAX_PRECONF_SUBBLOCK_COUNT`] while
    /// canonical Layer-0 block delivery lagged behind.
    PreconfWindowRollover {
        /// Canonical parent block hash that became obsolete on rollover.
        stale_parent_hash: B256,
        /// First sequencer sequence number that exceeded the subblock window.
        rollover_sequence: u64,
    },
}

/// Synchronization state between Layer-1 speculative Nitro preconfirmations and Layer-0 canonical
/// block reconciliation (`D2-18`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed two-state preconfirmation synchronization machine"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum NitroPreconfSyncState {
    /// Layer-1 preconfirmations are anchored to the current `canonical_parent_hash` and may be
    /// emitted downstream.
    #[default]
    Synced,
    /// Layer-1 preconfirmation emission is suspended until canonical state advances past
    /// `stale_parent_hash`.
    AwaitingCanonicalSync {
        /// Cause of the desynchronization.
        reason: CanonicalSyncReason,
        /// Obsolete Layer-0 parent hash at the time desynchronization occurred.
        stale_parent_hash: B256,
    },
}

/// Configuration for [`NitroFeedClient`].
///
/// Redacts embedded credentials and `fast_feed_auth_header` in [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq)]
pub struct NitroFeedConfig {
    /// Self-hosted standard Nitro sequencer feed relay URL (default `ws://127.0.0.1:9642`).
    pub relay_url: Url,
    /// Optional self-hosted local Fast Feed relay URL (preferred when configured).
    pub fast_feed_url: Option<Url>,
    /// Optional HTTP `Authorization` header value sent to the local Fast Feed relay (redacted in
    /// `Debug`).
    pub fast_feed_auth_header: Option<String>,
    /// `ADR-001` endpoint allowlist policy enforced on all WebSocket URLs.
    pub endpoint_policy: NitroEndpointPolicy,
    /// Target chain (must be [`Chain::ArbitrumOne`]).
    pub chain: Chain,
    /// Optional expected sequencer ECDSA signer address (fail-closed `E9006` when configured).
    pub expected_sequencer_signer: Option<Address>,
    /// Digest convention used for ECDSA sequencer signature verification.
    pub signature_hash_mode: SignatureHashMode,
    /// Bounded output channel capacity (`tokio::sync::mpsc`).
    pub event_channel_capacity: usize,
    /// Hard upper bound on incoming WebSocket message size in bytes.
    pub max_ws_frame_bytes: usize,
    /// Hard upper bound on decompressed Brotli `l2Msg` size in bytes.
    pub max_decompressed_bytes: usize,
    /// Maximum recursive depth for nested `L2MessageKind::Batch` / `BrotliCompressed` frames.
    pub max_batch_depth: usize,
    /// Maximum decoded transactions per sequencer feed message.
    pub max_batch_items: usize,
    /// Optional starting sequence number anchor.
    pub initial_sequence_number: Option<u64>,
    /// WebSocket connect & upgrade handshake timeout.
    pub connect_timeout: Duration,
    /// WebSocket frame read idle timeout.
    pub read_timeout: Duration,
    /// Initial exponential backoff delay on `E9004` gap or disconnect.
    pub reconnect_backoff_initial: Duration,
    /// Ceiling for exponential backoff delay.
    pub reconnect_backoff_max: Duration,
    /// Optional cap on consecutive reconnect attempts (`None` = unlimited in daemon mode).
    pub max_reconnect_attempts: Option<u32>,
}

impl fmt::Debug for NitroFeedConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NitroFeedConfig")
            .field("relay_url", &redact_url_for_debug(&self.relay_url))
            .field(
                "fast_feed_url",
                &self.fast_feed_url.as_ref().map(redact_url_for_debug),
            )
            .field(
                "fast_feed_auth_header",
                &self.fast_feed_auth_header.as_ref().map(|_| "<redacted>"),
            )
            .field("endpoint_policy", &self.endpoint_policy)
            .field("chain", &self.chain)
            .field("expected_sequencer_signer", &self.expected_sequencer_signer)
            .field("signature_hash_mode", &self.signature_hash_mode)
            .field("event_channel_capacity", &self.event_channel_capacity)
            .field("max_ws_frame_bytes", &self.max_ws_frame_bytes)
            .field("max_decompressed_bytes", &self.max_decompressed_bytes)
            .field("max_batch_depth", &self.max_batch_depth)
            .field("max_batch_items", &self.max_batch_items)
            .field("initial_sequence_number", &self.initial_sequence_number)
            .field("connect_timeout", &self.connect_timeout)
            .field("read_timeout", &self.read_timeout)
            .field("reconnect_backoff_initial", &self.reconnect_backoff_initial)
            .field("reconnect_backoff_max", &self.reconnect_backoff_max)
            .field("max_reconnect_attempts", &self.max_reconnect_attempts)
            .finish()
    }
}

impl NitroFeedConfig {
    /// Constructs a strict local loopback [`NitroFeedConfig`] targeting `relay_url`.
    ///
    /// # Errors
    ///
    /// Returns [`NitroAdapterError::DisallowedEndpoint`] (`E9004`) if `relay_url` fails parsing or
    /// violates [`NitroEndpointPolicy::LoopbackOrClusterInternal`].
    pub fn local(relay_url: &str) -> Result<Self, NitroAdapterError> {
        let parsed =
            Url::parse(relay_url).map_err(|err| NitroAdapterError::DisallowedEndpoint {
                endpoint: relay_url.to_owned(),
                reason: format!("invalid Nitro feed WebSocket URL: {err}"),
            })?;
        let policy = NitroEndpointPolicy::LoopbackOrClusterInternal;
        validate_local_nitro_ws_url(&parsed, &policy)?;
        Ok(Self {
            relay_url: parsed,
            fast_feed_url: None,
            fast_feed_auth_header: None,
            endpoint_policy: policy,
            chain: Chain::ArbitrumOne,
            expected_sequencer_signer: None,
            signature_hash_mode: SignatureHashMode::NitroFeedV2,
            event_channel_capacity: DEFAULT_FEED_EVENT_CAPACITY,
            max_ws_frame_bytes: DEFAULT_MAX_WS_FRAME_BYTES,
            max_decompressed_bytes: DEFAULT_MAX_DECOMPRESSED_L2_MSG_BYTES,
            max_batch_depth: DEFAULT_MAX_L2_BATCH_DEPTH,
            max_batch_items: DEFAULT_MAX_L2_BATCH_ITEMS,
            initial_sequence_number: None,
            connect_timeout: DEFAULT_FEED_CONNECT_TIMEOUT,
            read_timeout: DEFAULT_FEED_READ_TIMEOUT,
            reconnect_backoff_initial: DEFAULT_RECONNECT_INITIAL_BACKOFF,
            reconnect_backoff_max: DEFAULT_RECONNECT_MAX_BACKOFF,
            max_reconnect_attempts: None,
        })
    }

    /// Validates all endpoints, chain binding, and timeouts fail-closed.
    ///
    /// # Errors
    ///
    /// Returns [`NitroAdapterError::DisallowedEndpoint`] or [`NitroAdapterError::FeedTransport`]
    /// (`E9004`) on any invalid configuration.
    pub fn validate(&self) -> Result<(), NitroAdapterError> {
        if self.chain != Chain::ArbitrumOne {
            return Err(NitroAdapterError::FeedTransport(format!(
                "hpm-nitro-adapter supports Chain::ArbitrumOne only, got {}",
                self.chain
            )));
        }
        validate_local_nitro_ws_url(&self.relay_url, &self.endpoint_policy)?;
        if let Some(fast_url) = &self.fast_feed_url {
            validate_local_nitro_ws_url(fast_url, &self.endpoint_policy)?;
        }
        if self.event_channel_capacity == 0 {
            return Err(NitroAdapterError::FeedTransport(
                "event_channel_capacity must be non-zero".to_owned(),
            ));
        }
        if self.max_ws_frame_bytes == 0 {
            return Err(NitroAdapterError::FeedTransport(
                "max_ws_frame_bytes must be non-zero".to_owned(),
            ));
        }
        if self.connect_timeout.is_zero() || self.read_timeout.is_zero() {
            return Err(NitroAdapterError::FeedTransport(
                "connect_timeout and read_timeout must be non-zero".to_owned(),
            ));
        }
        Ok(())
    }

    /// Returns the active WebSocket endpoint and its [`NitroFeedSourceKind`], preferring the local
    /// Fast Feed when configured.
    #[must_use]
    pub const fn active_endpoint(&self) -> (&Url, NitroFeedSourceKind) {
        if let Some(fast) = &self.fast_feed_url {
            (fast, NitroFeedSourceKind::FastFeed)
        } else {
            (&self.relay_url, NitroFeedSourceKind::StandardRelay)
        }
    }
}

/// Point-in-time snapshot of [`NitroFeedClient`] telemetry counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NitroFeedTelemetrySnapshot {
    /// Total WebSocket text/binary frames received from the local Nitro relay.
    pub frames_received: u64,
    /// Total individual `BroadcastFeedMessage` items successfully validated and decoded.
    pub messages_decoded: u64,
    /// Total `ChainFeedEvent::PreconfDelta` events emitted downstream.
    pub preconf_events_emitted: u64,
    /// Total `ChainFeedEvent::CanonicalCommitted` / `CanonicalReorged` events emitted downstream.
    pub canonical_events_emitted: u64,
    /// Total `E9004` sequence gaps detected.
    pub sequence_gaps_e9004: u64,
    /// Total `E9006` sequencer signature failures rejected fail-closed.
    pub signature_rejections_e9006: u64,
    /// Total reconnect cycles initiated after `E9004` disconnects or sequence gaps.
    pub reconnect_count: u64,
    /// Total decoded feed messages carrying delayed L1-to-L2 inbox or `ArbOS` activity.
    pub delayed_inbox_messages: u64,
}

#[derive(Debug, Default)]
struct NitroFeedTelemetryInner {
    frames_received: AtomicU64,
    messages_decoded: AtomicU64,
    preconf_events_emitted: AtomicU64,
    canonical_events_emitted: AtomicU64,
    sequence_gaps_e9004: AtomicU64,
    signature_rejections_e9006: AtomicU64,
    reconnect_count: AtomicU64,
    delayed_inbox_messages: AtomicU64,
    preconf_events_suppressed: AtomicU64,
    awaiting_canonical_sync: AtomicBool,
}

/// Lock-free `Arc`-shared telemetry handle for [`NitroFeedClient`].
#[derive(Debug, Default)]
pub struct NitroFeedTelemetry {
    inner: Arc<NitroFeedTelemetryInner>,
}

impl NitroFeedTelemetry {
    /// Cheap `O(1)` shared handle (`Arc::clone`).
    #[must_use]
    pub fn share(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }

    /// Reads a consistent point-in-time [`NitroFeedTelemetrySnapshot`].
    #[must_use]
    pub fn snapshot(&self) -> NitroFeedTelemetrySnapshot {
        NitroFeedTelemetrySnapshot {
            frames_received: self.inner.frames_received.load(Ordering::Relaxed),
            messages_decoded: self.inner.messages_decoded.load(Ordering::Relaxed),
            preconf_events_emitted: self.inner.preconf_events_emitted.load(Ordering::Relaxed),
            canonical_events_emitted: self.inner.canonical_events_emitted.load(Ordering::Relaxed),
            sequence_gaps_e9004: self.inner.sequence_gaps_e9004.load(Ordering::Relaxed),
            signature_rejections_e9006: self
                .inner
                .signature_rejections_e9006
                .load(Ordering::Relaxed),
            reconnect_count: self.inner.reconnect_count.load(Ordering::Relaxed),
            delayed_inbox_messages: self.inner.delayed_inbox_messages.load(Ordering::Relaxed),
        }
    }

    /// Returns whether Layer-1 preconfirmation emission is currently suspended awaiting canonical
    /// Layer-0 catch-up (`D2-18`).
    #[must_use]
    pub fn awaiting_canonical_sync(&self) -> bool {
        self.inner.awaiting_canonical_sync.load(Ordering::Relaxed)
    }

    /// Returns the total number of Layer-1 preconfirmation messages suppressed while awaiting
    /// canonical Layer-0 catch-up (`D2-18`).
    #[must_use]
    pub fn preconf_events_suppressed(&self) -> u64 {
        self.inner.preconf_events_suppressed.load(Ordering::Relaxed)
    }
}

/// Self-hosted Arbitrum One Nitro sequencer `WebSocket` feed client and canonical event driver.
#[derive(Debug)]
pub struct NitroFeedClient {
    config: NitroFeedConfig,
    decoder: NitroFrameDecoder,
    reconciler: Option<NitroCanonicalReconciler>,
    telemetry: NitroFeedTelemetry,
    canonical_parent_hash: B256,
    active_preconf_payload_id: Option<B256>,
    next_preconf_index: u32,
    preconf_sync_state: NitroPreconfSyncState,
    canonical_parent_watch: Option<watch::Receiver<B256>>,
}

impl NitroFeedClient {
    /// Creates a new validated [`NitroFeedClient`].
    ///
    /// # Errors
    ///
    /// Returns [`NitroAdapterError::DisallowedEndpoint`] or [`NitroAdapterError::FeedTransport`]
    /// (`E9004`) if `config` violates local endpoint or timeout policies.
    pub fn new(config: NitroFeedConfig) -> Result<Self, NitroAdapterError> {
        config.validate()?;
        let signature_verifier = config
            .expected_sequencer_signer
            .map(|signer| NitroSignatureVerifier::with_mode(signer, config.signature_hash_mode));
        let decoder = NitroFrameDecoder::new(NitroDecoderConfig {
            chain_id: config.chain.chain_id().0,
            signature_verifier,
            max_decompressed_bytes: config.max_decompressed_bytes,
            max_batch_depth: config.max_batch_depth,
            max_batch_items: config.max_batch_items,
            initial_sequence_number: config.initial_sequence_number,
        });
        Ok(Self {
            config,
            decoder,
            reconciler: None,
            telemetry: NitroFeedTelemetry::default(),
            canonical_parent_hash: B256::ZERO,
            active_preconf_payload_id: None,
            next_preconf_index: 0,
            preconf_sync_state: NitroPreconfSyncState::Synced,
            canonical_parent_watch: None,
        })
    }

    /// Attaches a local [`NitroCanonicalReconciler`] for emitting `CanonicalCommitted` /
    /// `CanonicalReorged` events alongside live `PreconfDelta` updates.
    #[must_use]
    pub fn with_reconciler(mut self, reconciler: NitroCanonicalReconciler) -> Self {
        if let Some(tip) = reconciler.tip() {
            self.canonical_parent_hash = tip.hash;
        }
        self.reconciler = Some(reconciler);
        self
    }

    /// Attaches a canonical parent block-hash watch channel so live WebSocket loops
    /// (`run_once` / `run_with_reconnect`) observe Layer-0 canonical catch-up asynchronously
    /// before re-anchoring Layer-1 preconfirmations (`D2-18`).
    #[must_use]
    pub fn with_canonical_parent_watch(
        mut self,
        canonical_parent_rx: watch::Receiver<B256>,
    ) -> Self {
        let initial_hash = *canonical_parent_rx.borrow();
        if initial_hash != B256::ZERO && self.canonical_parent_hash == B256::ZERO {
            self.canonical_parent_hash = initial_hash;
        }
        self.canonical_parent_watch = Some(canonical_parent_rx);
        self
    }

    /// Creates a bounded `tokio::sync::mpsc` event channel sized from
    /// [`NitroFeedConfig::event_channel_capacity`].
    #[must_use]
    pub fn bounded_event_channel(
        &self,
    ) -> (mpsc::Sender<ChainFeedEvent>, mpsc::Receiver<ChainFeedEvent>) {
        mpsc::channel(self.config.event_channel_capacity)
    }

    /// Returns a cheap `Arc`-shared handle to live atomic telemetry counters.
    #[must_use]
    pub fn telemetry_handle(&self) -> NitroFeedTelemetry {
        self.telemetry.share()
    }

    /// Returns a point-in-time [`NitroFeedTelemetrySnapshot`].
    #[must_use]
    pub fn telemetry(&self) -> NitroFeedTelemetrySnapshot {
        self.telemetry.snapshot()
    }

    /// Borrows the underlying [`NitroFrameDecoder`].
    #[must_use]
    pub const fn decoder(&self) -> &NitroFrameDecoder {
        &self.decoder
    }

    /// Returns the current Layer-1 preconfirmation synchronization state (`D2-18`).
    #[must_use]
    pub const fn preconf_sync_state(&self) -> NitroPreconfSyncState {
        self.preconf_sync_state
    }

    /// Marks the Layer-1 preconfirmation feed as desynchronized (`AwaitingCanonicalSync`),
    /// invalidates the active Layer-1 preconfirmation cursor, and suppresses further
    /// `PreconfDelta` emission until Layer-0 canonical state advances past the stale parent
    /// (`D2-18`).
    ///
    /// Does **not** clear the decoder's sequence anchor; re-anchoring happens only once canonical
    /// catch-up advances the parent hash.
    pub fn mark_awaiting_canonical_sync(&mut self, reason: CanonicalSyncReason) {
        let stale_parent_hash = match self.preconf_sync_state {
            NitroPreconfSyncState::AwaitingCanonicalSync {
                stale_parent_hash, ..
            } => stale_parent_hash,
            NitroPreconfSyncState::Synced => self.canonical_parent_hash,
        };
        self.preconf_sync_state = NitroPreconfSyncState::AwaitingCanonicalSync {
            reason,
            stale_parent_hash,
        };
        self.active_preconf_payload_id = None;
        self.next_preconf_index = 0;
        self.telemetry
            .inner
            .awaiting_canonical_sync
            .store(true, Ordering::Relaxed);
    }

    /// Updates the canonical Layer-0 parent block hash and resets the per-block Layer-1
    /// preconfirmation subblock counter cleanly.
    ///
    /// If the client was [`NitroPreconfSyncState::AwaitingCanonicalSync`] and `parent_block_hash`
    /// advances past `stale_parent_hash`, transitions back to [`NitroPreconfSyncState::Synced`]
    /// and clears the sequence anchor so incoming post-catch-up feed frames re-anchor cleanly
    /// (`D2-18`). Passing the same `stale_parent_hash` keeps the feed suspended.
    pub fn set_canonical_parent(&mut self, parent_block_hash: B256) {
        self.canonical_parent_hash = parent_block_hash;
        self.active_preconf_payload_id = None;
        self.next_preconf_index = 0;
        if let NitroPreconfSyncState::AwaitingCanonicalSync {
            stale_parent_hash, ..
        } = self.preconf_sync_state
            && parent_block_hash != stale_parent_hash
        {
            self.preconf_sync_state = NitroPreconfSyncState::Synced;
            self.decoder.tracker_mut().clear_sequence_anchor();
            self.telemetry
                .inner
                .awaiting_canonical_sync
                .store(false, Ordering::Relaxed);
        }
    }

    /// Explicitly resumes Layer-1 preconfirmations after Layer-0 canonical state catches up to
    /// `new_parent_hash`, optionally pinning the exact `next_expected_sequence` anchor (`D2-18`).
    ///
    /// # Errors
    ///
    /// Returns [`NitroAdapterError::FeedTransport`] (`E9004`) if the client is awaiting canonical
    /// catch-up and `new_parent_hash` still equals `stale_parent_hash`.
    pub fn resume_after_canonical_catchup(
        &mut self,
        new_parent_hash: B256,
        next_expected_sequence: Option<u64>,
    ) -> Result<(), NitroAdapterError> {
        if let NitroPreconfSyncState::AwaitingCanonicalSync {
            stale_parent_hash, ..
        } = self.preconf_sync_state
            && new_parent_hash == stale_parent_hash
        {
            return Err(NitroAdapterError::FeedTransport(format!(
                "refusing to resume Nitro preconfirmations on stale canonical parent {stale_parent_hash:#x}"
            )));
        }
        self.canonical_parent_hash = new_parent_hash;
        self.active_preconf_payload_id = None;
        self.next_preconf_index = 0;
        self.preconf_sync_state = NitroPreconfSyncState::Synced;
        self.telemetry
            .inner
            .awaiting_canonical_sync
            .store(false, Ordering::Relaxed);
        if let Some(next_seq) = next_expected_sequence {
            self.decoder
                .tracker_mut()
                .resync_expected_sequence(next_seq);
        } else {
            self.decoder.tracker_mut().clear_sequence_anchor();
        }
        Ok(())
    }

    /// Returns the active Layer-0 canonical parent block hash attached to emitted `PreconfDelta`
    /// frames.
    #[must_use]
    pub const fn canonical_parent_hash(&self) -> B256 {
        self.canonical_parent_hash
    }

    fn poll_canonical_parent_watch(&mut self) -> bool {
        let latest = self
            .canonical_parent_watch
            .as_mut()
            .map(|rx| *rx.borrow_and_update());
        if let Some(new_hash) = latest
            && new_hash != self.canonical_parent_hash
        {
            self.set_canonical_parent(new_hash);
            return true;
        }
        false
    }

    /// Sans-IO decoder entrypoint: validates one raw Broadcast Feed v2 JSON WebSocket frame and
    /// converts all decoded signed EIP-2718 payloads into contiguous
    /// [`ChainFeedEvent::PreconfDelta`] events.
    ///
    /// # Errors
    ///
    /// Returns [`NitroAdapterError`] (`E9004`, `E9006`, or `E9007`) and updates telemetry counters
    /// on sequence gap or invalid sequencer signature.
    pub fn process_raw_ws_text(
        &mut self,
        raw_json: &str,
    ) -> Result<(Vec<ChainFeedEvent>, Vec<DecodedFeedMessage>), NitroAdapterError> {
        self.poll_canonical_parent_watch();
        self.telemetry
            .inner
            .frames_received
            .fetch_add(1, Ordering::Relaxed);

        let decoded_messages = match self.decoder.decode_json_frame_fast(raw_json) {
            Ok(msgs) => msgs,
            Err(err) => {
                self.record_decode_error_telemetry(&err);
                if let NitroAdapterError::SequenceGap { expected, observed } = err {
                    self.mark_awaiting_canonical_sync(CanonicalSyncReason::SequenceGap {
                        expected_sequence: expected,
                        observed_sequence: observed,
                    });
                }
                return Err(err);
            }
        };

        let mut events = Vec::with_capacity(decoded_messages.len());
        for msg in &decoded_messages {
            self.telemetry
                .inner
                .messages_decoded
                .fetch_add(1, Ordering::Relaxed);
            if msg.requires_canonical_reconciliation {
                self.telemetry
                    .inner
                    .delayed_inbox_messages
                    .fetch_add(1, Ordering::Relaxed);
            }
            if let Some(event) = self.build_preconf_event(msg) {
                self.telemetry
                    .inner
                    .preconf_events_emitted
                    .fetch_add(1, Ordering::Relaxed);
                events.push(event);
            }
        }
        Ok((events, decoded_messages))
    }

    /// Reconciles canonical block `block_hash` through the attached [`NitroCanonicalReconciler`],
    /// updates Layer-0 parent tracking (resetting Layer-1 preconf index), and pushes the resulting
    /// [`ChainFeedEvent::CanonicalCommitted`] or [`ChainFeedEvent::CanonicalReorged`] onto `tx`
    /// with bounded backpressure.
    ///
    /// Returns `Ok(None)` when `block_hash` is an idempotent duplicate of the current canonical
    /// tip (`D2-17`).
    ///
    /// # Errors
    ///
    /// Returns [`NitroAdapterError::FeedTransport`] (`E9004`) if no reconciler is attached or the
    /// downstream receiver closed, or any reconciliation error (`E9003`/`E9007`).
    pub async fn reconcile_canonical_block(
        &mut self,
        block_hash: B256,
        tx: &mpsc::Sender<ChainFeedEvent>,
    ) -> Result<Option<ReconciliationSummary>, NitroAdapterError> {
        let Some(reconciler) = self.reconciler.as_mut() else {
            return Err(NitroAdapterError::FeedTransport(
                "cannot reconcile canonical block without an attached NitroCanonicalReconciler"
                    .to_owned(),
            ));
        };
        let Some((event, summary)) = reconciler.reconcile_and_build_event(block_hash).await? else {
            return Ok(None);
        };
        let new_tip_hash = summary.block_hash;
        tx.send(event).await.map_err(|_| {
            NitroAdapterError::FeedTransport(
                "downstream ChainFeedEvent channel closed during canonical commit".to_owned(),
            )
        })?;
        self.set_canonical_parent(new_tip_hash);
        self.telemetry
            .inner
            .canonical_events_emitted
            .fetch_add(1, Ordering::Relaxed);
        Ok(Some(summary))
    }

    /// Opens ONE WebSocket session to the configured local Nitro relay (preferring Fast Feed when
    /// configured) and streams validated [`ChainFeedEvent::PreconfDelta`] events into `tx` until
    /// `shutdown` signals `true` or an error occurs.
    ///
    /// Fails closed immediately on `E9006` invalid signatures; returns `E9004` on sequence gaps,
    /// read timeouts, or transport disconnects.
    ///
    /// # Errors
    ///
    /// Returns [`NitroAdapterError`] (`E9004`, `E9006`, or `E9007`).
    pub async fn run_once(
        &mut self,
        tx: &mpsc::Sender<ChainFeedEvent>,
        shutdown: &mut watch::Receiver<bool>,
    ) -> Result<(), NitroAdapterError> {
        if *shutdown.borrow() {
            return Ok(());
        }
        let (active_url, source_kind) = self.config.active_endpoint();
        let redacted = redact_url_for_debug(active_url);
        let request = build_ws_handshake_request(
            active_url,
            self.config.chain.chain_id().0,
            match source_kind {
                NitroFeedSourceKind::FastFeed => self.config.fast_feed_auth_header.as_deref(),
                NitroFeedSourceKind::StandardRelay => None,
            },
        )?;

        let mut ws_cfg = WebSocketConfig::default();
        ws_cfg.max_message_size = Some(self.config.max_ws_frame_bytes);
        ws_cfg.max_frame_size = Some(self.config.max_ws_frame_bytes);

        let connect_fut = connect_async_with_config(request, Some(ws_cfg), true);
        // A local relay may accept TCP but stall before answering the upgrade. As in
        // the read loop, explicit shutdown and sender closure both end the session.
        let (mut ws_stream, _response) = tokio::select! {
            biased;
            _ = shutdown.wait_for(|stop| *stop) => return Ok(()),
            result = time::timeout(self.config.connect_timeout, connect_fut) => result,
        }
        .map_err(|_| {
            NitroAdapterError::FeedTransport(format!(
                "WebSocket connect to {redacted} timed out after {:?}",
                self.config.connect_timeout
            ))
        })?
        .map_err(|err| {
            NitroAdapterError::FeedTransport(format!(
                "WebSocket handshake to {redacted} failed: {err}"
            ))
        })?;

        tracing::info!(
            endpoint = %redacted,
            source = ?source_kind,
            chain = %self.config.chain,
            "connected to local Arbitrum Nitro sequencer feed relay"
        );

        loop {
            let Some(next_msg) = read_next_ws_message(
                &mut ws_stream,
                self.config.read_timeout,
                &redacted,
                shutdown,
            )
            .await?
            else {
                let _ = ws_stream.close(None).await;
                return Ok(());
            };

            let keep_going = self
                .dispatch_ws_message(&mut ws_stream, next_msg, &redacted, tx, shutdown)
                .await?;
            if !keep_going {
                let _ = ws_stream.close(None).await;
                return Ok(());
            }
        }
    }

    async fn dispatch_ws_message(
        &mut self,
        ws_stream: &mut tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        msg: Message,
        redacted: &str,
        tx: &mpsc::Sender<ChainFeedEvent>,
        shutdown: &mut watch::Receiver<bool>,
    ) -> Result<bool, NitroAdapterError> {
        match msg {
            Message::Text(utf8) => {
                let (events, _decoded) = self.process_raw_ws_text(utf8.as_str())?;
                send_events_bounded(events, tx, shutdown).await
            }
            Message::Binary(bin) => {
                let text = std::str::from_utf8(bin.as_ref()).map_err(|err| {
                    NitroAdapterError::Decode(format!(
                        "non-UTF-8 binary WebSocket frame from Nitro relay: {err}"
                    ))
                })?;
                let (events, _decoded) = self.process_raw_ws_text(text)?;
                send_events_bounded(events, tx, shutdown).await
            }
            Message::Ping(payload) => {
                ws_stream
                    .send(Message::Pong(payload))
                    .await
                    .map_err(|err| {
                        NitroAdapterError::FeedTransport(format!(
                            "failed sending WebSocket Pong to {redacted}: {err}"
                        ))
                    })?;
                Ok(true)
            }
            Message::Pong(_) | Message::Frame(_) => Ok(true),
            Message::Close(frame) => Err(NitroAdapterError::FeedTransport(format!(
                "Nitro WebSocket relay {redacted} closed stream: {frame:?}"
            ))),
        }
    }

    /// Runs the self-hosted Nitro WebSocket client in a resilient reconnect loop with bounded
    /// exponential backoff and canonical-gated `E9004` sequence-gap recovery (`D2-18`).
    ///
    /// - On `E9006` (`InvalidSignature`) or non-reconnectable errors (`DisallowedEndpoint`,
    ///   `DecompressionLimitExceeded`, `Decode`, `ContinuityMismatch`): **fails closed
    ///   immediately** without reconnecting.
    /// - On `E9004` `SequenceGap`: enters [`NitroPreconfSyncState::AwaitingCanonicalSync`] without
    ///   clearing the sequence anchor over an obsolete canonical parent, waits for Layer-0
    ///   canonical catch-up (when a canonical-parent watch is attached) before re-anchoring, backs
    ///   off exponentially, and reconnects until `shutdown` fires or `max_reconnect_attempts` is
    ///   exhausted.
    ///
    /// # Errors
    ///
    /// Returns the fatal error on fail-closed errors (`E9006`/`E9007`/`E9003`) or the final
    /// `E9004` error when `max_reconnect_attempts` is exhausted.
    pub async fn run_with_reconnect(
        &mut self,
        tx: &mpsc::Sender<ChainFeedEvent>,
        shutdown: &mut watch::Receiver<bool>,
    ) -> Result<(), NitroAdapterError> {
        let mut consecutive_attempts = 0u32;
        let mut current_backoff = self.config.reconnect_backoff_initial;

        loop {
            if *shutdown.borrow() {
                return Ok(());
            }
            self.poll_canonical_parent_watch();

            let decoded_before = self
                .telemetry
                .inner
                .messages_decoded
                .load(Ordering::Relaxed);
            match self.run_once(tx, shutdown).await {
                Ok(()) => return Ok(()),
                Err(err) if !err.is_reconnectable() => {
                    tracing::error!(
                        code = %err.diag_code(),
                        error = %err,
                        "Nitro feed encountered non-reconnectable error; failing closed"
                    );
                    return Err(err);
                }
                Err(err) => {
                    let decoded_after = self
                        .telemetry
                        .inner
                        .messages_decoded
                        .load(Ordering::Relaxed);
                    if decoded_after > decoded_before {
                        consecutive_attempts = 0;
                        current_backoff = self.config.reconnect_backoff_initial;
                    }

                    // D2-18: NEVER clear the sequence anchor on SequenceGap over an obsolete
                    // canonical parent! Mark AwaitingCanonicalSync and re-anchor ONLY after
                    // Layer-0 canonical state catches up past `stale_parent_hash`.
                    if let NitroAdapterError::SequenceGap { expected, observed } = err {
                        self.mark_awaiting_canonical_sync(CanonicalSyncReason::SequenceGap {
                            expected_sequence: expected,
                            observed_sequence: observed,
                        });
                    }

                    consecutive_attempts = consecutive_attempts.saturating_add(1);
                    if let Some(limit) = self.config.max_reconnect_attempts
                        && consecutive_attempts > limit
                    {
                        return Err(err);
                    }

                    self.telemetry
                        .inner
                        .reconnect_count
                        .fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(
                        code = %err.diag_code(),
                        attempt = consecutive_attempts,
                        backoff_ms = u64::try_from(current_backoff.as_millis()).unwrap_or(u64::MAX),
                        sync_state = ?self.preconf_sync_state,
                        error = %err,
                        "[E9004] Nitro feed disconnected or hit sequence gap; awaiting canonical sync / backoff before reconnect"
                    );

                    if self.wait_for_canonical_catchup_or_shutdown(shutdown).await {
                        return Ok(());
                    }

                    tokio::select! {
                        biased;
                        changed = shutdown.changed() => {
                            if changed.is_err() || *shutdown.borrow() {
                                return Ok(());
                            }
                        }
                        () = time::sleep(current_backoff) => {}
                    }
                    self.poll_canonical_parent_watch();

                    current_backoff =
                        next_backoff_duration(current_backoff, self.config.reconnect_backoff_max);
                }
            }
        }
    }

    async fn wait_for_canonical_catchup_or_shutdown(
        &mut self,
        shutdown: &mut watch::Receiver<bool>,
    ) -> bool {
        loop {
            let NitroPreconfSyncState::AwaitingCanonicalSync {
                stale_parent_hash, ..
            } = self.preconf_sync_state
            else {
                return false;
            };
            let Some(parent_rx) = self.canonical_parent_watch.as_mut() else {
                return false;
            };
            let current = *parent_rx.borrow_and_update();
            if current != stale_parent_hash {
                self.set_canonical_parent(current);
                return false;
            }
            let wait_result = tokio::select! {
                biased;
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        return true;
                    }
                    None
                }
                parent_changed = parent_rx.changed() => {
                    if parent_changed.is_err() {
                        return false;
                    }
                    Some(*parent_rx.borrow_and_update())
                }
            };
            if let Some(new_hash) = wait_result
                && new_hash != stale_parent_hash
            {
                self.set_canonical_parent(new_hash);
                return false;
            }
        }
    }

    fn build_preconf_event(&mut self, msg: &DecodedFeedMessage) -> Option<ChainFeedEvent> {
        let txs_raw_rlp = msg.signed_eip2718_payloads();
        if txs_raw_rlp.is_empty() {
            return None;
        }

        // D2-18: Suppress all speculative preconfirmation deltas while awaiting canonical catch-up.
        if matches!(
            self.preconf_sync_state,
            NitroPreconfSyncState::AwaitingCanonicalSync { .. }
        ) {
            self.telemetry
                .inner
                .preconf_events_suppressed
                .fetch_add(1, Ordering::Relaxed);
            return None;
        }

        // D2-18: Do NOT silently reset `preconf_index` to 0 over an obsolete canonical parent when
        // Layer-1 messages outpace canonical block delivery (`MAX_PRECONF_SUBBLOCK_COUNT` rollover).
        if self.next_preconf_index >= MAX_PRECONF_SUBBLOCK_COUNT {
            let stale_parent_hash = self.canonical_parent_hash;
            self.mark_awaiting_canonical_sync(CanonicalSyncReason::PreconfWindowRollover {
                stale_parent_hash,
                rollover_sequence: msg.sequence_number,
            });
            self.telemetry
                .inner
                .preconf_events_suppressed
                .fetch_add(1, Ordering::Relaxed);
            tracing::warn!(
                stale_parent = %stale_parent_hash,
                rollover_seq = msg.sequence_number,
                max_subblocks = MAX_PRECONF_SUBBLOCK_COUNT,
                "[E9004] Nitro Layer-1 preconfirmation window exceeded while canonical lagged; awaiting canonical sync"
            );
            return None;
        }

        let preconf_index = self.next_preconf_index;
        let payload_id = if let Some(id) = self.active_preconf_payload_id {
            id
        } else {
            let id = compute_preconf_payload_id(self.canonical_parent_hash, msg.sequence_number);
            self.active_preconf_payload_id = Some(id);
            id
        };
        self.next_preconf_index = preconf_index.saturating_add(1);

        let sub_offset_ms = u64::from(preconf_index).saturating_mul(ARBITRUM_PGA_ROUND_INTERVAL_MS);
        let timestamp_ms = msg
            .header
            .timestamp
            .saturating_mul(1_000)
            .saturating_add(sub_offset_ms);

        Some(ChainFeedEvent::PreconfDelta {
            chain: self.config.chain,
            parent_block_hash: self.canonical_parent_hash,
            payload_id,
            preconf_index,
            timestamp_ms,
            txs_raw_rlp,
        })
    }

    fn record_decode_error_telemetry(&self, err: &NitroAdapterError) {
        match err {
            NitroAdapterError::SequenceGap { .. }
            | NitroAdapterError::DelayedMessagesRegression { .. } => {
                self.telemetry
                    .inner
                    .sequence_gaps_e9004
                    .fetch_add(1, Ordering::Relaxed);
            }
            NitroAdapterError::InvalidSignature(_) => {
                self.telemetry
                    .inner
                    .signature_rejections_e9006
                    .fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
    }
}

/// Computes a deterministic Layer-1 `PreconfDelta` `payload_id` bound to canonical parent block
/// hash and the first sequencer sequence number in the subblock window.
#[must_use]
pub fn compute_preconf_payload_id(parent_block_hash: B256, first_seq: u64) -> B256 {
    let mut hasher = Keccak256::new();
    hasher.update(NITRO_PRECONF_PAYLOAD_DOMAIN);
    hasher.update(parent_block_hash.as_slice());
    hasher.update(first_seq.to_be_bytes());
    hasher.finalize()
}

fn next_backoff_duration(current: Duration, max: Duration) -> Duration {
    let doubled_ms = u64::try_from(current.as_millis())
        .unwrap_or(u64::MAX)
        .saturating_mul(2)
        .max(1);
    let max_ms = u64::try_from(max.as_millis()).unwrap_or(u64::MAX).max(1);
    Duration::from_millis(doubled_ms.min(max_ms))
}

fn build_ws_handshake_request(
    url: &Url,
    chain_id: u64,
    auth_header: Option<&str>,
) -> Result<tokio_tungstenite::tungstenite::handshake::client::Request, NitroAdapterError> {
    let mut request = url.as_str().into_client_request().map_err(|err| {
        NitroAdapterError::FeedTransport(format!(
            "failed to build WebSocket request for {}: {err}",
            redact_url_for_debug(url)
        ))
    })?;

    let chain_hdr_name = HeaderName::from_static(NITRO_HEADER_CHAIN_ID);
    let chain_hdr_val = HeaderValue::from_str(&chain_id.to_string()).map_err(|err| {
        NitroAdapterError::FeedTransport(format!("invalid chain id header value: {err}"))
    })?;
    request.headers_mut().insert(chain_hdr_name, chain_hdr_val);

    let ver_hdr_name = HeaderName::from_static(NITRO_HEADER_FEED_CLIENT_VERSION);
    request
        .headers_mut()
        .insert(ver_hdr_name, HeaderValue::from_static("2"));

    if let Some(auth) = auth_header {
        let auth_val = HeaderValue::from_str(auth).map_err(|err| {
            NitroAdapterError::FeedTransport(format!(
                "invalid Fast Feed Authorization header: {err}"
            ))
        })?;
        request.headers_mut().insert(AUTHORIZATION, auth_val);
    }

    Ok(request)
}

async fn read_next_ws_message(
    ws_stream: &mut tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
    read_timeout: Duration,
    redacted: &str,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<Option<Message>, NitroAdapterError> {
    loop {
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return Ok(None);
                }
            }
            timed = time::timeout(read_timeout, ws_stream.next()) => {
                return match timed {
                    Ok(Some(Ok(msg))) => Ok(Some(msg)),
                    Ok(Some(Err(err))) => Err(NitroAdapterError::FeedTransport(format!(
                        "Nitro WebSocket read error from {redacted}: {err}"
                    ))),
                    Ok(None) => Err(NitroAdapterError::FeedTransport(format!(
                        "Nitro WebSocket stream {redacted} ended unexpectedly"
                    ))),
                    Err(_) => Err(NitroAdapterError::FeedTransport(format!(
                        "Nitro WebSocket read from {redacted} timed out after {read_timeout:?}"
                    ))),
                };
            }
        }
    }
}

async fn send_events_bounded(
    events: Vec<ChainFeedEvent>,
    tx: &mpsc::Sender<ChainFeedEvent>,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<bool, NitroAdapterError> {
    for event in events {
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return Ok(false);
                }
            }
            send_res = tx.send(event) => {
                if send_res.is_err() {
                    return Err(NitroAdapterError::FeedTransport(
                        "downstream ChainFeedEvent receiver dropped".to_owned(),
                    ));
                }
            }
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use alloy_consensus::{EthereumTxEnvelope, SignableTransaction as _, TxEip1559, TxEip4844};
    use alloy_eips::eip2718::Encodable2718 as _;
    use alloy_eips::eip2930::AccessList;
    use alloy_primitives::{Bytes, Signature as AlloySignature, TxKind, U256};
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
    use k256::ecdsa::SigningKey;

    use super::*;
    use crate::decode::{
        BroadcastFeedMessage, BroadcastMessage, L1IncomingMessage, L1IncomingMessageHeader,
        L1MessageKind, L2MessageKind, MessageWithMetadata, NITRO_BROADCAST_FEED_VERSION,
        compress_brotli_nitro,
    };

    fn sample_signed_eip1559_tx(nonce: u64) -> Bytes {
        let sk = SigningKey::from_slice(&[0x42u8; 32]).expect("test key");
        let tx = TxEip1559 {
            chain_id: Chain::ArbitrumOne.chain_id().0,
            nonce,
            gas_limit: 21_000,
            max_fee_per_gas: 20_000_000,
            max_priority_fee_per_gas: 1_000_000,
            to: TxKind::Call(Address::repeat_byte(0x99)),
            value: U256::from(100u64),
            input: Bytes::new(),
            access_list: AccessList::default(),
        };
        let sighash = tx.signature_hash();
        let (sig, rec_id) = sk
            .sign_prehash_recoverable(sighash.as_slice())
            .expect("sign eip1559");
        let b64 = sig.to_bytes();
        let r = U256::from_be_slice(b64.get(0..32).expect("r"));
        let s = U256::from_be_slice(b64.get(32..64).expect("s"));
        let alloy_sig = AlloySignature::new(r, s, rec_id.is_y_odd());
        let env = EthereumTxEnvelope::<TxEip4844>::Eip1559(tx.into_signed(alloy_sig));
        Bytes::from(env.encoded_2718())
    }

    fn make_frame_json(seq: u64, nonce: u64) -> String {
        let raw_tx = sample_signed_eip1559_tx(nonce);
        let mut l2 = vec![L2MessageKind::SignedCompressedTx.as_u8()];
        l2.extend_from_slice(&compress_brotli_nitro(&raw_tx, 4).expect("brotli"));
        let frame = BroadcastMessage {
            version: NITRO_BROADCAST_FEED_VERSION,
            messages: vec![BroadcastFeedMessage {
                sequence_number: seq,
                message: MessageWithMetadata {
                    message: L1IncomingMessage {
                        header: L1IncomingMessageHeader {
                            kind: L1MessageKind::L2Message.as_u8(),
                            sender: Address::ZERO,
                            block_number: 22_000_000,
                            timestamp: 1_796_350_000u64.saturating_add(seq),
                            request_id: None,
                            base_fee_l1: Some(U256::from(20_000_000_000u64)),
                        },
                        l2_msg: BASE64_STANDARD.encode(&l2),
                    },
                    delayed_messages_read: 0,
                },
                signature: None,
                block_hash: None,
                block_metadata: None,
            }],
            confirmed_sequence_number_message: None,
        };
        serde_json::to_string(&frame).expect("serialize frame")
    }

    #[tokio::test]
    async fn shutdown_while_waiting_for_upgrade_stops_without_retry() {
        use tokio::io::AsyncReadExt as _;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind relay");
        let addr = listener.local_addr().expect("relay address");
        let cfg = NitroFeedConfig::local(&format!("ws://{addr}")).expect("config");
        let mut client = NitroFeedClient::new(cfg).expect("client");
        let (tx, _rx) = client.bounded_event_channel();
        let (stop, mut shutdown) = watch::channel(false);
        stop.send(false).expect("non-shutdown update");

        let relay = async {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut prefix = [0; 4];
            socket
                .read_exact(&mut prefix)
                .await
                .expect("upgrade request");
            assert_eq!(&prefix, b"GET ");
            stop.send(true).expect("shutdown during upgrade");
            // Never answer the upgrade. The client should close its pending socket.
            socket
                .read_to_end(&mut Vec::new())
                .await
                .expect("client EOF");
        };
        let (result, ()) = time::timeout(Duration::from_secs(1), async {
            tokio::join!(client.run_with_reconnect(&tx, &mut shutdown), relay)
        })
        .await
        .expect("shutdown should not wait for the five-second handshake timeout");
        result.expect("clean shutdown");
        assert_eq!(client.telemetry().reconnect_count, 0);
    }

    #[test]
    fn sequence_gap_suspends_preconfs_and_reanchors_only_after_canonical_catchup() {
        let cfg = NitroFeedConfig::local("ws://127.0.0.1:9642").expect("cfg");
        let mut client = NitroFeedClient::new(cfg).expect("client");
        let parent_a = B256::repeat_byte(0xaa);
        let parent_b = B256::repeat_byte(0xbb);
        client.set_canonical_parent(parent_a);

        let (evs0, _) = client
            .process_raw_ws_text(&make_frame_json(10, 0))
            .expect("seq 10");
        assert_eq!(evs0.len(), 1);
        assert_eq!(client.preconf_sync_state(), NitroPreconfSyncState::Synced);

        // Sequence gap 10 -> 12 must enter AwaitingCanonicalSync and MUST NOT clear anchor.
        let err = client
            .process_raw_ws_text(&make_frame_json(12, 1))
            .expect_err("seq 12 gap must fail");
        assert!(matches!(
            err,
            NitroAdapterError::SequenceGap {
                expected: 11,
                observed: 12
            }
        ));
        assert_eq!(
            client.preconf_sync_state(),
            NitroPreconfSyncState::AwaitingCanonicalSync {
                reason: CanonicalSyncReason::SequenceGap {
                    expected_sequence: 11,
                    observed_sequence: 12,
                },
                stale_parent_hash: parent_a,
            }
        );
        assert!(client.telemetry_handle().awaiting_canonical_sync());
        assert_eq!(
            client.decoder().tracker().expected_next_seq(),
            Some(11),
            "sequence anchor must NOT be cleared before canonical catch-up"
        );

        // Re-setting the SAME stale parent MUST NOT resume preconfirmations or clear anchor.
        client.set_canonical_parent(parent_a);
        assert!(matches!(
            client.preconf_sync_state(),
            NitroPreconfSyncState::AwaitingCanonicalSync { .. }
        ));
        assert_eq!(client.decoder().tracker().expected_next_seq(), Some(11));
        assert!(
            client
                .resume_after_canonical_catchup(parent_a, Some(12))
                .is_err(),
            "resume on stale parent must be refused"
        );

        // Canonical advances to parent_b -> re-anchors and resumes preconfirmations cleanly.
        client
            .resume_after_canonical_catchup(parent_b, Some(12))
            .expect("canonical catch-up to parent_b");
        assert_eq!(client.preconf_sync_state(), NitroPreconfSyncState::Synced);
        assert!(!client.telemetry_handle().awaiting_canonical_sync());

        let (evs_post, _) = client
            .process_raw_ws_text(&make_frame_json(12, 1))
            .expect("seq 12 after canonical catch-up");
        assert!(matches!(
            evs_post.as_slice(),
            [ChainFeedEvent::PreconfDelta {
                parent_block_hash,
                preconf_index: 0,
                ..
            }] if *parent_block_hash == parent_b
        ));
    }

    #[test]
    fn ten_message_rollover_during_canonical_lag_suspends_until_canonical_advances() {
        let cfg = NitroFeedConfig::local("ws://127.0.0.1:9642").expect("cfg");
        let mut client = NitroFeedClient::new(cfg).expect("client");
        let parent_a = B256::repeat_byte(0x11);
        let parent_b = B256::repeat_byte(0x22);
        client.set_canonical_parent(parent_a);

        // Fill all MAX_PRECONF_SUBBLOCK_COUNT (10) slots over parent_a.
        for i in 0..u64::from(MAX_PRECONF_SUBBLOCK_COUNT) {
            let (evs, _) = client
                .process_raw_ws_text(&make_frame_json(100u64.saturating_add(i), i))
                .expect("subblock within window");
            assert!(matches!(
                evs.as_slice(),
                [ChainFeedEvent::PreconfDelta {
                    parent_block_hash,
                    preconf_index,
                    ..
                }] if *parent_block_hash == parent_a
                    && u64::from(*preconf_index) == i
            ));
        }
        assert_eq!(client.preconf_sync_state(), NitroPreconfSyncState::Synced);

        // 11th message (rollover) while canonical is still at parent_a MUST suspend emission
        // instead of silently restarting at preconf_index=0 over obsolete parent_a!
        let rollover_seq = 100u64.saturating_add(u64::from(MAX_PRECONF_SUBBLOCK_COUNT));
        let (evs_rollover, _) = client
            .process_raw_ws_text(&make_frame_json(rollover_seq, rollover_seq))
            .expect("rollover message decodes cleanly");
        assert!(
            evs_rollover.is_empty(),
            "rollover over obsolete canonical parent must emit ZERO PreconfDelta events"
        );
        assert_eq!(
            client.preconf_sync_state(),
            NitroPreconfSyncState::AwaitingCanonicalSync {
                reason: CanonicalSyncReason::PreconfWindowRollover {
                    stale_parent_hash: parent_a,
                    rollover_sequence: rollover_seq,
                },
                stale_parent_hash: parent_a,
            }
        );

        // Subsequent message while canonical still lags MUST also be suppressed.
        let lag_seq = rollover_seq.saturating_add(1);
        let (evs_lag, _) = client
            .process_raw_ws_text(&make_frame_json(lag_seq, lag_seq))
            .expect("lagged message decodes cleanly");
        assert_eq!(evs_lag.len(), 0);
        assert_eq!(client.telemetry_handle().preconf_events_suppressed(), 2);

        // Once canonical advances to parent_b, preconfirmations resume cleanly at index 0 over parent_b.
        client.set_canonical_parent(parent_b);
        assert_eq!(client.preconf_sync_state(), NitroPreconfSyncState::Synced);
        let resume_seq = lag_seq.saturating_add(1);
        let (evs_resume, _) = client
            .process_raw_ws_text(&make_frame_json(resume_seq, resume_seq))
            .expect("post-catchup message");
        assert!(matches!(
            evs_resume.as_slice(),
            [ChainFeedEvent::PreconfDelta {
                parent_block_hash,
                preconf_index: 0,
                ..
            }] if *parent_block_hash == parent_b
        ));
    }
}
