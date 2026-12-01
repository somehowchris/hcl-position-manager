//! Bounded ring-buffer SSE & WebSocket event bus with monotonic sequence IDs and resumable
//! `Last-Event-ID` replay (`SPEC-09 §4.5`).

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use hpm_domain::SCHEMA_VERSION;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use utoipa::ToSchema;

/// Typed real-time telemetry event envelope emitted on `GET /v1/events` (SSE) and `GET /v1/ws`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct StreamEventEnvelope {
    /// Canonical schema version (`"1.0.0"`).
    pub schema_version: String,
    /// Monotonic numeric sequence ID matching SSE `id:` field for `Last-Event-ID` replay.
    pub seq: u64,
    /// Canonical event topic (e.g., `"simulation.completed"`, `"plan.created"`,
    /// `"indexer.progress"`, `"history.backfill_progress"`, `"bridge.arrival_poll"`,
    /// `"boundary.resim_ready"`, `"portfolio.updated"`, `"stream.resync_required"`, `"heartbeat"`).
    pub event: String,
    /// Event timestamp in Unix milliseconds.
    pub timestamp_unix_ms: u64,
    /// Optional scoping `plan_id` hex string for query filtering.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plan_id: Option<String>,
    /// Optional scoping `execution_id` or `saga_id` hex string.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    /// Internal non-serialized session owner key (`None` = global system event, `Some(key)` =
    /// strictly delivered only to SSE/WS streams matching `key`, NEVER emitted on JSON wire!).
    #[serde(skip)]
    pub session_key: Option<String>,
    /// Structured JSON payload for this event topic.
    pub data: serde_json::Value,
}

impl StreamEventEnvelope {
    /// Returns `true` iff this event is authorized for delivery to `caller_session_key`.
    #[must_use]
    pub fn is_visible_to_session(&self, caller_session_key: &str) -> bool {
        self.session_key
            .as_deref()
            .is_none_or(|owner| owner == caller_session_key)
    }
}

/// Result of querying the bounded ring buffer for events after `Last-Event-ID`.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 2-variant SSE replay outcome ontology"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReplayResult {
    /// All missed events were still inside the bounded ring buffer.
    Events(Vec<Arc<StreamEventEnvelope>>),
    /// Requested `Last-Event-ID` fell behind the oldest buffered sequence; emit
    /// `stream.resync_required` followed by available tail events.
    ResyncRequired {
        /// Oldest sequence number still present in the ring buffer.
        oldest_available_seq: u64,
        /// Available tail events from the buffer.
        tail: Vec<Arc<StreamEventEnvelope>>,
    },
}

/// Bounded `VecDeque` ring buffer + `tokio::sync::broadcast` fanout bus (`SPEC-09 §4.5`).
///
/// Stores immutable `Arc<StreamEventEnvelope>` entries so replay and fanout use O(1) refcount
/// bumps with zero deep payload clones.
#[derive(Debug)]
pub struct EventBus {
    capacity: usize,
    next_seq: AtomicU64,
    ring: Mutex<VecDeque<Arc<StreamEventEnvelope>>>,
    tx: broadcast::Sender<Arc<StreamEventEnvelope>>,
}

impl EventBus {
    /// Creates a new [`EventBus`] with bounded ring buffer capacity (clamped to `>= 16`).
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(16);
        let (tx, _) = broadcast::channel(cap);
        Self {
            capacity: cap,
            next_seq: AtomicU64::new(1),
            ring: Mutex::new(VecDeque::with_capacity(cap)),
            tx,
        }
    }

    /// Returns the configured ring buffer capacity.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Returns the highest sequence number published so far (`0` if empty).
    #[must_use]
    pub fn latest_seq(&self) -> u64 {
        self.next_seq.load(Ordering::Acquire).saturating_sub(1)
    }

    /// Publishes an unscoped global telemetry event into the bounded ring buffer and broadcasts
    /// it to active authenticated subscribers.
    ///
    /// Returns the assigned monotonic sequence number.
    pub fn publish(
        &self,
        event: &str,
        timestamp_unix_ms: u64,
        plan_id: Option<String>,
        run_id: Option<String>,
        data: serde_json::Value,
    ) -> u64 {
        self.publish_scoped(event, timestamp_unix_ms, plan_id, run_id, None, data)
    }

    /// Publishes an optionally session-scoped event into the bounded ring buffer and broadcasts it.
    ///
    /// When `session_key` is `Some(owner)`, SSE and WebSocket consumers MUST filter this event so
    /// only streams authenticated under `owner` receive it (`New Major 1`).
    pub fn publish_scoped(
        &self,
        event: &str,
        timestamp_unix_ms: u64,
        plan_id: Option<String>,
        run_id: Option<String>,
        session_key: Option<String>,
        data: serde_json::Value,
    ) -> u64 {
        // Allocate `seq`, append to `ring`, and publish on `self.tx` atomically under `self.ring`
        // so concurrent publishers NEVER insert out-of-order seqs into the ring buffer or broadcast
        // `seq = N + 1` ahead of `seq = N` (which caused SSE `ev.seq <= last_sent_seq` drops!).
        let mut ring = self.ring.lock();
        let seq = self.next_seq.load(Ordering::Relaxed);
        let envelope = Arc::new(StreamEventEnvelope {
            schema_version: String::from(SCHEMA_VERSION),
            seq,
            event: String::from(event),
            timestamp_unix_ms,
            plan_id,
            run_id,
            session_key,
            data,
        });
        if ring.len() >= self.capacity {
            let _ = ring.pop_front();
        }
        ring.push_back(Arc::clone(&envelope));
        let _ = self.tx.send(envelope);
        self.next_seq
            .store(seq.saturating_add(1), Ordering::Release);
        drop(ring);
        seq
    }

    /// Subscribes to live broadcast events (call BEFORE replaying ring buffer to avoid gaps).
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<Arc<StreamEventEnvelope>> {
        self.tx.subscribe()
    }

    /// Replays buffered events strictly greater than `last_event_id`.
    #[must_use]
    pub fn replay_since(&self, last_event_id: u64) -> ReplayResult {
        let ring = self.ring.lock();
        let Some(oldest) = ring.front() else {
            return ReplayResult::Events(Vec::new());
        };
        let oldest_seq = oldest.seq;
        // If caller missed events that have already been evicted (last_event_id + 1 < oldest_seq),
        // signal `stream.resync_required` per SPEC-09 §4.5.
        if last_event_id > 0 && last_event_id.saturating_add(1) < oldest_seq {
            let tail: Vec<Arc<StreamEventEnvelope>> = ring.iter().map(Arc::clone).collect();
            return ReplayResult::ResyncRequired {
                oldest_available_seq: oldest_seq,
                tail,
            };
        }
        let missed: Vec<Arc<StreamEventEnvelope>> = ring
            .iter()
            .filter(|ev| ev.seq > last_event_id)
            .map(Arc::clone)
            .collect();
        ReplayResult::Events(missed)
    }

    /// Replays buffered events strictly greater than `last_event_id` that are visible to
    /// `caller_session_key` (`New Major 1`).
    #[must_use]
    pub fn replay_since_for_session(
        &self,
        last_event_id: u64,
        caller_session_key: &str,
    ) -> ReplayResult {
        let ring = self.ring.lock();
        let Some(oldest) = ring.front() else {
            return ReplayResult::Events(Vec::new());
        };
        let oldest_seq = oldest.seq;
        if last_event_id > 0 && last_event_id.saturating_add(1) < oldest_seq {
            let tail: Vec<Arc<StreamEventEnvelope>> = ring
                .iter()
                .filter(|ev| ev.is_visible_to_session(caller_session_key))
                .map(Arc::clone)
                .collect();
            return ReplayResult::ResyncRequired {
                oldest_available_seq: oldest_seq,
                tail,
            };
        }
        let missed: Vec<Arc<StreamEventEnvelope>> = ring
            .iter()
            .filter(|ev| ev.seq > last_event_id && ev.is_visible_to_session(caller_session_key))
            .map(Arc::clone)
            .collect();
        ReplayResult::Events(missed)
    }

    /// Returns a snapshot of all events currently retained in the ring buffer.
    #[must_use]
    pub fn snapshot(&self) -> Vec<Arc<StreamEventEnvelope>> {
        let ring = self.ring.lock();
        ring.iter().map(Arc::clone).collect()
    }
}

/// Builds a canonical `stream.resync_required` event envelope.
#[must_use]
pub fn resync_required_event(
    seq: u64,
    oldest_available_seq: u64,
    timestamp_unix_ms: u64,
) -> StreamEventEnvelope {
    StreamEventEnvelope {
        schema_version: String::from(SCHEMA_VERSION),
        seq,
        event: String::from("stream.resync_required"),
        timestamp_unix_ms,
        plan_id: None,
        run_id: None,
        session_key: None,
        data: serde_json::json!({
            "reason": "last_event_id_evicted_from_ring_buffer",
            "oldest_available_seq": oldest_available_seq,
            "action": "invalidate_queries_and_resync"
        }),
    }
}

/// Builds a canonical `heartbeat` keepalive event envelope (`SPEC-09 §4.5`).
#[must_use]
pub fn heartbeat_event(latest_seq: u64, timestamp_unix_ms: u64) -> StreamEventEnvelope {
    StreamEventEnvelope {
        schema_version: String::from(SCHEMA_VERSION),
        seq: latest_seq,
        event: String::from("heartbeat"),
        timestamp_unix_ms,
        plan_id: None,
        run_id: None,
        session_key: None,
        data: serde_json::json!({
            "status": "ok",
            "latest_seq": latest_seq
        }),
    }
}
