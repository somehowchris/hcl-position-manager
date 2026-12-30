//! Bounded ring-buffer SSE & WebSocket event bus with monotonic sequence IDs and resumable
//! `Last-Event-ID` replay (`SPEC-09 §4.5`).

use std::borrow::Cow;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};

use bytes::{BufMut as _, Bytes, BytesMut};
use hpm_domain::SCHEMA_VERSION;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use utoipa::ToSchema;

static EMPTY_SERIALIZED_JSON: LazyLock<Arc<str>> = LazyLock::new(|| Arc::from(""));
static SCHEMA_JSON_PREFIX: LazyLock<String> = LazyLock::new(|| {
    let version =
        serde_json::to_string(SCHEMA_VERSION).unwrap_or_else(|_| String::from("\"1.0.0\""));
    format!(r#"{{"schema_version":{version},"seq":"#)
});

/// Typed real-time telemetry event envelope emitted on `GET /v1/events` (SSE) and `GET /v1/ws`.
#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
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
    /// Pre-serialized wire JSON cached once on publish for O(1) zero-reserialization SSE/WS fanout.
    #[serde(skip)]
    pub serialized_json: Arc<str>,
    /// Pre-formatted wire-ready SSE frame (`id: ...\nevent: ...\ndata: ...\n\n`) cached once on
    /// publish for O(1) zero-copy `Bytes::clone` SSE streaming.
    #[serde(skip)]
    pub sse_frame: Bytes,
}

impl PartialEq for StreamEventEnvelope {
    fn eq(&self, other: &Self) -> bool {
        self.schema_version == other.schema_version
            && self.seq == other.seq
            && self.event == other.event
            && self.timestamp_unix_ms == other.timestamp_unix_ms
            && self.plan_id == other.plan_id
            && self.run_id == other.run_id
            && self.session_key == other.session_key
            && self.data == other.data
    }
}

impl Eq for StreamEventEnvelope {}

/// Formats `n` in base-10 into a stack buffer with zero heap allocations and zero `as` casts.
fn format_u64_stack(mut n: u64, buf: &mut [u8; 20]) -> &str {
    let mut pos = buf.len();
    loop {
        pos = pos.saturating_sub(1);
        let digit = u8::try_from(n % 10).unwrap_or(0);
        if let Some(slot) = buf.get_mut(pos) {
            *slot = b'0'.saturating_add(digit);
        }
        n /= 10;
        if n == 0 || pos == 0 {
            break;
        }
    }
    buf.get(pos..)
        .and_then(|slice| core::str::from_utf8(slice).ok())
        .unwrap_or("0")
}

/// Strips CR/LF characters from an SSE `event:` topic name to guarantee frame integrity.
fn sanitize_sse_event_name(event: &str) -> Cow<'_, str> {
    if !event.as_bytes().iter().any(|&b| b == b'\r' || b == b'\n') {
        return Cow::Borrowed(event);
    }
    let cleaned: String = event.chars().filter(|&c| c != '\r' && c != '\n').collect();
    Cow::Owned(cleaned)
}

fn build_sse_frame_bytes(seq_str: &str, clean_event: &str, json: &str) -> Bytes {
    let cap = 4usize
        .saturating_add(seq_str.len())
        .saturating_add(8)
        .saturating_add(clean_event.len())
        .saturating_add(7)
        .saturating_add(json.len())
        .saturating_add(2);
    let mut buf = BytesMut::with_capacity(cap);
    buf.put_slice(b"id: ");
    buf.put_slice(seq_str.as_bytes());
    buf.put_slice(b"\nevent: ");
    buf.put_slice(clean_event.as_bytes());
    buf.put_slice(b"\ndata: ");
    buf.put_slice(json.as_bytes());
    buf.put_slice(b"\n\n");
    buf.freeze()
}

fn patch_sse_headroom_prefix(
    mut sse_buf: BytesMut,
    headroom: usize,
    seq_str: &str,
    clean_event: &str,
    schema_prefix: &str,
) -> (Arc<str>, Bytes) {
    let prefix_len = 4usize
        .saturating_add(seq_str.len())
        .saturating_add(8)
        .saturating_add(clean_event.len())
        .saturating_add(7)
        .saturating_add(schema_prefix.len())
        .saturating_add(seq_str.len());
    let start = headroom.saturating_sub(prefix_len);
    let json_rel_start = 4usize
        .saturating_add(seq_str.len())
        .saturating_add(8)
        .saturating_add(clean_event.len())
        .saturating_add(7);
    let Some(slot) = sse_buf.get_mut(start..=headroom) else {
        return (Arc::clone(&EMPTY_SERIALIZED_JSON), Bytes::new());
    };
    let mut cursor = 0usize;
    for part in [
        b"id: ".as_slice(),
        seq_str.as_bytes(),
        b"\nevent: ".as_slice(),
        clean_event.as_bytes(),
        b"\ndata: ".as_slice(),
        schema_prefix.as_bytes(),
        seq_str.as_bytes(),
        b",".as_slice(),
    ] {
        let next = cursor.saturating_add(part.len());
        if let Some(dst) = slot.get_mut(cursor..next) {
            dst.copy_from_slice(part);
        }
        cursor = next;
    }
    let _ = sse_buf.split_to(start);
    let frame = sse_buf.freeze();
    let json_end = frame.len().saturating_sub(2);
    let json = frame
        .get(json_rel_start..json_end)
        .and_then(|slice| core::str::from_utf8(slice).ok())
        .map_or_else(|| Arc::clone(&EMPTY_SERIALIZED_JSON), Arc::from);
    (json, frame)
}

/// Sequence-independent wire tail of [`StreamEventEnvelope`] serialized completely OUTSIDE the
/// `EventBus` lock so heavy `serde_json::Value` traversal runs in parallel across publishers.
#[derive(Serialize)]
struct StreamEventEnvelopeTail<'a> {
    event: &'a str,
    timestamp_unix_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    plan_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    run_id: Option<&'a str>,
    data: &'a serde_json::Value,
}

fn with_pre_serialized_json(mut envelope: StreamEventEnvelope) -> StreamEventEnvelope {
    if let Ok(json) = serde_json::to_string(&envelope) {
        let mut seq_buf = [0u8; 20];
        let seq_str = format_u64_stack(envelope.seq, &mut seq_buf);
        let clean_event = sanitize_sse_event_name(envelope.event.as_str());
        envelope.sse_frame = build_sse_frame_bytes(seq_str, clean_event.as_ref(), json.as_str());
        envelope.serialized_json = Arc::from(json);
    }
    envelope
}

impl StreamEventEnvelope {
    /// Returns `true` iff this event is authorized for delivery to `caller_session_key`.
    #[must_use]
    pub fn is_visible_to_session(&self, caller_session_key: &str) -> bool {
        self.session_key
            .as_deref()
            .is_none_or(|owner| owner == caller_session_key)
    }

    /// Returns the wire-ready SSE frame (`id: <seq>\nevent: <event>\ndata: <json>\n\n`) via O(1)
    /// `Bytes::clone` when pre-formatted on publish, falling back to on-demand formatting if
    /// constructed manually.
    #[must_use]
    pub fn sse_frame_bytes(&self) -> Bytes {
        if !self.sse_frame.is_empty() {
            return Bytes::clone(&self.sse_frame);
        }
        let mut seq_buf = [0u8; 20];
        let seq_str = format_u64_stack(self.seq, &mut seq_buf);
        let clean_event = sanitize_sse_event_name(self.event.as_str());
        if !self.serialized_json.is_empty() {
            return build_sse_frame_bytes(
                seq_str,
                clean_event.as_ref(),
                self.serialized_json.as_ref(),
            );
        }
        serde_json::to_string(self).map_or_else(
            |_| Bytes::new(),
            |json| build_sse_frame_bytes(seq_str, clean_event.as_ref(), json.as_str()),
        )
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
/// Stores immutable `Arc<StreamEventEnvelope>` entries with pre-serialized JSON and wire-ready
/// SSE `Bytes` frames so replay (binary-searched under concurrent `RwLock` readers) and live
/// fanout use O(1) refcount bumps with zero deep payload clones.
#[derive(Debug)]
pub struct EventBus {
    capacity: usize,
    next_seq: AtomicU64,
    ring: RwLock<VecDeque<Arc<StreamEventEnvelope>>>,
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
            ring: RwLock::new(VecDeque::with_capacity(cap)),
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
        // Pre-serialize the entire sequence-independent JSON tail directly into a headroom-padded
        // `BytesMut` OUTSIDE the ring write lock so heavy `serde_json::Value` traversal and buffer
        // allocation run 100% lock-free across publishers with zero intermediate `String` copy!
        let clean_event = sanitize_sse_event_name(event);
        let schema_prefix = SCHEMA_JSON_PREFIX.as_str();
        // Max header before the leading `{` of `StreamEventEnvelopeTail` (which gets overwritten
        // in-place with `,`): `"id: " + 20 + "\nevent: " + clean_event + "\ndata: " + prefix + 20`
        let headroom = 4usize
            .saturating_add(20)
            .saturating_add(8)
            .saturating_add(clean_event.len())
            .saturating_add(7)
            .saturating_add(schema_prefix.len())
            .saturating_add(20);
        let mut sse_buf = BytesMut::with_capacity(headroom.saturating_add(256));
        sse_buf.resize(headroom, 0);
        let tail_ok = serde_json::to_writer(
            (&mut sse_buf).writer(),
            &StreamEventEnvelopeTail {
                event,
                timestamp_unix_ms,
                plan_id: plan_id.as_deref(),
                run_id: run_id.as_deref(),
                data: &data,
            },
        )
        .is_ok()
            && sse_buf.get(headroom) == Some(&b'{');
        if tail_ok {
            sse_buf.put_slice(b"\n\n");
        }
        let schema_version = String::from(SCHEMA_VERSION);
        let event_owned = String::from(event);

        // Assign monotonic `seq`, patch only the ~60-byte SSE/JSON prefix in-place inside
        // `sse_buf` headroom (zero 2KB allocation/memcpy for `sse_frame`), push into `ring`, and
        // broadcast on `self.tx` atomically under `self.ring.write()`.
        let (seq, evicted) = {
            let mut ring = self.ring.write();
            let seq = self.next_seq.load(Ordering::Relaxed);
            let mut seq_buf = [0u8; 20];
            let seq_str = format_u64_stack(seq, &mut seq_buf);

            let (serialized_json, sse_frame) = if tail_ok {
                patch_sse_headroom_prefix(
                    sse_buf,
                    headroom,
                    seq_str,
                    clean_event.as_ref(),
                    schema_prefix,
                )
            } else {
                (Arc::clone(&EMPTY_SERIALIZED_JSON), Bytes::new())
            };

            let envelope = Arc::new(StreamEventEnvelope {
                schema_version,
                seq,
                event: event_owned,
                timestamp_unix_ms,
                plan_id,
                run_id,
                session_key,
                data,
                serialized_json,
                sse_frame,
            });
            let evicted = if ring.len() >= self.capacity {
                ring.pop_front()
            } else {
                None
            };
            ring.push_back(Arc::clone(&envelope));
            let _ = self.tx.send(envelope);
            self.next_seq
                .store(seq.saturating_add(1), Ordering::Release);
            (seq, evicted)
        };
        drop(evicted);
        drop(clean_event);
        seq
    }

    /// Subscribes to live broadcast events (call BEFORE replaying ring buffer to avoid gaps).
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<Arc<StreamEventEnvelope>> {
        self.tx.subscribe()
    }

    /// Replays buffered events strictly greater than `last_event_id` using `O(log N)` binary
    /// search under a shared `RwLock` read guard.
    #[must_use]
    pub fn replay_since(&self, last_event_id: u64) -> ReplayResult {
        let ring = self.ring.read();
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
        let start = ring.partition_point(|ev| ev.seq <= last_event_id);
        let missed: Vec<Arc<StreamEventEnvelope>> = ring.range(start..).map(Arc::clone).collect();
        ReplayResult::Events(missed)
    }

    /// Replays buffered events strictly greater than `last_event_id` that are visible to
    /// `caller_session_key` (`New Major 1`) using `O(log N)` binary search under a shared `RwLock`
    /// read guard.
    #[must_use]
    pub fn replay_since_for_session(
        &self,
        last_event_id: u64,
        caller_session_key: &str,
    ) -> ReplayResult {
        self.replay_for_session_with_limit(last_event_id, caller_session_key, None)
    }

    /// Stop after the visible frames the caller can deliver. An eviction notice consumes
    /// one frame. SSE checks the limit after sending, so even a zero limit allows one frame.
    pub(crate) fn replay_for_session_with_limit(
        &self,
        last_event_id: u64,
        caller_session_key: &str,
        max_events: Option<usize>,
    ) -> ReplayResult {
        let ring = self.ring.read();
        let Some(oldest) = ring.front() else {
            return ReplayResult::Events(Vec::new());
        };
        let oldest_seq = oldest.seq;
        let limit = max_events.unwrap_or(usize::MAX).max(1);
        if last_event_id > 0 && last_event_id.saturating_add(1) < oldest_seq {
            let tail: Vec<Arc<StreamEventEnvelope>> = ring
                .iter()
                .filter(|ev| ev.is_visible_to_session(caller_session_key))
                .take(limit.saturating_sub(1))
                .map(Arc::clone)
                .collect();
            return ReplayResult::ResyncRequired {
                oldest_available_seq: oldest_seq,
                tail,
            };
        }
        let start = ring.partition_point(|ev| ev.seq <= last_event_id);
        let missed: Vec<Arc<StreamEventEnvelope>> = ring
            .range(start..)
            .filter(|ev| ev.is_visible_to_session(caller_session_key))
            .take(limit)
            .map(Arc::clone)
            .collect();
        ReplayResult::Events(missed)
    }

    /// Returns a snapshot of all events currently retained in the ring buffer.
    #[must_use]
    pub fn snapshot(&self) -> Vec<Arc<StreamEventEnvelope>> {
        let ring = self.ring.read();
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
    with_pre_serialized_json(StreamEventEnvelope {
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
        serialized_json: Arc::clone(&EMPTY_SERIALIZED_JSON),
        sse_frame: Bytes::new(),
    })
}

/// Builds a canonical `heartbeat` keepalive event envelope (`SPEC-09 §4.5`).
#[must_use]
pub fn heartbeat_event(latest_seq: u64, timestamp_unix_ms: u64) -> StreamEventEnvelope {
    with_pre_serialized_json(StreamEventEnvelope {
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
        serialized_json: Arc::clone(&EMPTY_SERIALIZED_JSON),
        sse_frame: Bytes::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::{
        EventBus, ReplayResult, StreamEventEnvelope, heartbeat_event, resync_required_event,
    };

    #[test]
    fn publish_scoped_pre_serializes_wire_json_omitting_session_key() {
        let bus = EventBus::new(16);
        let seq = bus.publish_scoped(
            "simulation.completed",
            1_795_876_200_000,
            Some(String::from("0xplan")),
            Some(String::from("0xexec")),
            Some(String::from("secret-session-slot")),
            serde_json::json!({ "ok": true }),
        );
        assert_eq!(seq, 1, "first sequence id must be 1");

        let snap = bus.snapshot();
        let Some(ev) = snap.first() else {
            assert!(!snap.is_empty(), "snapshot must contain published event");
            return;
        };
        assert!(
            !ev.serialized_json.is_empty(),
            "published event must pre-populate serialized_json"
        );
        assert!(
            !ev.serialized_json.contains("secret-session-slot"),
            "pre-serialized JSON must NEVER leak session_key"
        );
        assert_eq!(
            serde_json::to_string(ev.as_ref()).ok().as_deref(),
            Some(ev.serialized_json.as_ref()),
            "pre-serialized JSON must match serde_json::to_string byte-for-byte"
        );
        let expected_sse = format!(
            "id: {}\nevent: {}\ndata: {}\n\n",
            ev.seq, ev.event, ev.serialized_json
        );
        assert_eq!(
            ev.sse_frame_bytes().as_ref(),
            expected_sse.as_bytes(),
            "pre-formatted sse_frame_bytes must match canonical SSE framing byte-for-byte"
        );

        // Round-trip deserialization ignores `serialized_json` and `sse_frame` in PartialEq.
        let parsed: Option<StreamEventEnvelope> =
            serde_json::from_str(ev.serialized_json.as_ref()).ok();
        let mut expected_no_session = (**ev).clone();
        expected_no_session.session_key = None;
        assert_eq!(
            parsed,
            Some(expected_no_session),
            "deserialized envelope must equal published wire fields"
        );
    }

    #[test]
    fn heartbeat_and_resync_events_pre_serialize_wire_json() {
        let hb = heartbeat_event(7, 1_795_876_200_000);
        assert_eq!(
            serde_json::to_string(&hb).ok().as_deref(),
            Some(hb.serialized_json.as_ref()),
            "heartbeat_event serialized_json must match serde_json::to_string"
        );
        assert_eq!(
            hb.sse_frame_bytes().as_ref(),
            format!("id: 7\nevent: heartbeat\ndata: {}\n\n", hb.serialized_json).as_bytes(),
            "heartbeat_event sse_frame_bytes must match exact SSE format"
        );
        let resync = resync_required_event(4, 5, 1_795_876_201_000);
        assert_eq!(
            serde_json::to_string(&resync).ok().as_deref(),
            Some(resync.serialized_json.as_ref()),
            "resync_required_event serialized_json must match serde_json::to_string"
        );
        assert_eq!(
            resync.sse_frame_bytes().as_ref(),
            format!(
                "id: 4\nevent: stream.resync_required\ndata: {}\n\n",
                resync.serialized_json
            )
            .as_bytes(),
            "resync_required_event sse_frame_bytes must match exact SSE format"
        );
    }

    #[test]
    fn binary_search_replay_handles_eviction_boundaries_and_session_scoping() {
        let bus = EventBus::new(16);
        // Empty ring returns empty Events.
        assert_eq!(
            bus.replay_since(0),
            ReplayResult::Events(Vec::new()),
            "empty bus replay_since(0) must return empty"
        );
        assert_eq!(
            bus.replay_since_for_session(5, "sess-a"),
            ReplayResult::Events(Vec::new()),
            "empty bus replay_since_for_session must return empty"
        );

        // Publish 24 events into 16-slot ring -> seq 1..=8 evicted, seq 9..=24 retained.
        for i in 1u64..=24 {
            let session = match i % 3 {
                0 => None,
                1 => Some(String::from("sess-a")),
                _ => Some(String::from("sess-b")),
            };
            let seq = bus.publish_scoped(
                "indexer.progress",
                1_795_876_200_000 + i,
                None,
                None,
                session,
                serde_json::json!({ "i": i }),
            );
            assert_eq!(seq, i, "sequence numbers must be strictly sequential");
        }

        // Exact evicted boundary: cursor 7 -> 7 + 1 = 8 < 9 (oldest) -> ResyncRequired.
        match bus.replay_since_for_session(7, "sess-a") {
            ReplayResult::ResyncRequired {
                oldest_available_seq,
                tail,
            } => {
                assert_eq!(oldest_available_seq, 9, "oldest retained seq must be 9");
                assert!(
                    tail.iter().all(|ev| ev.is_visible_to_session("sess-a")),
                    "resync tail must strictly respect session scoping"
                );
                assert!(
                    !tail
                        .iter()
                        .any(|ev| ev.session_key.as_deref() == Some("sess-b")),
                    "sess-b events must never leak to sess-a"
                );
            }
            ReplayResult::Events(_) => {
                assert_eq!(7u64, 8u64, "cursor 7 must trigger ResyncRequired");
            }
        }

        // Exact non-evicted boundary: cursor 8 -> 8 + 1 == 9 -> Events(9..=24) filtered for sess-a.
        match bus.replay_since_for_session(8, "sess-a") {
            ReplayResult::Events(events) => {
                let seqs: Vec<u64> = events.iter().map(|e| e.seq).collect();
                let expected: Vec<u64> = (9u64..=24).filter(|n| n % 3 != 2).collect();
                assert_eq!(
                    seqs, expected,
                    "cursor 8 must replay all sess-a & global events from seq 9..=24"
                );
            }
            ReplayResult::ResyncRequired { .. } => {
                assert_eq!(8u64, 9u64, "cursor 8 must NOT trigger ResyncRequired");
            }
        }

        // Mid-ring cursor 20 -> strictly > 20 (21, 22, 23, 24), excluding sess-b (23).
        match bus.replay_since_for_session(20, "sess-a") {
            ReplayResult::Events(events) => {
                let seqs: Vec<u64> = events.iter().map(|e| e.seq).collect();
                assert_eq!(
                    seqs,
                    vec![21, 22, 24],
                    "binary search must return strictly seq > 20 visible to sess-a"
                );
            }
            ReplayResult::ResyncRequired { .. } => {
                assert_eq!(20u64, 9u64, "cursor 20 must return Events");
            }
        }

        // Caught-up cursor 24 and future cursor 99 -> empty Events.
        assert_eq!(
            bus.replay_since(24),
            ReplayResult::Events(Vec::new()),
            "cursor at latest_seq must return empty Events"
        );
        assert_eq!(
            bus.replay_since(99),
            ReplayResult::Events(Vec::new()),
            "cursor past latest_seq must return empty Events"
        );
    }

    #[test]
    fn limited_replay_counts_only_visible_events_and_the_resync_notice() {
        let bus = EventBus::new(16);
        for seq in 1..=24 {
            let owner = (seq == 9).then(|| String::from("other"));
            bus.publish_scoped("plan", seq, None, None, owner, serde_json::Value::Null);
        }
        // Sequence 9 is retained but private. An older cursor than 8 needs a resync.
        for (cursor, max, resync, expected) in [
            (0, 0, false, vec![10]),
            (7, 0, true, vec![]),
            (7, 1, true, vec![]),
            (7, 2, true, vec![10]),
            (8, 2, false, vec![10, 11]),
            (23, usize::MAX, false, vec![24]),
            (u64::MAX, 1, false, vec![]),
        ] {
            let replay = bus.replay_for_session_with_limit(cursor, "owner", Some(max));
            let events = match replay {
                ReplayResult::Events(events) => {
                    assert!(!resync);
                    events
                }
                ReplayResult::ResyncRequired {
                    oldest_available_seq,
                    tail,
                } => {
                    assert!(resync);
                    assert_eq!(oldest_available_seq, 9);
                    tail
                }
            };
            assert_eq!(events.iter().map(|ev| ev.seq).collect::<Vec<_>>(), expected);
        }
    }

    #[test]
    fn publish_sanitizes_crlf_in_sse_event_topic_name() {
        let bus = EventBus::new(16);
        let seq_crlf = bus.publish(
            "bad\r\ntopic",
            1_795_876_300_000,
            None,
            None,
            serde_json::json!({"ok": 1}),
        );
        let snap = bus.snapshot();
        let Some(last) = snap.last() else {
            assert!(!snap.is_empty(), "snapshot must contain published event");
            return;
        };
        assert_eq!(last.seq, seq_crlf, "last event must match published seq");
        let frame_bytes = last.sse_frame_bytes();
        let frame_str = core::str::from_utf8(frame_bytes.as_ref()).unwrap_or("");
        assert!(
            frame_str.contains("\nevent: badtopic\n"),
            "CR/LF must be stripped from SSE event header line: {frame_str}"
        );
        assert_eq!(
            serde_json::to_string(last.as_ref()).ok().as_deref(),
            Some(last.serialized_json.as_ref()),
            "serialized_json must still match serde_json::to_string byte-for-byte"
        );
    }
}
