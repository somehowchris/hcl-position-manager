//! Real-time streaming endpoints (`SPEC-09 §4.5`):
//! - `GET /v1/events`: Server-Sent Events (SSE) with monotonic `id:` sequence numbers, bounded
//!   ring-buffer `Last-Event-ID` replay (`stream.resync_required` on eviction), query filters,
//!   `Cache-Control: no-cache`, `X-Accel-Buffering: no`, and 15s keepalive heartbeats.
//! - `GET /v1/ws`: WebSocket telemetry & low-latency live HCL editor check channel (1 MiB frame
//!   limit, zero `dyn`).

#![expect(
    unused_qualifications,
    reason = "utoipa::path params macro generates qualified extractor paths in __path_* helper structs"
)]

use std::collections::VecDeque;
use std::convert::Infallible;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade, close_code};
use axum::extract::{Extension, Query, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use futures_util::{FutureExt as _, SinkExt as _, StreamExt as _, stream};
use hpm_domain::DiagCode;
use hpm_hcl::{CompileMode, compile_str};
use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, watch};
use tokio::time::{Instant as TokioInstant, Interval, MissedTickBehavior};
use utoipa::{IntoParams, ToSchema};

use crate::WsMode;
use crate::dto::CompileResponse;
use crate::error::{ApiError, ProblemDetailsDto};
use crate::events::{ReplayResult, StreamEventEnvelope, heartbeat_event, resync_required_event};
use crate::handlers::extract_trace_id;
use crate::state::{
    ApiState, CachedCompileArtifact, MAX_COMPILE_CACHE_ENTRY_BYTES, MietteRenderMode,
    outcome_has_live_file_dependencies,
};
use crate::telemetry::{AuthenticatedSession, TraceContext, now_unix_ms};

const LAST_EVENT_ID_HEADER: HeaderName = HeaderName::from_static("last-event-id");
const X_ACCEL_BUFFERING_HEADER: HeaderName = HeaderName::from_static("x-accel-buffering");
const SSE_KEEPALIVE_COMMENT: &[u8] = b": keepalive\n\n";
const WS_LIVE_BATCH_FRAMES: usize = 32;
const WS_LIVE_FLUSH_BYTES: usize = 4 * 1024;

/// Query parameters scoping `GET /v1/events` SSE stream subscriptions.
#[derive(Clone, Debug, Default, Deserialize, IntoParams)]
pub struct EventsQuery {
    /// Optional topic filter (e.g., `"simulation.completed"`, `"plan.created"`).
    pub topic: Option<String>,
    /// Optional `plan_id` scope filter.
    pub plan_id: Option<String>,
    /// Optional `run_id` / `execution_id` scope filter.
    pub run_id: Option<String>,
    /// Optional query fallback for `Last-Event-ID` when header cannot be set by browser `EventSource`.
    pub last_event_id: Option<u64>,
    /// Optional bounded event limit (useful for finite smoke tests; omit for continuous stream).
    pub max_events: Option<usize>,
}

/// Inbound WebSocket command accepted by `GET /v1/ws`.
#[derive(Clone, Debug, Deserialize, ToSchema)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
#[non_exhaustive]
pub enum WsClientCommand {
    /// Heartbeat ping expecting a `pong` telemetry frame.
    Ping,
    /// Low-latency live Stage-1 HCL check (`<30ms` diagnostic feedback for Score Editor).
    CheckHcl {
        /// Optional logical filename.
        #[serde(default)]
        path: Option<String>,
        /// HCL strategy source text.
        source: String,
    },
    /// Request replay of recent events strictly after `since_seq`.
    Replay {
        /// Sequence number cursor.
        since_seq: u64,
    },
}

/// Outbound WebSocket frame emitted by `GET /v1/ws`.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
#[non_exhaustive]
pub enum WsServerMessage {
    /// Initial handshake greeting with current latest sequence ID.
    Connected {
        /// Highest published sequence number at connect time.
        latest_seq: u64,
    },
    /// Heartbeat pong reply.
    Pong {
        /// Server timestamp in Unix milliseconds.
        timestamp_unix_ms: u64,
    },
    /// Live HCL compilation diagnostic result.
    CheckResult {
        /// Complete [`CompileResponse`] with structured spans & quick-fixes.
        result: Box<CompileResponse>,
    },
    /// Live or replayed telemetry event envelope.
    Event {
        /// Canonical [`StreamEventEnvelope`].
        envelope: Box<StreamEventEnvelope>,
    },
    /// Structured WebSocket command error.
    Error {
        /// Canonical `HPM-*` error code.
        code: String,
        /// Human-readable error detail.
        message: String,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HeartbeatActivity {
    Idle,
    Active,
}

/// Zero-`dyn`, zero-copy SSE stream state pulling shared pre-formatted `Bytes` frames directly
/// from `EventBus` via `try_recv()` fast-path + `tokio::select!` without a per-client
/// `tokio::spawn` task, `mpsc` channel, or `ReusableBoxFuture` wrapper.
struct SseStreamState {
    state: ApiState,
    session_key: String,
    query: EventsQuery,
    pending: VecDeque<Bytes>,
    live_rx: broadcast::Receiver<Arc<StreamEventEnvelope>>,
    shutdown: Option<watch::Sender<()>>,
    heartbeat: Interval,
    activity: HeartbeatActivity,
    last_sent_seq: u64,
    sent_count: usize,
    opening_comment: bool,
    done: bool,
}

impl Drop for SseStreamState {
    fn drop(&mut self) {
        self.state.metrics().adjust_sse_clients(-1);
    }
}

impl SseStreamState {
    fn record_event_sent(&mut self) {
        self.sent_count = self.sent_count.saturating_add(1);
        if self
            .query
            .max_events
            .is_some_and(|max| self.sent_count >= max)
        {
            self.done = true;
        }
    }

    async fn next_frame(&mut self) -> Option<Result<Bytes, Infallible>> {
        if self.done {
            return None;
        }
        if let Some(frame) = self.pending.pop_front() {
            self.record_event_sent();
            self.activity = HeartbeatActivity::Active;
            return Some(Ok(frame));
        }

        // Synchronous `try_recv` fast path: lets Hyper pull burst-queued `Bytes` chunks into its
        // vectored write buffer without async `select!` or boxed future overhead.
        loop {
            // Drain the finite replay above, but don't let a busy live feed delay shutdown.
            if self.shutdown.as_ref().is_some_and(watch::Sender::is_closed) {
                return None;
            }
            if std::mem::take(&mut self.opening_comment) {
                return Some(Ok(Bytes::from_static(SSE_KEEPALIVE_COMMENT)));
            }
            match self.live_rx.try_recv() {
                Ok(ev) => {
                    if ev.seq <= self.last_sent_seq
                        || !ev.is_visible_to_session(self.session_key.as_str())
                        || !matches_query(ev.as_ref(), &self.query)
                    {
                        continue;
                    }
                    self.last_sent_seq = ev.seq;
                    self.record_event_sent();
                    self.activity = HeartbeatActivity::Active;
                    return Some(Ok(ev.sse_frame_bytes()));
                }
                Err(broadcast::error::TryRecvError::Lagged(_)) => {
                    let latest = self.state.events().latest_seq();
                    let resync = resync_required_event(latest, latest, now_unix_ms());
                    self.record_event_sent();
                    self.activity = HeartbeatActivity::Active;
                    return Some(Ok(resync.sse_frame_bytes()));
                }
                Err(broadcast::error::TryRecvError::Closed) => {
                    self.done = true;
                    return None;
                }
                Err(broadcast::error::TryRecvError::Empty) => break,
            }
        }

        loop {
            tokio::select! {
                biased;
                () = async {
                    match &self.shutdown {
                        Some(signal) => signal.closed().await,
                        None => std::future::pending().await,
                    }
                } => return None,
                recv = self.live_rx.recv() => {
                    match recv {
                        Ok(ev) => {
                            if ev.seq <= self.last_sent_seq
                                || !ev.is_visible_to_session(self.session_key.as_str())
                                || !matches_query(ev.as_ref(), &self.query)
                            {
                                continue;
                            }
                            self.last_sent_seq = ev.seq;
                            self.record_event_sent();
                            self.activity = HeartbeatActivity::Active;
                            return Some(Ok(ev.sse_frame_bytes()));
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => {
                            let latest = self.state.events().latest_seq();
                            let resync = resync_required_event(latest, latest, now_unix_ms());
                            self.record_event_sent();
                            self.activity = HeartbeatActivity::Active;
                            return Some(Ok(resync.sse_frame_bytes()));
                        }
                        Err(broadcast::error::RecvError::Closed) => {
                            self.done = true;
                            return None;
                        }
                    }
                }
                _ = self.heartbeat.tick() => {
                    let hb = heartbeat_event(self.state.events().latest_seq(), now_unix_ms());
                    if self.activity == HeartbeatActivity::Idle {
                        self.pending.push_back(hb.sse_frame_bytes());
                        return Some(Ok(Bytes::from_static(SSE_KEEPALIVE_COMMENT)));
                    }
                    self.activity = HeartbeatActivity::Idle;
                    self.record_event_sent();
                    return Some(Ok(hb.sse_frame_bytes()));
                }
            }
        }
    }
}

/// Server-Sent Events (SSE) telemetry stream (`GET /v1/events`).
///
/// Supports resumable `Last-Event-ID` replay from the bounded 1024-event ring buffer, emitting
/// `stream.resync_required` if the cursor fell behind evicted events, plus `15s` keepalives and
/// proxy-safe unbuffered headers (`Cache-Control: no-cache`, `X-Accel-Buffering: no`).
#[utoipa::path(
    get,
    path = "/v1/events",
    tag = "streaming",
    params(EventsQuery),
    responses(
        (status = 200, description = "text/event-stream Server-Sent Events telemetry stream", content_type = "text/event-stream", body = String)
    )
)]
pub async fn get_events_sse(
    state: State<ApiState>,
    session_ext: Option<Extension<AuthenticatedSession>>,
    headers: HeaderMap,
    query: Query<EventsQuery>,
) -> Response {
    events_response(state, session_ext, &headers, query, None)
}

pub(crate) fn events_response(
    State(state): State<ApiState>,
    session_ext: Option<Extension<AuthenticatedSession>>,
    headers: &HeaderMap,
    Query(query): Query<EventsQuery>,
    shutdown: Option<watch::Sender<()>>,
) -> Response {
    let session_key =
        session_ext.map_or_else(|| String::from("unscoped"), |Extension(s)| s.session_key);
    let header_cursor = headers
        .get(&LAST_EVENT_ID_HEADER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok());
    let last_event_id = header_cursor.or(query.last_event_id);

    // Subscribe to live broadcast BEFORE reading ring buffer so zero events are lost between
    // replay and live tailing!
    let live_rx = state.events().subscribe();
    let replay_opt = last_event_id.map(|cursor| {
        state
            .events()
            .replay_since_for_session(cursor, session_key.as_str())
    });
    let heartbeat_dur = state.config().sse_heartbeat();

    let mut pending = VecDeque::new();
    let mut last_sent_seq = last_event_id.unwrap_or(0);

    if let Some(replay) = replay_opt {
        match replay {
            ReplayResult::Events(missed) => {
                for ev in missed {
                    if !matches_query(ev.as_ref(), &query) {
                        continue;
                    }
                    last_sent_seq = last_sent_seq.max(ev.seq);
                    pending.push_back(ev.sse_frame_bytes());
                    if query.max_events.is_some_and(|max| pending.len() >= max) {
                        break;
                    }
                }
            }
            ReplayResult::ResyncRequired {
                oldest_available_seq,
                tail,
            } => {
                let resync = resync_required_event(
                    oldest_available_seq.saturating_sub(1),
                    oldest_available_seq,
                    now_unix_ms(),
                );
                pending.push_back(resync.sse_frame_bytes());
                if query.max_events.is_none_or(|max| pending.len() < max) {
                    for ev in tail {
                        if !matches_query(ev.as_ref(), &query) {
                            continue;
                        }
                        last_sent_seq = last_sent_seq.max(ev.seq);
                        pending.push_back(ev.sse_frame_bytes());
                        if query.max_events.is_some_and(|max| pending.len() >= max) {
                            break;
                        }
                    }
                }
            }
        }
    } else {
        // Fresh connection without Last-Event-ID: emit an immediate heartbeat frame with current seq.
        let hb = heartbeat_event(state.events().latest_seq(), now_unix_ms());
        pending.push_back(hb.sse_frame_bytes());
    }

    reset_workbench_cursor(&state, headers, &query, &mut pending, &mut last_sent_seq);
    let mut heartbeat =
        tokio::time::interval_at(TokioInstant::now() + heartbeat_dur, heartbeat_dur);
    heartbeat.set_missed_tick_behavior(MissedTickBehavior::Delay);

    state.metrics().adjust_sse_clients(1);
    let stream_state = Box::new(SseStreamState {
        // Next.js waits for a body chunk to flush headers. On a continuous
        // reconnect with no replay, open EventSource now without advancing
        // the cursor. A cursor beyond the head may indicate a server restart,
        // so leave that case to the next heartbeat.
        opening_comment: pending.is_empty()
            && query.max_events.is_none()
            && last_sent_seq <= state.events().latest_seq(),
        state,
        session_key,
        query,
        pending,
        live_rx,
        shutdown,
        heartbeat,
        activity: HeartbeatActivity::Idle,
        last_sent_seq,
        sent_count: 0,
        done: false,
    });
    let stream = stream::unfold(stream_state, |mut st| async move {
        let item = st.next_frame().await?;
        Some((item, st))
    });

    let mut resp = (StatusCode::OK, Body::from_stream(stream)).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream"),
    );
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-cache, no-transform"),
    );
    resp.headers_mut()
        .insert(X_ACCEL_BUFFERING_HEADER, HeaderValue::from_static("no"));
    resp
}

fn reset_workbench_cursor(
    state: &ApiState,
    headers: &HeaderMap,
    query: &EventsQuery,
    pending: &mut VecDeque<Bytes>,
    last_sent_seq: &mut u64,
) {
    // The workbench can reconnect after a daemon restart. Tell it to
    // re-read the snapshot immediately instead of suppressing all new
    // events through the old cursor. The live receiver is already attached.
    if pending.is_empty()
        && query.max_events.is_none()
        && query.topic.is_none()
        && query.plan_id.is_none()
        && query.run_id.is_none()
        && !headers.contains_key(&LAST_EVENT_ID_HEADER)
        && headers
            .get("x-hpm-resync-if-ahead")
            .is_some_and(|value| value == "1")
    {
        let latest = state.events().latest_seq();
        if *last_sent_seq > latest {
            *last_sent_seq = latest;
            let reset = crate::events::reset_cursor_event(latest, now_unix_ms());
            pending.push_back(reset.sse_frame_bytes());
        }
    }
}

fn matches_query(ev: &StreamEventEnvelope, q: &EventsQuery) -> bool {
    if let Some(topic) = q.topic.as_deref()
        && ev.event != topic
    {
        return false;
    }
    if let Some(plan_id) = q.plan_id.as_deref()
        && ev.plan_id.as_deref() != Some(plan_id)
    {
        return false;
    }
    if let Some(run_id) = q.run_id.as_deref()
        && ev.run_id.as_deref() != Some(run_id)
    {
        return false;
    }
    true
}

/// Zero-copy borrowed serialization mirror of [`WsServerMessage`] for WebSocket fanout and
/// replay without copying [`StreamEventEnvelope`] or [`CompileResponse`] payloads.
#[derive(Debug, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum WsServerMessageRef<'a> {
    Connected { latest_seq: u64 },
    Pong { timestamp_unix_ms: u64 },
    CheckResult { result: &'a CompileResponse },
    Event { envelope: &'a StreamEventEnvelope },
    Error { code: &'a str, message: &'a str },
}

/// Encodes a WebSocket `event` frame reusing `ev.serialized_json` when pre-serialized (O(1)
/// zero-reserialization fanout), falling back to borrowed [`WsServerMessageRef::Event`].
fn encode_ws_event_frame(ev: &StreamEventEnvelope) -> Result<String, serde_json::Error> {
    if !ev.serialized_json.is_empty() {
        const PREFIX: &str = r#"{"type":"event","envelope":"#;
        let mut frame = String::with_capacity(
            PREFIX
                .len()
                .saturating_add(ev.serialized_json.len())
                .saturating_add(1),
        );
        frame.push_str(PREFIX);
        frame.push_str(ev.serialized_json.as_ref());
        frame.push('}');
        return Ok(frame);
    }
    serde_json::to_string(&WsServerMessageRef::Event { envelope: ev })
}

/// WebSocket live telemetry & HCL editor check endpoint (`GET /v1/ws`).
///
/// Strictly enforces Cross-Site WebSocket Hijacking (CSWSH) protection (`Minor 2`): an `Origin`
/// header is MANDATORY and MUST exactly match an entry in `ApiConfig::allowed_origins`, or the
/// upgrade is rejected fail-closed with HTTP `403 Forbidden` RFC 9457 `application/problem+json`
/// (`HPM-E5005`).
///
/// # Errors
///
/// Returns [`ApiError::Forbidden`] if the `Origin` header is missing, malformed, or not present
/// in the server's configured `allowed_origins` allowlist.
#[utoipa::path(
    get,
    path = "/v1/ws",
    tag = "streaming",
    responses(
        (status = 101, description = "Upgraded to WebSocket telemetry and live HCL editor channel"),
        (status = 403, description = "Missing or disallowed Origin rejected for CSWSH protection", body = ProblemDetailsDto)
    )
)]
pub async fn get_ws(
    state: State<ApiState>,
    headers: HeaderMap,
    ext: Option<Extension<TraceContext>>,
    session_ext: Option<Extension<AuthenticatedSession>>,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    websocket_response(
        state,
        &headers,
        ext.as_ref(),
        session_ext,
        ws,
        None,
        WsMode::Default,
    )
}

pub(crate) fn websocket_response(
    State(state): State<ApiState>,
    headers: &HeaderMap,
    ext: Option<&Extension<TraceContext>>,
    session_ext: Option<Extension<AuthenticatedSession>>,
    ws: WebSocketUpgrade,
    mut shutdown: Option<watch::Receiver<bool>>,
    mode: WsMode,
) -> Result<Response, ApiError> {
    let Some(origin_header) = headers.get(header::ORIGIN) else {
        return Err(ApiError::Forbidden {
            diag_code: DiagCode::E5005,
            title: "Missing WebSocket Origin Header",
            detail: String::from(
                "WebSocket upgrade strictly requires an `Origin` header matching server allowed_origins (CSWSH protection)",
            ),
            instance: String::from("/v1/ws"),
            trace_id: extract_trace_id(ext),
        });
    };
    let Ok(origin) = origin_header.to_str() else {
        return Err(ApiError::Forbidden {
            diag_code: DiagCode::E5005,
            title: "Cross-Origin WebSocket Rejected",
            detail: String::from("malformed non-ASCII `Origin` header on WebSocket upgrade"),
            instance: String::from("/v1/ws"),
            trace_id: extract_trace_id(ext),
        });
    };
    let allowed = state
        .config()
        .allowed_origins
        .iter()
        .any(|candidate| candidate.as_str() == origin);
    if !allowed {
        return Err(ApiError::Forbidden {
            diag_code: DiagCode::E5005,
            title: "Cross-Origin WebSocket Rejected",
            detail: format!(
                "WebSocket `Origin` `{origin}` is not present in server allowed_origins allowlist"
            ),
            instance: String::from("/v1/ws"),
            trace_id: extract_trace_id(ext),
        });
    }
    let session_key =
        session_ext.map_or_else(|| String::from("unscoped"), |Extension(s)| s.session_key);
    let max_bytes = state.config().ws_max_message_bytes;
    Ok(ws
        // Telemetry subscribers often send only small pings or replay commands.
        // Keep the initial per-connection read buffer small. Larger HCL requests
        // are assembled across reads up to the configured message limit.
        .read_buffer_size(8 * 1024)
        .max_message_size(max_bytes)
        .on_upgrade(move |mut socket| async move {
            // Feed the socket directly. A split sink could still have a frame in
            // its own slot when reading a peer close disables further writes.
            let handler = handle_ws_socket(&mut socket, state, session_key, mode);
            let Some(signal) = &mut shutdown else {
                return handler.await;
            };
            // Race the whole handler, including a blocked replay. Check the
            // current value first in case shutdown won before the upgrade.
            tokio::select! {
                biased;
                _ = signal.wait_for(|stop| *stop) => {}
                () = handler => return,
            }
            // Poll once: never wait for a stalled reader or a close handshake.
            let close = CloseFrame {
                code: close_code::AWAY,
                reason: "server shutdown".into(),
            };
            let _ = socket.send(Message::Close(Some(close))).now_or_never();
        }))
}

// With TCP_NODELAY each flush can cost a segment. Only expand a batch if
// two ordinary groups are already queued. The 7 KiB threshold applies to
// JSON bytes. The last frame can take the group over the threshold.
fn next_live_batch(mode: WsMode, pending: usize) -> (usize, usize) {
    const BACKLOG: usize = 2 * WS_LIVE_BATCH_FRAMES;
    if matches!(mode, WsMode::LoopbackNoDelay) && pending >= BACKLOG {
        (BACKLOG, 7 * 1024)
    } else {
        (pending.min(WS_LIVE_BATCH_FRAMES), WS_LIVE_FLUSH_BYTES)
    }
}

struct WsLiveBatch {
    remaining: usize,
    flush_bytes: usize,
    queued_bytes: usize,
}

impl WsLiveBatch {
    fn new(mode: WsMode, pending: usize) -> Self {
        let (remaining, flush_bytes) = next_live_batch(mode, pending);
        Self {
            remaining,
            flush_bytes,
            queued_bytes: 0,
        }
    }

    // A filtered event contributes zero bytes but consumes a snapshot slot.
    // Include the frame crossing the byte threshold in the current flush.
    #[must_use]
    const fn record(&mut self, bytes: usize) -> bool {
        self.remaining = self.remaining.saturating_sub(1);
        self.queued_bytes = self.queued_bytes.saturating_add(bytes);
        self.queued_bytes != 0
            && (self.remaining == 0
                || self.queued_bytes >= self.flush_bytes
                || bytes >= WS_LIVE_FLUSH_BYTES)
    }
}

async fn handle_ws_socket(
    socket: &mut WebSocket,
    state: ApiState,
    session_key: String,
    mode: WsMode,
) {
    struct WsClientGuard {
        state: ApiState,
    }
    impl Drop for WsClientGuard {
        fn drop(&mut self) {
            self.state.metrics().adjust_ws_clients(-1);
        }
    }
    state.metrics().adjust_ws_clients(1);
    let guard = WsClientGuard { state };

    let mut live_rx = guard.state.events().subscribe();

    let hello = WsServerMessageRef::Connected {
        latest_seq: guard.state.events().latest_seq(),
    };
    if send_ws_json(socket, &hello).await.is_err() {
        return;
    }

    // Flush the first live event immediately. After each flush, batch only the
    // frames already waiting at that instant. Keep polling for commands between
    // frames, and send any pending telemetry before handling a command.
    let mut batch = WsLiveBatch::new(mode, 0);
    loop {
        tokio::select! {
            inbound = socket.next() => {
                let Some(Ok(message)) = inbound else { break };
                // Axum queues pong and close replies on read. Flush them once,
                // after any pending telemetry and before handling commands.
                if (batch.queued_bytes != 0 || matches!(message, Message::Ping(_) | Message::Close(_)))
                    && socket.flush().await.is_err()
                {
                    break;
                }
                batch = WsLiveBatch::new(mode, 0);
                match message {
                    Message::Text(text) => {
                        if handle_ws_command(
                            &guard.state,
                            session_key.as_str(),
                            text.as_str(),
                            socket,
                        )
                        .await
                        .is_err()
                        {
                            return;
                        }
                    }
                    Message::Close(_) => break,
                    Message::Binary(_) | Message::Ping(_) | Message::Pong(_) => {}
                }
            }
            event = live_rx.recv() => {
                match event {
                    Ok(ev) => {
                        let bytes = if ev.is_visible_to_session(session_key.as_str()) {
                            let Ok(bytes) = feed_ws_event(socket, &ev).await else { break };
                            bytes
                        } else {
                            0
                        };
                        if batch.record(bytes) {
                            if socket.flush().await.is_err() {
                                break;
                            }
                            batch = WsLiveBatch::new(mode, live_rx.len());
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        batch = WsLiveBatch::new(mode, 0);
                        let latest = guard.state.events().latest_seq();
                        let envelope = resync_required_event(latest, latest, now_unix_ms());
                        if send_ws_event(socket, &envelope).await.is_err() {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    }
}

async fn handle_ws_check_hcl(
    state: &ApiState,
    session_key: &str,
    path: Option<String>,
    source: String,
    sender: &mut WebSocket,
) -> Result<(), ()> {
    let path_str = path.as_deref().unwrap_or("editor.hcl");
    let empty_bindings = std::collections::BTreeMap::new();
    let cache_key =
        (!state.compile_may_read_live_files(source.as_str(), &empty_bindings, CompileMode::Check))
            .then(|| {
                state.compile_cache_key(
                    session_key,
                    path_str,
                    source.as_str(),
                    &empty_bindings,
                    CompileMode::Check,
                )
            });
    if let Some(ref key) = cache_key
        && let Some(cached) = state.get_cached_compile(key)
    {
        let frame = cached.check_frame().ok_or(())?;
        return sender.send(Message::Text(frame)).await.map_err(|_| ());
    }
    let Some(permit) = state.acquire_cpu_permit().await else {
        return send_ws_json(
            sender,
            &WsServerMessageRef::Error {
                code: "HPM-E8001",
                message: "API CPU work queue unavailable",
            },
        )
        .await;
    };
    let worker_state = state.share();
    let Ok(frame) = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let p = path.as_deref().unwrap_or("editor.hcl");
        let opts = worker_state.base_compile_options(CompileMode::Check);
        let outcome = compile_str(
            p,
            source.as_str(),
            Some(worker_state.runtime().registry()),
            opts,
        );
        let live_file_dep = outcome_has_live_file_dependencies(
            &outcome,
            source.as_str(),
            opts.contracts_dir.as_deref(),
        );
        let Some(key) =
            cache_key.filter(|_| !live_file_dep && source.len() <= MAX_COMPILE_CACHE_ENTRY_BYTES)
        else {
            let result = CompileResponse::from_outcome(&outcome, source.as_str(), None);
            return serde_json::to_string(&WsServerMessageRef::CheckResult { result: &result })
                .ok()
                .map(Into::into);
        };
        let artifact = Arc::new(CachedCompileArtifact::from_outcome(
            outcome,
            p,
            source.as_str(),
            0,
            MietteRenderMode::Disabled,
        ));
        let frame = artifact.check_frame();
        let _ = worker_state.insert_cached_compile(key, artifact);
        frame
    })
    .await
    else {
        return send_ws_json(
            sender,
            &WsServerMessageRef::Error {
                code: "HPM-E8001",
                message: "live HCL check worker failed",
            },
        )
        .await;
    };
    sender
        .send(Message::Text(frame.ok_or(())?))
        .await
        .map_err(|_| ())
}

async fn handle_ws_command(
    state: &ApiState,
    session_key: &str,
    raw: &str,
    sender: &mut WebSocket,
) -> Result<(), ()> {
    let parsed: Result<WsClientCommand, _> = serde_json::from_str(raw);
    match parsed {
        Ok(WsClientCommand::Ping) => {
            send_ws_json(
                sender,
                &WsServerMessageRef::Pong {
                    timestamp_unix_ms: now_unix_ms(),
                },
            )
            .await
        }
        Ok(WsClientCommand::CheckHcl { path, source }) => {
            handle_ws_check_hcl(state, session_key, path, source, sender).await
        }
        Ok(WsClientCommand::Replay { since_seq }) => {
            let events = match state
                .events()
                .replay_since_for_session(since_seq, session_key)
            {
                ReplayResult::Events(events) => events,
                ReplayResult::ResyncRequired {
                    oldest_available_seq,
                    tail,
                } => {
                    let resync = resync_required_event(
                        oldest_available_seq.saturating_sub(1),
                        oldest_available_seq,
                        now_unix_ms(),
                    );
                    feed_ws_event(sender, &resync).await?;
                    tail
                }
            };
            // Keep one message per event. Each feed awaits sink readiness, so large
            // replays drain through the socket's write buffer under backpressure.
            for ev in &events {
                feed_ws_event(sender, ev).await?;
            }
            sender.flush().await.map_err(|_| ())
        }
        Err(err) => {
            let message = format!("invalid WebSocket command JSON: {err}");
            send_ws_json(
                sender,
                &WsServerMessageRef::Error {
                    code: "HPM-E1003",
                    message: message.as_str(),
                },
            )
            .await
        }
    }
}

async fn send_ws_event(sender: &mut WebSocket, ev: &StreamEventEnvelope) -> Result<(), ()> {
    feed_ws_event(sender, ev).await?;
    sender.flush().await.map_err(|_| ())
}

async fn feed_ws_event(sender: &mut WebSocket, ev: &StreamEventEnvelope) -> Result<usize, ()> {
    let text = encode_ws_event_frame(ev).map_err(|_| ())?;
    let bytes = text.len();
    sender
        .feed(Message::Text(text.into()))
        .await
        .map_err(|_| ())?;
    Ok(bytes)
}

async fn send_ws_json(sender: &mut WebSocket, msg: &WsServerMessageRef<'_>) -> Result<(), ()> {
    let text = serde_json::to_string(msg).map_err(|_| ())?;
    sender
        .send(Message::Text(text.into()))
        .await
        .map_err(|_| ())
}

#[cfg(test)]
#[tokio::test]
async fn workbench_resets_a_cursor_beyond_the_head_and_follows_the_new_sequence() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let runtime = hpm_runtime::RuntimeConfig::strict_defaults(crate::default_base_usdc())
        .expect("runtime config");
    let state = ApiState::from_workspace(&root, crate::ApiConfig::default(), runtime)
        .expect("load workspace");
    let subscribe = |headers: &HeaderMap, max_events, topic| {
        events_response(
            State(state.share()),
            None,
            headers,
            Query(EventsQuery {
                last_event_id: Some(4),
                max_events,
                topic,
                ..EventsQuery::default()
            }),
            None,
        )
        .into_body()
        .into_data_stream()
    };

    let mut headers = HeaderMap::new();
    assert!(
        subscribe(&headers, None, None)
            .next()
            .now_or_never()
            .is_none()
    );
    headers.insert("x-hpm-resync-if-ahead", HeaderValue::from_static("1"));
    assert!(
        subscribe(&headers, Some(1), None)
            .next()
            .now_or_never()
            .is_none()
    );
    assert!(
        subscribe(&headers, None, Some(String::from("progress")))
            .next()
            .now_or_never()
            .is_none()
    );
    let mut stream = subscribe(&headers, None, None);
    headers.insert(&LAST_EVENT_ID_HEADER, HeaderValue::from_static("8"));
    assert!(
        subscribe(&headers, None, None)
            .next()
            .now_or_never()
            .is_none()
    );

    let first = stream
        .next()
        .now_or_never()
        .expect("immediate")
        .expect("frame")
        .expect("SSE");
    assert!(first.starts_with(b"id: 0\nevent: stream.resync_required\n"));
    assert!(String::from_utf8_lossy(&first).contains("last_event_id_ahead_of_head"));
    let _ = state.publish_session_event("other", "progress", None, None, serde_json::Value::Null);
    let _ = state.publish_event("progress", None, None, serde_json::Value::Null);
    let second = stream
        .next()
        .now_or_never()
        .expect("ready")
        .expect("frame")
        .expect("SSE");
    assert!(second.starts_with(b"id: 2\nevent: progress\n"));
    assert!(stream.next().now_or_never().is_none());
}

#[cfg(test)]
#[tokio::test]
async fn late_sse_subscription_drains_only_the_buffered_replay() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let runtime = hpm_runtime::RuntimeConfig::strict_defaults(crate::default_base_usdc())
        .expect("runtime config");
    let state = ApiState::from_workspace(&root, crate::ApiConfig::default(), runtime)
        .expect("load workspace");
    let publish = || state.publish_event("progress", None, None, serde_json::json!({}));
    let _ = publish();
    let _ = publish();

    // Shutdown can win before an accepted request has even created its body.
    let (signal, stop) = watch::channel(());
    drop(stop);
    let response = events_response(
        State(state.share()),
        None,
        &HeaderMap::new(),
        Query(EventsQuery {
            last_event_id: Some(0),
            max_events: Some(3),
            ..EventsQuery::default()
        }),
        Some(signal),
    );
    let _ = publish(); // Already in try_recv when the body is first polled.
    let mut frames = response.into_body().into_data_stream();
    for id in [1, 2] {
        let frame = frames.next().await.expect("replay frame").expect("SSE");
        assert!(frame.starts_with(format!("id: {id}\n").as_bytes()));
    }
    assert!(frames.next().await.is_none());
}

#[cfg(test)]
#[tokio::test]
async fn caught_up_sse_opens_without_advancing_the_cursor() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let runtime = hpm_runtime::RuntimeConfig::strict_defaults(crate::default_base_usdc())
        .expect("runtime config");
    let state = ApiState::from_workspace(&root, crate::ApiConfig::default(), runtime)
        .expect("load workspace");
    let subscribe = |cursor, max_events| {
        events_response(
            State(state.share()),
            None,
            &HeaderMap::new(),
            Query(EventsQuery {
                last_event_id: Some(cursor),
                max_events,
                ..EventsQuery::default()
            }),
            None,
        )
        .into_body()
        .into_data_stream()
    };

    let mut caught_up = subscribe(0, None);
    let mut finite = subscribe(0, Some(1));
    let mut future = subscribe(99, None);
    let first = caught_up.next().now_or_never().expect("opens immediately");
    assert_eq!(first.expect("comment").expect("SSE"), SSE_KEEPALIVE_COMMENT);
    assert!(caught_up.next().now_or_never().is_none());
    assert!(finite.next().now_or_never().is_none());
    assert!(future.next().now_or_never().is_none());

    let _ = state.publish_event("progress", None, None, serde_json::Value::Null);
    let mut replay = subscribe(0, None);
    for stream in [&mut caught_up, &mut finite, &mut replay] {
        let frame = stream
            .next()
            .now_or_never()
            .expect("ready")
            .expect("event")
            .expect("SSE");
        assert!(frame.starts_with(b"id: 1\nevent: progress\n"));
    }
    assert!(finite.next().await.is_none());
}

#[cfg(test)]
mod ws_wire_tests {
    use super::{WsServerMessage, WsServerMessageRef, encode_ws_event_frame};
    use crate::events::{EventBus, heartbeat_event};

    #[test]
    fn only_long_loopback_backlogs_expand_the_next_live_batch() {
        use super::{WsMode, next_live_batch};
        let local = WsMode::LoopbackNoDelay;
        for size in [0, 1, 8, 32, 63] {
            assert_eq!(next_live_batch(local, size), (size.min(32), 4096));
        }
        for size in [64, 65, 1024] {
            assert_eq!(next_live_batch(local, size), (64, 7168));
            assert_eq!(next_live_batch(WsMode::Default, size), (32, 4096));
        }
    }

    #[test]
    fn live_flushes_bound_write_count_and_buffered_json() {
        use super::{WsLiveBatch, WsMode};

        // A 128-event backlog of small progress frames. Check both the
        // immediate first send and the return to ordinary groups at the tail.
        let flushes = |mode| {
            let mut batch = WsLiveBatch::new(mode, 0);
            let mut ends = Vec::new();
            for sent in 1..=128 {
                if batch.record(176) {
                    ends.push((sent, batch.queued_bytes));
                    batch = WsLiveBatch::new(mode, 128 - sent);
                }
            }
            ends
        };
        assert_eq!(
            flushes(WsMode::LoopbackNoDelay),
            [(1, 176), (42, 7216), (83, 7216), (107, 4224), (128, 3696)]
        );
        assert_eq!(flushes(WsMode::Default).len(), 7);
    }

    #[test]
    fn live_batch_flushes_large_frames_and_filtered_tails() {
        use super::{WsLiveBatch, WsMode};
        let mut batch = WsLiveBatch::new(WsMode::LoopbackNoDelay, 64);
        assert!(!batch.record(128), "small event stays queued");
        assert!(batch.record(4096), "large event forces a flush below 7 KiB");
        assert_eq!(batch.queued_bytes, 4224);

        let mut batch = WsLiveBatch::new(WsMode::LoopbackNoDelay, 64);
        assert!(!batch.record(3584), "half the byte budget");
        assert!(batch.record(3584), "flush at exactly 7 KiB");

        let mut batch = WsLiveBatch::new(WsMode::LoopbackNoDelay, 128);
        assert!(!batch.record(128), "start a full loopback group");
        for _ in 0..62 {
            assert!(!batch.record(0), "filtered event before the boundary");
        }
        assert!(batch.record(0), "last filtered event must drain the group");
        assert_eq!(batch.queued_bytes, 128);
    }

    #[test]
    fn ws_event_frame_matches_owned_ws_server_message_byte_for_byte() {
        let bus = EventBus::new(16);
        let _ = bus.publish_scoped(
            "plan.created",
            1_795_876_200_000,
            Some(String::from("0x1234")),
            None,
            Some(String::from("session-secret")),
            serde_json::json!({ "wave_count": 2 }),
        );
        let snap = bus.snapshot();
        let Some(ev) = snap.first() else {
            assert!(!snap.is_empty(), "snapshot must contain published event");
            return;
        };

        let fast_frame = encode_ws_event_frame(ev.as_ref()).ok();
        let owned_frame = serde_json::to_string(&WsServerMessage::Event {
            envelope: Box::new((**ev).clone()),
        })
        .ok();
        let borrowed_frame = serde_json::to_string(&WsServerMessageRef::Event {
            envelope: ev.as_ref(),
        })
        .ok();

        assert_eq!(
            fast_frame, owned_frame,
            "pre-serialized WS event frame must match owned WsServerMessage::Event byte-for-byte"
        );
        assert_eq!(
            borrowed_frame, owned_frame,
            "borrowed WsServerMessageRef::Event must match owned WsServerMessage::Event"
        );

        let hb = heartbeat_event(9, 1_795_876_205_000);
        assert_eq!(
            encode_ws_event_frame(&hb).ok(),
            serde_json::to_string(&WsServerMessage::Event {
                envelope: Box::new(hb),
            })
            .ok(),
            "heartbeat WS frame must match owned WsServerMessage::Event"
        );
    }

    #[test]
    fn ws_control_message_refs_match_owned_variants_byte_for_byte() {
        assert_eq!(
            serde_json::to_string(&WsServerMessageRef::Connected { latest_seq: 42 }).ok(),
            serde_json::to_string(&WsServerMessage::Connected { latest_seq: 42 }).ok(),
            "Connected ref must match owned"
        );
        assert_eq!(
            serde_json::to_string(&WsServerMessageRef::Pong {
                timestamp_unix_ms: 99
            })
            .ok(),
            serde_json::to_string(&WsServerMessage::Pong {
                timestamp_unix_ms: 99
            })
            .ok(),
            "Pong ref must match owned"
        );
        assert_eq!(
            serde_json::to_string(&WsServerMessageRef::Error {
                code: "HPM-E1003",
                message: "bad json",
            })
            .ok(),
            serde_json::to_string(&WsServerMessage::Error {
                code: String::from("HPM-E1003"),
                message: String::from("bad json"),
            })
            .ok(),
            "Error ref must match owned"
        );
    }

    async fn write_masked_ws_frame(stream: &mut tokio::net::TcpStream, payload: &str) {
        use tokio::io::AsyncWriteExt as _;

        let bytes = payload.as_bytes();
        let mask_key: [u8; 4] = [0x37, 0xfa, 0x21, 0x3d];
        let mut frame = Vec::with_capacity(bytes.len().saturating_add(14));
        frame.push(0x81);
        if bytes.len() < 126 {
            let len_u8 = u8::try_from(bytes.len()).expect("len < 126");
            frame.push(0x80 | len_u8);
        } else {
            frame.push(0x80 | 0x7e);
            let len_u16 = u16::try_from(bytes.len()).expect("len < 65536");
            frame.extend_from_slice(&len_u16.to_be_bytes());
        }
        frame.extend_from_slice(&mask_key);
        for (idx, &b) in bytes.iter().enumerate() {
            let mask = mask_key.get(idx % 4).copied().unwrap_or(0);
            frame.push(b ^ mask);
        }
        stream.write_all(&frame).await.expect("write ws frame");
    }

    async fn read_ws_frame(stream: &mut tokio::net::TcpStream) -> String {
        use tokio::io::AsyncReadExt as _;

        let mut head = [0u8; 2];
        stream.read_exact(&mut head).await.expect("read ws head");
        let len_byte = head.get(1).copied().unwrap_or(0) & 0x7f;
        let payload_len: usize = match len_byte {
            126 => {
                let mut ext = [0u8; 2];
                stream.read_exact(&mut ext).await.expect("read ext16");
                usize::from(u16::from_be_bytes(ext))
            }
            127 => {
                let mut ext = [0u8; 8];
                stream.read_exact(&mut ext).await.expect("read ext64");
                usize::try_from(u64::from_be_bytes(ext)).expect("usize")
            }
            n => usize::from(n),
        };
        let mut payload = vec![0u8; payload_len];
        stream.read_exact(&mut payload).await.expect("read payload");
        String::from_utf8(payload).expect("utf8 ws frame")
    }

    async fn connect_ws_client(
        addr: std::net::SocketAddr,
        session_header: &str,
    ) -> tokio::net::TcpStream {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let mut stream = tokio::net::TcpStream::connect(addr)
            .await
            .expect("connect ws");
        let req = format!(
            "GET /v1/ws HTTP/1.1\r\nHost: {addr}\r\nX-HPM-Session: {session_header}\r\nOrigin: http://localhost:3000\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        stream
            .write_all(req.as_bytes())
            .await
            .expect("write upgrade");
        let mut resp = Vec::new();
        let mut byte = [0u8; 1];
        while !resp.ends_with(b"\r\n\r\n") {
            stream.read_exact(&mut byte).await.expect("read hdr");
            resp.push(byte[0]);
        }
        assert!(
            String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 101"),
            "expected 101 Switching Protocols"
        );
        let _hello = read_ws_frame(&mut stream).await;
        stream
    }

    fn ws_cache_fixture(token: &str) -> (crate::ApiState, String) {
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crates dir")
            .parent()
            .expect("workspace root")
            .to_path_buf();
        let cfg = crate::ApiConfig {
            session_auth_mode: crate::SessionAuthMode::Required,
            session_token: String::from(token),
            ..crate::ApiConfig::default()
        };
        let rt_cfg =
            hpm_runtime::RuntimeConfig::strict_defaults(crate::default_base_usdc()).expect("rt");
        let state = crate::ApiState::from_workspace(&root, cfg, rt_cfg).expect("ApiState");
        let source =
            std::fs::read_to_string(root.join("examples/06-base-weth-concrete-revm-call.hcl"))
                .expect("read ex06");
        (state, source)
    }

    #[tokio::test]
    async fn ws_check_larger_than_read_buffer_preserves_the_following_command() {
        let token = "unit-ws-large-check-0123456789abcdef0123456789abcdef";
        let (state, source) = ws_cache_fixture(token);
        let (addr, shutdown) = crate::spawn_ephemeral_server(state).await.expect("server");
        let mut ws = connect_ws_client(addr, token).await;
        let cmd = serde_json::json!({
            "op": "check_hcl",
            "source": format!("#{}\n{source}", "x".repeat(24 * 1024)),
        })
        .to_string();
        write_masked_ws_frame(&mut ws, &cmd).await;
        write_masked_ws_frame(&mut ws, r#"{"op":"ping"}"#).await;
        let check: serde_json::Value =
            serde_json::from_str(&read_ws_frame(&mut ws).await).expect("check result");
        assert_eq!(
            check.pointer("/result/success"),
            Some(&serde_json::Value::Bool(true))
        );
        let pong: serde_json::Value =
            serde_json::from_str(&read_ws_frame(&mut ws).await).expect("pong");
        assert_eq!(
            pong.get("type").and_then(serde_json::Value::as_str),
            Some("pong")
        );
        let _ = shutdown.send(());
    }

    #[tokio::test]
    async fn ws_check_hcl_shares_session_compile_cache_with_http_and_isolates_sessions() {
        let token = "unit-ws-cache-token-0123456789abcdef0123456789abcdef";
        let (state, source) = ws_cache_fixture(token);
        let (addr, shutdown_tx) = crate::spawn_ephemeral_server(state.share())
            .await
            .expect("spawn ephemeral server");
        let session_a = format!("{token}:aaaa1111bbbb2222");
        let session_b = format!("{token}:cccc3333dddd4444");

        // 1. Session A WS check_hcl cold miss vs warm hit produce byte-exact identical frames.
        let mut ws_a = connect_ws_client(addr, &session_a).await;
        let cmd = serde_json::json!({
            "op": "check_hcl",
            "path": "06.hcl",
            "source": source,
        })
        .to_string();
        write_masked_ws_frame(&mut ws_a, &cmd).await;
        let frame_cold = read_ws_frame(&mut ws_a).await;
        assert_eq!(state.compile_cache_stats().0, 1);

        write_masked_ws_frame(&mut ws_a, &cmd).await;
        let frame_warm = read_ws_frame(&mut ws_a).await;
        assert_eq!(frame_cold, frame_warm);
        assert_eq!(state.compile_cache_stats().0, 1);

        // 2. HTTP POST /v1/compile under the same session_a + path reuses the WS cache entry
        //    (entry count stays 1!).
        let client = reqwest::Client::new();
        let http_resp = client
            .post(format!("http://{addr}/v1/compile"))
            .header(crate::SESSION_HEADER, &session_a)
            .json(&serde_json::json!({
                "path": "06.hcl",
                "source": source,
                "render_miette": false
            }))
            .send()
            .await
            .expect("http compile");
        assert_eq!(http_resp.status(), reqwest::StatusCode::OK);
        let body = http_resp.bytes().await.expect("compile body");
        let result: super::CompileResponse = serde_json::from_slice(&body).expect("compile dto");
        assert!(result.success);
        assert_eq!(
            body.as_ref(),
            serde_json::to_vec(&result).expect("compile JSON")
        );
        let message = WsServerMessage::CheckResult {
            result: Box::new(result),
        };
        assert_eq!(frame_cold, serde_json::to_string(&message).expect("frame"));
        assert_eq!(state.compile_cache_stats().0, 1);

        // 3. Session B WS check_hcl MUST NOT share session A's cache entry (count becomes 2)
        //    and returns byte-exact identical frame.
        let mut ws_b = connect_ws_client(addr, &session_b).await;
        write_masked_ws_frame(&mut ws_b, &cmd).await;
        let frame_b = read_ws_frame(&mut ws_b).await;
        assert_eq!(frame_cold, frame_b);
        assert_eq!(state.compile_cache_stats().0, 2);

        let _ = shutdown_tx.send(());
    }

    #[tokio::test(start_paused = true)]
    async fn ws_live_burst_writes_first_event_immediately_and_groups_only_the_tail() {
        use std::io;
        use std::pin::Pin;
        use std::task::{Context, Poll};

        use tokio::io::{AsyncWrite, AsyncWriteExt as _, DuplexStream, Join};
        use tokio::sync::mpsc;

        // Observe writes before TCP can coalesce them or delay an acknowledgement.
        struct Writes(mpsc::UnboundedSender<Vec<u8>>);
        impl AsyncWrite for Writes {
            fn poll_write(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                bytes: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.0
                    .send(bytes.to_vec())
                    .map_err(|_| io::ErrorKind::BrokenPipe)?;
                Poll::Ready(Ok(bytes.len()))
            }

            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        struct Listener(Option<Join<DuplexStream, Writes>>);
        impl axum::serve::Listener for Listener {
            type Io = Join<DuplexStream, Writes>;
            type Addr = ();

            async fn accept(&mut self) -> (Self::Io, ()) {
                match self.0.take() {
                    Some(stream) => (stream, ()),
                    None => std::future::pending().await,
                }
            }

            fn local_addr(&self) -> io::Result<()> {
                Ok(())
            }
        }

        let token = "unit-ws-write-token-0123456789abcdef0123456789abcdef";
        let (state, _) = ws_cache_fixture(token);
        let (mut client, input) = tokio::io::duplex(1024);
        let (tx, mut writes) = mpsc::unbounded_channel();
        let listener = Listener(Some(tokio::io::join(input, Writes(tx))));
        let server = axum::serve(listener, crate::build_router(state.share()));
        let task = tokio::spawn(server.into_future());

        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let req = format!(
                "GET /v1/ws HTTP/1.1\r\nHost: localhost\r\nX-HPM-Session: {token}\r\nOrigin: http://localhost:3000\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n\r\n"
            );
            client.write_all(req.as_bytes()).await.expect("upgrade");
            let upgrade = writes.recv().await.expect("upgrade response");
            assert!(upgrade.starts_with(b"HTTP/1.1 101"), "expected upgrade");
            let hello = writes.recv().await.expect("greeting");
            assert_eq!(hello.first(), Some(&0x81));

            // Queue everything in one turn. The first event must go alone,
            // the next two cross 4 KiB, and the last needs no further input.
            let publish = |i| {
                let _ = state.events().publish(
                    "indexer.progress",
                    0,
                    None,
                    None,
                    serde_json::json!({"i": i, "pad": "x".repeat(2048)}),
                );
            };
            let wire = |ev: &crate::StreamEventEnvelope| {
                let text = encode_ws_event_frame(ev).expect("event");
                let len = u16::try_from(text.len()).expect("16-bit frame");
                let mut frame = vec![0x81, 126];
                frame.extend_from_slice(&len.to_be_bytes());
                frame.extend_from_slice(text.as_bytes());
                frame
            };
            for i in 0..4 {
                publish(i);
            }
            let events = state.events().snapshot();
            let mut frames = events.iter().map(|ev| wire(ev));
            for count in [1, 2, 1] {
                let expected = frames.by_ref().take(count).flatten().collect::<Vec<_>>();
                assert_eq!(writes.recv().await.expect("live write"), expected);
            }

            // Both inputs are ready before the handler runs again. Either
            // select branch may win, but neither reply may need a later write.
            publish(4);
            client.write_all(&[0x89, 0x81, 1, 2, 3, 4, b'A' ^ 1]).await.expect("ping");
            let event = wire(state.events().snapshot().last().expect("last event"));
            let pong = [0x8a, 1, b'A'];
            let mut replies = Vec::new();
            while replies.len() < event.len().saturating_add(pong.len()) {
                replies.extend(writes.recv().await.expect("event and pong"));
            }
            let body = replies.strip_prefix(&pong).or_else(|| replies.strip_suffix(&pong));
            assert_eq!(body, Some(event.as_slice()));
        })
        .await
        .expect("each group must flush without another event");
        task.abort();
    }

    #[tokio::test]
    async fn ws_live_burst_flushes_visible_frames_before_a_filtered_tail() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let token = "unit-ws-live-token-0123456789abcdef0123456789abcdef";
        let (state, _) = ws_cache_fixture(token);
        let (addr, shutdown) = crate::spawn_ephemeral_server(state.share())
            .await
            .expect("server");
        let mut ws = connect_ws_client(addr, token).await;

        // Publish in one turn on the current-thread runtime. No further event or
        // command can flush the last visible frame while we wait for it.
        for i in 0..130 {
            let owner = (i == 9 || i >= 96).then(|| String::from("another-session"));
            let _ = state.events().publish_scoped(
                "indexer.progress",
                0,
                None,
                None,
                owner,
                serde_json::json!({ "i": i }),
            );
        }
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            for ev in state.events().snapshot() {
                if ev.session_key.is_none() {
                    assert_eq!(
                        read_ws_frame(&mut ws).await,
                        encode_ws_event_frame(&ev).expect("event")
                    );
                }
            }
            // A masked protocol Ping must yield exactly one matching Pong,
            // followed by the independent JSON command response.
            ws.write_all(&[0x89, 0x81, 0x37, 0xfa, 0x21, 0x3d, b'p' ^ 0x37])
                .await
                .expect("protocol ping");
            let mut pong = [0; 3];
            ws.read_exact(&mut pong).await.expect("protocol pong");
            assert_eq!(pong, [0x8a, 1, b'p']);
            write_masked_ws_frame(&mut ws, r#"{"op":"ping"}"#).await;
            let pong: serde_json::Value =
                serde_json::from_str(&read_ws_frame(&mut ws).await).expect("pong");
            assert_eq!(
                pong.get("type").and_then(serde_json::Value::as_str),
                Some("pong")
            );
            // A peer close also has a queued protocol response.
            ws.write_all(&[0x88, 0x80, 1, 2, 3, 4])
                .await
                .expect("protocol close");
            let mut close = [0; 2];
            ws.read_exact(&mut close).await.expect("close reply");
            assert_eq!(close, [0x88, 0]);
        })
        .await
        .expect("drain live burst");
        let _ = shutdown.send(());
    }

    #[tokio::test]
    async fn ws_check_hcl_preserves_edit_order_and_reloads_errors_after_disconnect() {
        let token = "unit-ws-edit-token-0123456789abcdef0123456789abcdef";
        let (state, source) = ws_cache_fixture(token);
        let (addr, shutdown_tx) = crate::spawn_ephemeral_server(state.share())
            .await
            .expect("server");
        let mut ws = connect_ws_client(addr, token).await;
        let command = |text: &str| {
            serde_json::json!({
                "op": "check_hcl", "path": "edit.hcl", "source": text,
            })
            .to_string()
        };
        let edited = format!("{source}\nposiiton \"café\" {{}}\n");
        let bad = command(&edited);
        let good = command(&source);
        for cmd in [&bad, &good, &bad] {
            write_masked_ws_frame(&mut ws, cmd).await;
        }
        let failure = read_ws_frame(&mut ws).await;
        let fixed: serde_json::Value =
            serde_json::from_str(&read_ws_frame(&mut ws).await).expect("fixed");
        assert_eq!(
            fixed.pointer("/result/success"),
            Some(&serde_json::Value::Bool(true))
        );
        assert_eq!(read_ws_frame(&mut ws).await, failure);
        assert_eq!(state.compile_cache_stats().0, 2);

        // Rendering a report must leave the original check_result unchanged.
        let client = reqwest::Client::new();
        for render in [true, false] {
            let body = client
                .post(format!("http://{addr}/v1/compile"))
                .header(crate::SESSION_HEADER, token)
                .json(&serde_json::json!({
                    "path": "edit.hcl", "source": edited, "render_miette": render
                }))
                .send()
                .await
                .expect("post")
                .bytes()
                .await
                .expect("body");
            let result: super::CompileResponse = serde_json::from_slice(&body).expect("errors");
            assert!(!result.success && result.diagnostics.error_count > 0);
            assert_eq!(result.rendered_diagnostics.is_some(), render);
            if !render {
                let message = WsServerMessage::CheckResult {
                    result: Box::new(result),
                };
                assert_eq!(failure, serde_json::to_string(&message).expect("frame"));
            }
        }

        write_masked_ws_frame(&mut ws, &bad).await;
        drop(ws);
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !state
                .metrics()
                .render_prometheus()
                .contains("hpm_ws_active_clients 0\n")
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("disconnected client released");
        let mut reloaded = connect_ws_client(addr, token).await;
        write_masked_ws_frame(&mut reloaded, &bad).await;
        assert_eq!(read_ws_frame(&mut reloaded).await, failure);
        assert_eq!(state.compile_cache_stats().0, 2);
        let _ = shutdown_tx.send(());
    }
}
