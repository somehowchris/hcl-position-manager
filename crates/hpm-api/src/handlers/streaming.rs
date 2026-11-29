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

use std::convert::Infallible;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Extension, Query, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use futures_util::{SinkExt as _, StreamExt as _};
use hpm_domain::DiagCode;
use hpm_hcl::{CompileMode, compile_str};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use utoipa::{IntoParams, ToSchema};

use crate::dto::CompileResponse;
use crate::error::{ApiError, ProblemDetailsDto};
use crate::events::{ReplayResult, StreamEventEnvelope, heartbeat_event, resync_required_event};
use crate::handlers::extract_trace_id;
use crate::state::ApiState;
use crate::telemetry::{AuthenticatedSession, TraceContext, now_unix_ms};

const LAST_EVENT_ID_HEADER: HeaderName = HeaderName::from_static("last-event-id");
const X_ACCEL_BUFFERING_HEADER: HeaderName = HeaderName::from_static("x-accel-buffering");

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
        envelope: StreamEventEnvelope,
    },
    /// Structured WebSocket command error.
    Error {
        /// Canonical `HPM-*` error code.
        code: String,
        /// Human-readable error detail.
        message: String,
    },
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
#[expect(
    clippy::too_many_lines,
    reason = "SSE task drives Last-Event-ID ring-buffer replay, stream.resync_required, live broadcast, and 15s keepalive"
)]
pub async fn get_events_sse(
    State(state): State<ApiState>,
    session_ext: Option<Extension<AuthenticatedSession>>,
    headers: HeaderMap,
    Query(query): Query<EventsQuery>,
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
    let mut live_rx = state.events().subscribe();
    let replay_opt = last_event_id.map(|cursor| {
        state
            .events()
            .replay_since_for_session(cursor, session_key.as_str())
    });
    let heartbeat_dur = state.config().sse_heartbeat();

    let (tx, rx) = mpsc::channel::<Result<Event, Infallible>>(128);
    tokio::spawn(async move {
        struct SseClientGuard {
            state: ApiState,
        }
        impl Drop for SseClientGuard {
            fn drop(&mut self) {
                self.state.metrics().adjust_sse_clients(-1);
            }
        }
        state.metrics().adjust_sse_clients(1);
        let guard = SseClientGuard { state };

        let mut sent_count = 0usize;
        let mut last_sent_seq = last_event_id.unwrap_or(0);

        if let Some(replay) = replay_opt {
            match replay {
                ReplayResult::Events(missed) => {
                    for ev in missed {
                        if !matches_query(ev.as_ref(), &query) {
                            continue;
                        }
                        if send_sse_envelope(&tx, ev.as_ref()).await.is_err() {
                            return;
                        }
                        last_sent_seq = last_sent_seq.max(ev.seq);
                        sent_count = sent_count.saturating_add(1);
                        if query.max_events.is_some_and(|max| sent_count >= max) {
                            return;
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
                    if send_sse_envelope(&tx, &resync).await.is_err() {
                        return;
                    }
                    sent_count = sent_count.saturating_add(1);
                    if query.max_events.is_some_and(|max| sent_count >= max) {
                        return;
                    }
                    for ev in tail {
                        if !matches_query(ev.as_ref(), &query) {
                            continue;
                        }
                        if send_sse_envelope(&tx, ev.as_ref()).await.is_err() {
                            return;
                        }
                        last_sent_seq = last_sent_seq.max(ev.seq);
                        sent_count = sent_count.saturating_add(1);
                        if query.max_events.is_some_and(|max| sent_count >= max) {
                            return;
                        }
                    }
                }
            }
        } else {
            // Fresh connection without Last-Event-ID: emit an immediate heartbeat frame with current seq.
            let hb = heartbeat_event(guard.state.events().latest_seq(), now_unix_ms());
            if send_sse_envelope(&tx, &hb).await.is_err() {
                return;
            }
            sent_count = sent_count.saturating_add(1);
            if query.max_events.is_some_and(|max| sent_count >= max) {
                return;
            }
        }

        let mut ticker = tokio::time::interval(heartbeat_dur);
        let _ = ticker.tick().await; // consume immediate first tick

        loop {
            tokio::select! {
                recv = live_rx.recv() => {
                    match recv {
                        Ok(ev) => {
                            if ev.seq <= last_sent_seq
                                || !ev.is_visible_to_session(session_key.as_str())
                                || !matches_query(ev.as_ref(), &query)
                            {
                                continue;
                            }
                            if send_sse_envelope(&tx, ev.as_ref()).await.is_err() {
                                break;
                            }
                            last_sent_seq = ev.seq;
                            sent_count = sent_count.saturating_add(1);
                            if query.max_events.is_some_and(|max| sent_count >= max) {
                                break;
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                            let latest = guard.state.events().latest_seq();
                            let resync = resync_required_event(latest, latest, now_unix_ms());
                            if send_sse_envelope(&tx, &resync).await.is_err() {
                                break;
                            }
                            sent_count = sent_count.saturating_add(1);
                            if query.max_events.is_some_and(|max| sent_count >= max) {
                                break;
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
                _ = ticker.tick() => {
                    let hb = heartbeat_event(guard.state.events().latest_seq(), now_unix_ms());
                    if send_sse_envelope(&tx, &hb).await.is_err() {
                        break;
                    }
                    sent_count = sent_count.saturating_add(1);
                    if query.max_events.is_some_and(|max| sent_count >= max) {
                        break;
                    }
                }
            }
        }
    });

    let stream = ReceiverStream::new(rx);
    let sse =
        Sse::new(stream).keep_alive(KeepAlive::new().interval(heartbeat_dur).text("keepalive"));
    let mut resp = sse.into_response();
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-cache, no-transform"),
    );
    resp.headers_mut()
        .insert(X_ACCEL_BUFFERING_HEADER, HeaderValue::from_static("no"));
    resp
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

async fn send_sse_envelope(
    tx: &mpsc::Sender<Result<Event, Infallible>>,
    ev: &StreamEventEnvelope,
) -> Result<(), ()> {
    let payload = serde_json::to_string(ev).map_err(|_| ())?;
    let event = Event::default()
        .id(format!("{}", ev.seq))
        .event(ev.event.as_str())
        .data(payload);
    tx.send(Ok(event)).await.map_err(|_| ())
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
    State(state): State<ApiState>,
    headers: HeaderMap,
    ext: Option<Extension<TraceContext>>,
    session_ext: Option<Extension<AuthenticatedSession>>,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    let trace_id = extract_trace_id(ext.as_ref());
    let session_key =
        session_ext.map_or_else(|| String::from("unscoped"), |Extension(s)| s.session_key);
    let Some(origin_header) = headers.get(header::ORIGIN) else {
        return Err(ApiError::Forbidden {
            diag_code: DiagCode::E5005,
            title: "Missing WebSocket Origin Header",
            detail: String::from(
                "WebSocket upgrade strictly requires an `Origin` header matching server allowed_origins (CSWSH protection)",
            ),
            instance: String::from("/v1/ws"),
            trace_id,
        });
    };
    let Ok(origin) = origin_header.to_str() else {
        return Err(ApiError::Forbidden {
            diag_code: DiagCode::E5005,
            title: "Cross-Origin WebSocket Rejected",
            detail: String::from("malformed non-ASCII `Origin` header on WebSocket upgrade"),
            instance: String::from("/v1/ws"),
            trace_id,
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
            trace_id,
        });
    }
    let max_bytes = state.config().ws_max_message_bytes;
    Ok(ws
        .max_message_size(max_bytes)
        .on_upgrade(move |socket| handle_ws_socket(socket, state, session_key)))
}

async fn handle_ws_socket(socket: WebSocket, state: ApiState, session_key: String) {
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

    let (mut sender, mut receiver) = socket.split();
    let mut live_rx = guard.state.events().subscribe();

    let hello = WsServerMessage::Connected {
        latest_seq: guard.state.events().latest_seq(),
    };
    if send_ws_json(&mut sender, &hello).await.is_err() {
        return;
    }

    loop {
        tokio::select! {
            inbound = receiver.next() => {
                match inbound {
                    Some(Ok(Message::Text(text))) => {
                        let response =
                            process_ws_command(&guard.state, session_key.as_str(), text.as_str());
                        for msg in response {
                            if send_ws_json(&mut sender, &msg).await.is_err() {
                                return;
                            }
                        }
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        if sender.send(Message::Pong(payload)).await.is_err() {
                            return;
                        }
                    }
                    Some(Ok(Message::Close(_)) | Err(_)) | None => break,
                    Some(Ok(Message::Binary(_) | Message::Pong(_))) => {}
                }
            }
            event = live_rx.recv() => {
                match event {
                    Ok(ev) => {
                        if !ev.is_visible_to_session(session_key.as_str()) {
                            continue;
                        }
                        let envelope = copy_stream_envelope(ev.as_ref());
                        if send_ws_json(&mut sender, &WsServerMessage::Event { envelope }).await.is_err() {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        let latest = guard.state.events().latest_seq();
                        let envelope = resync_required_event(latest, latest, now_unix_ms());
                        if send_ws_json(&mut sender, &WsServerMessage::Event { envelope }).await.is_err() {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    }
}

fn process_ws_command(state: &ApiState, session_key: &str, raw: &str) -> Vec<WsServerMessage> {
    let parsed: Result<WsClientCommand, _> = serde_json::from_str(raw);
    match parsed {
        Ok(WsClientCommand::Ping) => vec![WsServerMessage::Pong {
            timestamp_unix_ms: now_unix_ms(),
        }],
        Ok(WsClientCommand::CheckHcl { path, source }) => {
            let opts = state
                .protocol_modules()
                .build_compile_options(CompileMode::Check);
            let outcome = compile_str(
                path.as_deref().unwrap_or("editor.hcl"),
                source.as_str(),
                Some(state.runtime().registry()),
                &opts,
            );
            let compiled = CompileResponse::from_outcome(&outcome, source.as_str(), None);
            vec![WsServerMessage::CheckResult {
                result: Box::new(compiled),
            }]
        }
        Ok(WsClientCommand::Replay { since_seq }) => {
            match state
                .events()
                .replay_since_for_session(since_seq, session_key)
            {
                ReplayResult::Events(events) => events
                    .iter()
                    .map(|ev| WsServerMessage::Event {
                        envelope: copy_stream_envelope(ev.as_ref()),
                    })
                    .collect(),
                ReplayResult::ResyncRequired {
                    oldest_available_seq,
                    tail,
                } => {
                    let mut out = Vec::with_capacity(tail.len().saturating_add(1));
                    out.push(WsServerMessage::Event {
                        envelope: resync_required_event(
                            oldest_available_seq.saturating_sub(1),
                            oldest_available_seq,
                            now_unix_ms(),
                        ),
                    });
                    for ev in tail {
                        out.push(WsServerMessage::Event {
                            envelope: copy_stream_envelope(ev.as_ref()),
                        });
                    }
                    out
                }
            }
        }
        Err(err) => vec![WsServerMessage::Error {
            code: String::from("HPM-E1003"),
            message: format!("invalid WebSocket command JSON: {err}"),
        }],
    }
}

fn copy_stream_envelope(ev: &StreamEventEnvelope) -> StreamEventEnvelope {
    let data = serde_json::to_value(&ev.data).unwrap_or(serde_json::Value::Null);
    StreamEventEnvelope {
        schema_version: String::from(ev.schema_version.as_str()),
        seq: ev.seq,
        event: String::from(ev.event.as_str()),
        timestamp_unix_ms: ev.timestamp_unix_ms,
        plan_id: ev.plan_id.as_deref().map(String::from),
        run_id: ev.run_id.as_deref().map(String::from),
        session_key: None,
        data,
    }
}

async fn send_ws_json(
    sender: &mut futures_util::stream::SplitSink<WebSocket, Message>,
    msg: &WsServerMessage,
) -> Result<(), ()> {
    let text = serde_json::to_string(msg).map_err(|_| ())?;
    sender
        .send(Message::Text(text.into()))
        .await
        .map_err(|_| ())
}
