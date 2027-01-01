#![doc = include_str!("../README.md")]

//! Axum `0.8` + `utoipa 5` `OpenAPI` 3.1 HTTP/SSE/WebSocket backend API (`SPEC-09`).
//!
//! Strictly enforces:
//! - **Zero `dyn` trait objects**, zero `unsafe`, zero non-test `unwrap`/`expect`/`panic!`, zero
//!   `f32`/`f64`, and zero `as` casts.
//! - **Strictly Zero Key Custody (`INV-CLI-06`)**: `POST /v1/execute` NEVER accepts private keys,
//!   mnemonics, or keystore passphrases; returns strictly unsigned EIP-1559 transaction payloads
//!   verified against `ExecutionId`, `approval_digest`, and an unexpired `SimulationCertificate`.
//! - **100% General RPC-Only Historical Analytics (`ADR-010`)**: zero hardcoded held-out addresses.
//! - **Observability**: W3C `traceparent` extraction/propagation, JSON `tracing-subscriber` logs,
//!   zero-dependency atomic Prometheus `/metrics`, and optional `OTEL_EXPORTER_OTLP_ENDPOINT`
//!   OTLP/HTTP JSON span emission.

mod analyze_jobs;
pub mod config;
pub mod dto;
pub mod error;
pub mod events;
pub mod handlers;
pub mod metrics;
pub mod openapi;
pub mod state;
pub mod telemetry;

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::DefaultBodyLimit;
use axum::http::{HeaderName, HeaderValue, Method, header};
use axum::routing::{MethodRouter, get, post};
use axum::{Router, middleware};
use tower_http::cors::{AllowOrigin, CorsLayer};

pub use config::{
    ApiConfig, DEFAULT_ARTIFACT_CACHE_CAPACITY, DEFAULT_BIND_ADDR, DEFAULT_MAX_BODY_BYTES,
    DEFAULT_REQUEST_TIMEOUT_SECS, DEFAULT_SSE_BUFFER_CAPACITY, DEFAULT_SSE_HEARTBEAT_SECS,
    DEFAULT_WS_MAX_MESSAGE_BYTES, HPM_SESSION_TOKEN_ENV, RpcOverridePolicy, SessionAuthMode,
    default_allowed_origins, generate_session_token, is_valid_caller_sid,
};
pub use error::{
    ApiError, CustodyScanOutcome, PROBLEM_JSON_CONTENT_TYPE, ProblemDetailsDto, build_problem,
    find_forbidden_custody_field, redact_secrets, scan_json_bytes_for_forbidden_custody_field,
};
pub use events::{
    EventBus, ReplayResult, StreamEventEnvelope, heartbeat_event, resync_required_event,
};
pub use metrics::{ApiMetrics, PROMETHEUS_CONTENT_TYPE, SimGuardOutcome};
pub use openapi::{ApiDoc, build_openapi, build_openapi_json};
pub use state::{
    ApiInitError, ApiState, CachedExecution, CachedPlan, LatestReviewRecord,
    build_protocol_catalog, default_base_usdc, empty_portfolio_snapshot,
};
pub use telemetry::{
    AuthenticatedSession, CompletedHttpSpan, OtlpSpanExporter, REQUEST_ID_HEADER, SESSION_HEADER,
    TRACE_ID_HEADER, TRACEPARENT_HEADER, TraceContext, ZeroCustodyVerified, encode_otlp_json_batch,
    init_tracing, now_unix_ms, now_unix_nanos, now_unix_secs, parse_w3c_traceparent,
};

/// Canonical `OpenAPI` schema version served by `hpm-api`.
pub const API_SCHEMA_VERSION: &str = hpm_domain::SCHEMA_VERSION;

/// Builds the complete hardened Axum [`Router`] for `hpm-api`.
///
/// Security & reliability layers applied:
/// - Strict CORS origin allowlist (localhost / configured origins only)
/// - `X-HPM-Session` authentication middleware on ALL mutating `/v1/*` routes and
///   `GET /v1/review/latest` (`Major 1`)
/// - Global recursive `INV-CLI-06` zero-custody scanner & `413 Payload Too Large` RFC 9457 guard
///   on ALL JSON `POST` routes (`Major 2`)
/// - Request body size cap (`DefaultBodyLimit`)
/// - Unary request timeout middleware (SSE `/v1/events` and WebSocket `/v1/ws` are exempt so
///   long-lived streams stay connected with 15s keepalives)
/// - Route-level W3C `traceparent` extraction/propagation + `MatchedPath`-only structured JSON
///   logging + atomic Prometheus telemetry + optional OTLP/HTTP JSON span emission.
pub fn build_router(state: ApiState) -> Router {
    router_with_streams(
        state,
        get(handlers::streaming::get_events_sse),
        get(handlers::streaming::get_ws),
    )
}

fn router_with_streams(
    state: ApiState,
    events: MethodRouter<ApiState>,
    websocket: MethodRouter<ApiState>,
) -> Router {
    let cors = build_cors_layer(state.config());
    let max_body = state.config().max_body_bytes;

    // Session-authenticated routes: ALL mutating POST routes + GET /v1/review/latest (`Major 1`,
    // `Major 2`). Middleware layers execute outside-in:
    // trace_and_metrics (route_layer) -> unary_timeout -> session_auth -> zero_custody_post_guard.
    let protected_routes = Router::new()
        .route("/v1/compile", post(handlers::strategy::post_compile))
        .route("/v1/plan", post(handlers::strategy::post_plan))
        .route("/v1/simulate", post(handlers::strategy::post_simulate))
        .route(
            "/v1/review/latest",
            get(handlers::strategy::get_latest_review),
        )
        .route("/v1/diff", post(handlers::strategy::post_diff))
        .route("/v1/execute", post(handlers::strategy::post_execute))
        .route("/v1/analyze", post(handlers::portfolio::post_analyze))
        .route_layer(middleware::from_fn_with_state(
            state.share(),
            telemetry::zero_custody_post_guard_middleware,
        ))
        .route_layer(middleware::from_fn_with_state(
            state.share(),
            telemetry::session_auth_middleware,
        ));

    // Public read-only system & registry routes.
    let public_unary_routes = Router::new()
        .route("/openapi.json", get(handlers::system::openapi_json))
        .route("/v1/openapi.json", get(handlers::system::openapi_json_v1))
        .route("/healthz", get(handlers::system::healthz))
        .route("/readyz", get(handlers::system::readyz))
        .route("/metrics", get(handlers::system::metrics))
        .route("/v1/positions", get(handlers::portfolio::get_positions))
        .route("/v1/protocols", get(handlers::portfolio::get_protocols))
        .route("/v1/sagas", get(handlers::portfolio::list_sagas))
        .route(
            "/v1/sagas/{saga_id}",
            get(handlers::portfolio::get_saga_by_id),
        );

    let unary_routes =
        protected_routes
            .merge(public_unary_routes)
            .route_layer(middleware::from_fn_with_state(
                state.share(),
                telemetry::unary_timeout_middleware,
            ));

    // Long-lived SSE & WebSocket streaming routes are exempt from the short unary timeout,
    // while strictly enforcing `X-HPM-Session` authentication (`New Major 1`) so strategy
    // telemetry events are scoped per authenticated caller session.
    let streaming_routes = Router::new()
        .route("/v1/events", events)
        .route("/v1/ws", websocket)
        .route_layer(middleware::from_fn_with_state(
            state.share(),
            telemetry::session_auth_middleware,
        ));

    unary_routes
        .merge(streaming_routes)
        .route_layer(middleware::from_fn_with_state(
            state.share(),
            telemetry::trace_and_metrics_middleware,
        ))
        .layer(DefaultBodyLimit::max(max_body))
        .layer(cors)
        .with_state(state)
}

fn build_cors_layer(config: &ApiConfig) -> CorsLayer {
    let origins: Vec<HeaderValue> = config
        .allowed_origins
        .iter()
        .filter_map(|origin| HeaderValue::from_str(origin.as_str()).ok())
        .collect();
    CorsLayer::new()
        .allow_origin(AllowOrigin::list(origins))
        .allow_methods([Method::GET, Method::POST, Method::OPTIONS])
        .allow_headers([
            header::CONTENT_TYPE,
            header::ACCEPT,
            header::AUTHORIZATION,
            HeaderName::from_static("x-hpm-session"),
            HeaderName::from_static("last-event-id"),
            TRACEPARENT_HEADER,
            REQUEST_ID_HEADER,
        ])
        .expose_headers([TRACEPARENT_HEADER, TRACE_ID_HEADER, REQUEST_ID_HEADER])
}

/// Binds `state.config().bind_addr` and serves `hpm-api` until `shutdown` resolves.
///
/// On shutdown, writable WebSocket connections receive a best-effort close frame (1001).
/// After the HTTP drain, it waits up to one second for upgraded handlers to exit.
/// Dropping the serving future also requests graceful shutdown, without waiting for the drain.
/// Already running blocking HCL checks may finish later.
///
/// # Errors
///
/// Returns `std::io::Error` if binding the TCP listener or serving connections fails.
pub async fn serve_with_shutdown<F>(state: ApiState, shutdown: F) -> std::io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let bind_addr = state.config().bind_addr;
    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    tracing::info!(bind_addr = %local_addr, schema_version = API_SCHEMA_VERSION, "hpm_api_listening");
    serve_listener(listener, state, shutdown).await
}

async fn serve_listener(
    listener: tokio::net::TcpListener,
    state: ApiState,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    // Detached analyses stop with the last listener that shares this ApiState.
    let _serving = state.analyze_jobs().serve();
    // Axum drains active bodies. Wake only this listener's SSE streams, even if another
    // listener shares the same ApiState. A late request also observes the closed channel.
    let (signal, stop_streams) = tokio::sync::watch::channel(());
    let events = get(move |state, session, headers, query| async move {
        handlers::streaming::events_response(state, session, &headers, query, Some(signal))
    });
    // Axum detaches upgrades. Capture a receiver before handing off the socket
    // so the drain also counts upgrades racing shutdown.
    let (stop_sockets, socket_shutdown) = tokio::sync::watch::channel(false);
    let websocket = get(
        move |state, headers, ext: Option<axum::Extension<TraceContext>>, session, ws| async move {
            handlers::streaming::websocket_response(
                state,
                &headers,
                ext.as_ref(),
                session,
                ws,
                Some(socket_shutdown),
            )
        },
    );
    // Axum spawns the shutdown future. Keep the sender owned by the listener so
    // cancelling the listener itself also wakes the sockets.
    let stop_sockets = Arc::new(stop_sockets);
    let signal_sockets = Arc::downgrade(&stop_sockets);
    // The shutdown task can outlive a cancelled listener. Wake it on drop
    // so idle HTTP connections and SSE bodies also enter the normal drain.
    let (listening, cancelled) = tokio::sync::oneshot::channel::<()>();
    let result = axum::serve(listener, router_with_streams(state, events, websocket))
        .with_graceful_shutdown(async move {
            tokio::select! {
                () = shutdown => {}
                _ = cancelled => {}
            }
            drop(stop_streams);
            if let Some(signal) = signal_sockets.upgrade() {
                signal.send_replace(true);
            }
        })
        .await;
    drop(listening);
    // The router is gone, so only outstanding upgrades can hold receivers.
    if tokio::time::timeout(Duration::from_secs(1), stop_sockets.closed())
        .await
        .is_err()
    {
        tracing::warn!("timed out draining WebSocket upgrades");
    }
    result
}

/// Binds `state.config().bind_addr` and serves `hpm-api` until `Ctrl+C` (SIGINT) is received.
///
/// # Errors
///
/// Returns `std::io::Error` if binding the TCP listener or serving connections fails.
pub async fn serve(state: ApiState) -> std::io::Result<()> {
    serve_with_shutdown(state, async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await
}

/// Binds an ephemeral loopback listener (`127.0.0.1:0`) and spawns `hpm-api` on the current Tokio
/// runtime, returning the bound [`SocketAddr`] and a shutdown trigger channel.
///
/// # Errors
///
/// Returns `std::io::Error` if binding `127.0.0.1:0` fails.
pub async fn spawn_ephemeral_server(
    state: ApiState,
) -> std::io::Result<(SocketAddr, tokio::sync::oneshot::Sender<()>)> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(serve_listener(listener, state, async {
        let _ = rx.await;
    }));
    Ok((addr, tx))
}

#[cfg(test)]
#[tokio::test]
async fn cancelling_listener_drains_idle_connections_and_drops_the_shutdown_future() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let config = ApiConfig {
        session_token: String::from("test-cancelled-listener"),
        otlp_endpoint: None,
        ..ApiConfig::default()
    };
    let runtime =
        hpm_runtime::RuntimeConfig::strict_defaults(default_base_usdc()).expect("runtime config");
    let state = ApiState::from_workspace(&root, config, runtime).expect("load workspace");
    let snapshot = Arc::downgrade(&state.portfolio());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (mut stop, signal) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(serve_listener(listener, state, async {
        let _ = signal.await;
    }));

    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let mut events = client
        .get(format!("http://{addr}/v1/events"))
        .header(SESSION_HEADER, "test-cancelled-listener")
        .send()
        .await
        .unwrap();
    assert_eq!(events.status(), http::StatusCode::OK);
    assert!(events.chunk().await.unwrap().is_some());
    // Leave a second connection idle in the HTTP client's keep-alive pool.
    let health = client
        .get(format!("http://{addr}/healthz"))
        .send()
        .await
        .unwrap();
    assert_eq!(health.status(), http::StatusCode::OK);
    let _ = health.bytes().await.unwrap();

    server.abort();
    assert!(server.await.unwrap_err().is_cancelled());
    tokio::time::timeout(Duration::from_secs(5), async {
        stop.closed().await;
        assert!(events.chunk().await.unwrap().is_none());
        while snapshot.strong_count() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the listener should release both connections without a shutdown signal");
    drop(client);
}
