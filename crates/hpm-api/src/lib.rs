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
use axum::http::{
    Extensions, HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Version, header,
};
use axum::routing::{MethodRouter, get, post};
use axum::{Router, middleware};
use tower_http::compression::predicate::{DefaultPredicate, Predicate as _};
use tower_http::compression::{CompressionLayer, CompressionLevel};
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
    ApiInitError, ApiState, CachedExecution, CachedPlan, EncodedJsonResponse, LatestReviewRecord,
    build_conditional_json_response, build_protocol_catalog, default_base_usdc,
    empty_portfolio_snapshot, if_none_match_matches,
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

    // Apply HTTP `br`/`gzip` compression strictly to unary routes (NEVER to SSE `/v1/events` or
    // WebSocket `/v1/ws`) using dynamic-API quality 4 (high ratio without archival quality-11 CPU
    // stalls). Defense-in-depth `breach_safe_should_compress` predicate also refuses compression
    // for any response emitting `Set-Cookie`, `X-HPM-Session`, `X-CSRF-Token`,
    // `Cache-Control: no-transform`, or empty `204`/`304` responses.
    let compression = build_unary_compression_layer();

    let unary_routes = protected_routes
        .merge(public_unary_routes)
        .route_layer(middleware::from_fn_with_state(
            state.share(),
            telemetry::unary_timeout_middleware,
        ))
        .route_layer(compression);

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

fn breach_safe_should_compress(
    status: StatusCode,
    _version: Version,
    headers: &HeaderMap,
    _extensions: &Extensions,
) -> bool {
    if status == StatusCode::NO_CONTENT || status == StatusCode::NOT_MODIFIED {
        return false;
    }
    if headers.contains_key(header::SET_COOKIE)
        || headers.contains_key(&SESSION_HEADER)
        || headers.contains_key("x-csrf-token")
    {
        return false;
    }
    for value in headers.get_all(header::CACHE_CONTROL) {
        if let Ok(raw) = value.to_str()
            && raw
                .split(',')
                .any(|directive| directive.trim().eq_ignore_ascii_case("no-transform"))
        {
            return false;
        }
    }
    true
}

type UnaryCompressionPredicate = tower_http::compression::predicate::And<
    DefaultPredicate,
    fn(StatusCode, Version, &HeaderMap, &Extensions) -> bool,
>;

fn build_unary_compression_layer() -> CompressionLayer<UnaryCompressionPredicate> {
    let breach_guard: fn(StatusCode, Version, &HeaderMap, &Extensions) -> bool =
        breach_safe_should_compress;
    let predicate = DefaultPredicate::new().and(breach_guard);
    CompressionLayer::new()
        .br(true)
        .gzip(true)
        .quality(CompressionLevel::Precise(4))
        .compress_when(predicate)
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
            header::IF_NONE_MATCH,
            HeaderName::from_static("x-hpm-session"),
            HeaderName::from_static("last-event-id"),
            TRACEPARENT_HEADER,
            REQUEST_ID_HEADER,
        ])
        .expose_headers([
            header::ETAG,
            TRACEPARENT_HEADER,
            TRACE_ID_HEADER,
            REQUEST_ID_HEADER,
        ])
}

/// Binds `state.config().bind_addr` and serves `hpm-api` until `shutdown` resolves.
///
/// On shutdown, writable WebSocket connections receive a best-effort close frame (1001).
/// After the HTTP drain, it waits up to one second for upgraded handlers to exit.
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
    let result = axum::serve(listener, router_with_streams(state, events, websocket))
        .with_graceful_shutdown(async move {
            shutdown.await;
            drop(stop_streams);
            if let Some(signal) = signal_sockets.upgrade() {
                signal.send_replace(true);
            }
        })
        .await;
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
mod compression_and_cache_hardening_tests {
    use axum::body::Body;
    use axum::extract::{Extension, State};
    use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, header};
    use axum::response::{IntoResponse as _, Response};
    use axum::{Router, middleware, routing::get};
    use bytes::Bytes;
    use tower::ServiceExt as _;

    use super::{
        ApiConfig, ApiState, AuthenticatedSession, EncodedJsonResponse, SESSION_HEADER,
        SessionAuthMode, build_conditional_json_response, build_unary_compression_layer,
        default_base_usdc, telemetry::session_auth_middleware,
    };

    fn test_state_with_two_sessions() -> ApiState {
        let workspace_root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|p| p.parent())
            .expect("workspace root")
            .to_path_buf();
        let cfg = ApiConfig {
            session_auth_mode: SessionAuthMode::Required,
            session_token: String::from("hpm-session-alpha-0123456789abcdef"),
            additional_session_tokens: vec![String::from("hpm-session-beta-fedcba9876543210")],
            ..ApiConfig::default()
        };
        let runtime_cfg = hpm_runtime::RuntimeConfig::strict_defaults(default_base_usdc())
            .expect("strict runtime defaults");
        ApiState::from_workspace(&workspace_root, cfg, runtime_cfg).expect("load workspace state")
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end test covering Set-Cookie, X-HPM-Session, X-CSRF-Token, no-transform, and plain compression"
    )]
    async fn breach_safe_compression_excludes_cookies_tokens_csrf_and_no_transform() {
        let big_payload = "x".repeat(2048);
        let p_cookie = big_payload.clone();
        let p_session = big_payload.clone();
        let p_csrf = big_payload.clone();
        let p_notrans = big_payload.clone();
        let p_plain = big_payload;

        let app = Router::new()
            .route(
                "/cookie",
                get(move || {
                    let body = p_cookie.clone();
                    async move {
                        let mut resp = (StatusCode::OK, body).into_response();
                        resp.headers_mut().insert(
                            header::SET_COOKIE,
                            HeaderValue::from_static("sid=secret; HttpOnly; SameSite=Strict"),
                        );
                        resp
                    }
                }),
            )
            .route(
                "/session-echo",
                get(move || {
                    let body = p_session.clone();
                    async move {
                        let mut resp = (StatusCode::OK, body).into_response();
                        resp.headers_mut()
                            .insert(SESSION_HEADER, HeaderValue::from_static("secret-session"));
                        resp
                    }
                }),
            )
            .route(
                "/csrf",
                get(move || {
                    let body = p_csrf.clone();
                    async move {
                        let mut resp = (StatusCode::OK, body).into_response();
                        resp.headers_mut().insert(
                            HeaderName::from_static("x-csrf-token"),
                            HeaderValue::from_static("csrf-secret-value"),
                        );
                        resp
                    }
                }),
            )
            .route(
                "/no-transform",
                get(move || {
                    let body = p_notrans.clone();
                    async move {
                        let mut resp = (StatusCode::OK, body).into_response();
                        resp.headers_mut().insert(
                            header::CACHE_CONTROL,
                            HeaderValue::from_static("private, no-cache, no-transform"),
                        );
                        resp
                    }
                }),
            )
            .route(
                "/plain",
                get(move || {
                    let body = p_plain.clone();
                    async move { (StatusCode::OK, body).into_response() }
                }),
            )
            .route_layer(build_unary_compression_layer());

        for path in ["/cookie", "/session-echo", "/csrf", "/no-transform"] {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::GET)
                        .uri(path)
                        .header(header::ACCEPT_ENCODING, "br, gzip")
                        .body(Body::empty())
                        .expect("request"),
                )
                .await
                .expect("response");
            assert_eq!(resp.status(), StatusCode::OK);
            assert!(
                resp.headers().get(header::CONTENT_ENCODING).is_none(),
                "BREACH-sensitive or no-transform route {path} must NEVER be compressed"
            );
        }

        let plain = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/plain")
                    .header(header::ACCEPT_ENCODING, "br, gzip")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(plain.status(), StatusCode::OK);
        assert_eq!(
            plain
                .headers()
                .get(header::CONTENT_ENCODING)
                .and_then(|v| v.to_str().ok()),
            Some("br"),
            "ordinary non-secret response must still compress with br"
        );
    }

    async fn session_scoped_etag_handler(
        State(_state): State<ApiState>,
        Extension(session): Extension<AuthenticatedSession>,
        headers: HeaderMap,
    ) -> Response {
        let payload = format!(
            "{{\"session_slot\":\"{}\",\"padding\":\"{}\"}}",
            session.session_key,
            "a".repeat(256)
        );
        let encoded = EncodedJsonResponse::from_bytes(Bytes::from(payload.into_bytes()));
        build_conditional_json_response(&encoded, &headers, "application/json")
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end authenticated 200/304/cross-session/401 matrix asserting Cache-Control, Vary, and isolation"
    )]
    async fn authenticated_conditional_etag_304_enforces_cache_vary_and_session_isolation() {
        let state = test_state_with_two_sessions();
        let sess_a = "hpm-session-alpha-0123456789abcdef";
        let sess_b = "hpm-session-beta-fedcba9876543210";

        let app = Router::new()
            .route("/v1/session-etag-probe", get(session_scoped_etag_handler))
            .route_layer(middleware::from_fn_with_state(
                state.share(),
                session_auth_middleware,
            ))
            .route_layer(build_unary_compression_layer())
            .with_state(state);

        // 1. Session A initial GET -> 200 OK with private, no-cache + full Vary + strong ETag.
        let a_200 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/v1/session-etag-probe")
                    .header(&SESSION_HEADER, sess_a)
                    .header(header::ACCEPT_ENCODING, "br")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("resp");
        assert_eq!(a_200.status(), StatusCode::OK);
        assert_eq!(
            a_200
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("private, no-cache")
        );
        let vary_values: Vec<&str> = a_200
            .headers()
            .get_all(header::VARY)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        assert_eq!(
            vary_values,
            vec!["Accept-Encoding, Authorization, Cookie, X-HPM-Session"],
            "authenticated ETag response must emit exact non-duplicated Vary header"
        );
        let etag_a = a_200
            .headers()
            .get(header::ETAG)
            .and_then(|v| v.to_str().ok())
            .expect("ETag for session A")
            .to_string();

        // 2. Session A conditional GET with its own ETag -> 304 Not Modified with 0 bytes & same headers.
        let a_304 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/v1/session-etag-probe")
                    .header(&SESSION_HEADER, sess_a)
                    .header(header::IF_NONE_MATCH, etag_a.as_str())
                    .header(header::ACCEPT_ENCODING, "br")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("resp");
        assert_eq!(a_304.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(
            a_304
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("private, no-cache")
        );
        assert_eq!(
            a_304
                .headers()
                .get(header::VARY)
                .and_then(|v| v.to_str().ok()),
            Some("Accept-Encoding, Authorization, Cookie, X-HPM-Session")
        );
        assert!(a_304.headers().get(header::CONTENT_ENCODING).is_none());
        let a_304_body = axum::body::to_bytes(a_304.into_body(), 1024)
            .await
            .expect("body");
        assert!(a_304_body.is_empty());

        // 3. Session B presenting Session A's ETag -> MUST NOT get 304; gets 200 OK with distinct ETag.
        let b_200 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/v1/session-etag-probe")
                    .header(&SESSION_HEADER, sess_b)
                    .header(header::IF_NONE_MATCH, etag_a.as_str())
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("resp");
        assert_eq!(b_200.status(), StatusCode::OK);
        let etag_b = b_200
            .headers()
            .get(header::ETAG)
            .and_then(|v| v.to_str().ok())
            .expect("ETag for session B")
            .to_string();
        assert_ne!(
            etag_a, etag_b,
            "distinct sessions must produce distinct ETags"
        );
        let b_body = axum::body::to_bytes(b_200.into_body(), 4096)
            .await
            .expect("body");
        let b_text = String::from_utf8(b_body.to_vec()).expect("utf8");
        assert!(
            b_text.contains(
                AuthenticatedSession::from_token(sess_b)
                    .session_key
                    .as_str()
            ),
            "Session B must receive only Session B's payload"
        );
        assert!(
            !b_text.contains(
                AuthenticatedSession::from_token(sess_a)
                    .session_key
                    .as_str()
            ),
            "Session B must never receive Session A's payload"
        );

        // 4. Unauthenticated request presenting Session A's ETag -> 401 with private, no-store!
        let unauth = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/v1/session-etag-probe")
                    .header(header::IF_NONE_MATCH, etag_a.as_str())
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("resp");
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            unauth
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("private, no-store")
        );
        assert_eq!(
            unauth
                .headers()
                .get(header::VARY)
                .and_then(|v| v.to_str().ok()),
            Some("Accept-Encoding, Authorization, Cookie, X-HPM-Session")
        );
    }
}
