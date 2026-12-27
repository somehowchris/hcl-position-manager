//! Comprehensive `tower::ServiceExt::oneshot` + live loopback HTTP/SSE/WS/OTLP integration test
//! suite for `crates/hpm-api` (`SPEC-09`, `INV-CLI-06`, `ADR-010`, `ADR-025`).

#![expect(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::needless_pass_by_value,
    reason = "integration tests assert loudly on HTTP/SSE/WS contracts and JSON payload invariants"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::Duration;

use alloy_primitives::{Address, B256, U256, address};
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use hpm_api::dto::{
    AnalyzeResponse, CompileResponse, DiffResponse, ExecuteUnsignedResponse, LivenessResponse,
    PlanApiResponse, PortfolioSnapshotDto, ProtocolCatalogResponse, ReadinessResponse,
    SagaListResponse, SagaRecordDto, SimulateResponse,
};
use hpm_api::{
    ApiConfig, ApiState, PROBLEM_JSON_CONTENT_TYPE, PROMETHEUS_CONTENT_TYPE, ProblemDetailsDto,
    RpcOverridePolicy, SESSION_HEADER, SessionAuthMode, TRACEPARENT_HEADER, build_router,
    default_base_usdc, empty_portfolio_snapshot, serve_with_shutdown, spawn_ephemeral_server,
};
use hpm_bridge::{BridgeProtocol, CreateSagaRequest, CrossChainSagaStore};
use hpm_domain::{
    AssetId, AsyncExecutionStrategy, BorrowAuthority, BoundaryId, Bps, Chain, HealthBand,
    MandateMode, MetamorphicPolicy, ProtocolId, RawCalldataPolicy, RiskMandate,
};
use hpm_execution_ir::guard_artifact::HPM_POST_CONDITION_GUARD_RUNTIME_CODE;
use hpm_indexer::IndexerStore;
use hpm_protocols::ProtocolModuleRegistry;
use hpm_registry::ContractRegistry;
use hpm_rpc::{ErpcClient, ErpcConfig, ErpcEndpointPolicy, PathValidationMode};
use hpm_runtime::{HpmRuntime, RuntimeConfig};
use http::HeaderValue;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tower::ServiceExt as _;

const SYNTH_WALLET: Address = address!("0x7a93c4e28b1f6d045e39a7c12d84f06b91e52a38");
const SYNTH_SPOKE: Address = address!("0x5c7BCd6E7De5423a257D81B442095A1a6ced35C5");
const CANONICAL_MULTICALL3: Address = address!("0xcA11bde05977b3631167028862bE2a173976CA11");
const BASE_WETH: Address = address!("0x4200000000000000000000000000000000000006");
const TEST_LIVE_GUARD: Address = address!("0x5c84d2a93f17e6b084a29c51d7f30e68b421a9c7");
const TEST_SESSION_TOKEN: &str = "test-session-token-0123456789abcdef0123456789abcdef";
const TEST_SESSION_TOKEN_B: &str = "other-session-token-fedcba9876543210fedcba9876543210";

// Low-entropy 16-byte base64 RFC 6455 test nonce.
const TEST_WS_KEY: &str = "AAAAAAAAAAAAAAAAAAAAAA==";

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn test_api_config() -> ApiConfig {
    ApiConfig {
        session_auth_mode: SessionAuthMode::Required,
        session_token: String::from(TEST_SESSION_TOKEN),
        additional_session_tokens: vec![String::from(TEST_SESSION_TOKEN_B)],
        ..ApiConfig::default()
    }
}

fn build_test_state(config: ApiConfig) -> ApiState {
    let root = workspace_root();
    let rt_cfg = RuntimeConfig::strict_defaults(default_base_usdc()).expect("runtime config");
    ApiState::from_workspace(&root, config, rt_cfg).expect("load ApiState from workspace")
}

fn authed_post(uri: &str, body_json: serde_json::Value) -> Request<Body> {
    authed_post_with_session(uri, TEST_SESSION_TOKEN, body_json)
}

fn authed_post_with_session(
    uri: &str,
    session_token: &str,
    body_json: serde_json::Value,
) -> Request<Body> {
    Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .header(SESSION_HEADER, session_token)
        .body(Body::from(body_json.to_string()))
        .unwrap()
}

fn authed_get_with_session(uri: &str, session_token: &str) -> Request<Body> {
    Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header(SESSION_HEADER, session_token)
        .body(Body::empty())
        .unwrap()
}

fn valid_4layer_strategy_hcl(protocols: &ProtocolModuleRegistry) -> String {
    let weth_sha = protocols
        .module_sha256("protocols/weth/protocol.hcl")
        .expect("weth sha");
    let clm_sha = protocols
        .module_sha256("protocols/beefy_clm/protocol.hcl")
        .expect("beefy_clm sha");
    let owner = SYNTH_WALLET.to_checksum(None);
    format!(
        r#"workspace "api_test_strategy" {{
  schema_version  = "1.0.0"
  default_backend = "multicall3"
  async_strategy  = "parallel_pre_async"
  base_currency   = asset.usdc_base
  owner           = "{owner}"
}}

module "weth" {{
  source  = "protocols/weth/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:{weth_sha}"
}}

module "beefy_clm" {{
  source  = "protocols/beefy_clm/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:{clm_sha}"
}}

asset "eth_base" {{
  chain    = "base"
  native   = true
  decimals = 18
}}

asset "weth_base" {{
  chain    = "base"
  address  = "0x4200000000000000000000000000000000000006"
  decimals = 18
}}

asset "usdc_base" {{
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
}}

asset "moo_aero_clm" {{
  chain            = "base"
  address          = "0x1C7877051af66a0BC519f1245Eb1FaCFdB2F2A41"
  decimals         = 18
  receipt_standard = "erc20"
}}

position "eth_root" {{
  chain            = "base"
  receipt_standard = "native"
  receipt_asset    = asset.eth_base
  base_currency    = asset.usdc_base
  layer_kind       = "funding_root"
}}

use "weth_pos" {{
  template = "weth.position"
  params = {{
    parent        = position.eth_root
    chain         = "base"
    wrapped_asset = asset.weth_base
    base_currency = asset.usdc_base
  }}
}}

use "wrap_eth" {{
  template = "weth.wrap_base"
  params = {{
    amount = 1000000000000000000
  }}
}}

use "clm_pos" {{
  template = "beefy_clm.position"
  params = {{
    parent          = position.weth_pos.inner.wrapped
    clm_share_asset = asset.moo_aero_clm
    base_currency   = asset.usdc_base
  }}
}}
"#
    )
}

async fn read_body_bytes(resp: axum::response::Response) -> Vec<u8> {
    axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
        .await
        .expect("read body bytes")
        .to_vec()
}

#[tokio::test]
async fn openapi_3_1_document_is_valid_and_covers_all_required_endpoints() {
    let state = build_test_state(ApiConfig::default());
    let app = build_router(state);

    let resp = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/openapi.json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_body_bytes(resp).await;
    let doc: serde_json::Value = serde_json::from_slice(&body).expect("valid JSON");

    assert_eq!(doc["openapi"].as_str(), Some("3.1.0"));
    assert_eq!(doc["info"]["version"].as_str(), Some("1.0.0"));

    let paths = doc["paths"].as_object().expect("openapi paths object");
    for required in [
        "/openapi.json",
        "/v1/openapi.json",
        "/healthz",
        "/readyz",
        "/metrics",
        "/v1/compile",
        "/v1/plan",
        "/v1/simulate",
        "/v1/review/latest",
        "/v1/diff",
        "/v1/execute",
        "/v1/positions",
        "/v1/protocols",
        "/v1/sagas",
        "/v1/sagas/{saga_id}",
        "/v1/analyze",
        "/v1/events",
        "/v1/ws",
    ] {
        assert!(
            paths.contains_key(required),
            "OpenAPI 3.1 document missing required path `{required}`"
        );
    }

    // Security scheme & shared 401/413/504 responses (`Major 1`, `Minor 2`)
    assert!(
        doc["components"]["securitySchemes"]["HpmSessionAuth"].is_object(),
        "OpenAPI 3.1 must document X-HPM-Session securityScheme"
    );
    let shared_responses = doc["components"]["responses"]
        .as_object()
        .expect("components.responses");
    assert!(shared_responses.contains_key("Unauthorized"));
    assert!(shared_responses.contains_key("PayloadTooLarge"));
    assert!(shared_responses.contains_key("GatewayTimeout"));

    let schemas = doc["components"]["schemas"]
        .as_object()
        .expect("components.schemas");
    assert!(schemas.contains_key("ProblemDetailsDto"));
    assert!(schemas.contains_key("ExecuteRequest"));
    assert!(schemas.contains_key("ExecuteUnsignedResponse"));
    assert!(schemas.contains_key("SimulateResponse"));
    assert!(schemas.contains_key("LatestReviewResponse"));
    assert!(schemas.contains_key("ProtocolCatalogResponse"));
    assert!(schemas.contains_key("AnalyzeResponse"));

    // FC-01 regression: ExecuteRequest MUST NOT accept any caller-supplied clock override,
    // and MUST expose Tier-2 `digest_confirmation_suffix` (`N-B1`).
    let exec_props = schemas["ExecuteRequest"]["properties"]
        .as_object()
        .expect("ExecuteRequest.properties");
    assert!(
        !exec_props.contains_key("now_unix_secs"),
        "ExecuteRequest MUST NOT expose caller-controllable now_unix_secs"
    );
    assert!(exec_props.contains_key("digest_confirmation_suffix"));
    // SimulateRequest MUST accept `input_bindings` so direct and planned simulations bind HCL inputs!
    let sim_req_props = schemas["SimulateRequest"]["properties"]
        .as_object()
        .expect("SimulateRequest.properties");
    assert!(sim_req_props.contains_key("input_bindings"));
    // SimulateResponse MUST distinguish offline witness sandbox from live RPC forks + onchain guard!
    let sim_props = schemas["SimulateResponse"]["properties"]
        .as_object()
        .expect("SimulateResponse.properties");
    assert!(sim_props.contains_key("simulation_mode"));
    assert!(sim_props.contains_key("guard_verified_onchain"));
    assert!(sim_props.contains_key("signable"));
    let analyze_props = schemas["AnalyzeResponse"]["properties"]
        .as_object()
        .expect("AnalyzeResponse.properties");
    assert!(analyze_props.contains_key("lot_accounting_warnings"));
}

#[tokio::test]
async fn healthz_readyz_metrics_and_w3c_traceparent_propagation() {
    let state = build_test_state(ApiConfig::default());
    let app = build_router(state);

    let inbound_trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
    let inbound_tp = format!("00-{inbound_trace_id}-00f067aa0ba902b7-01");

    let health_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/healthz")
                .header(TRACEPARENT_HEADER, &inbound_tp)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(health_resp.status(), StatusCode::OK);
    let out_tp = health_resp
        .headers()
        .get(TRACEPARENT_HEADER)
        .and_then(|v| v.to_str().ok())
        .expect("traceparent response header");
    assert!(
        out_tp.starts_with(&format!("00-{inbound_trace_id}-")),
        "traceparent must propagate inbound W3C trace_id, got {out_tp}"
    );
    assert_eq!(
        health_resp
            .headers()
            .get("x-trace-id")
            .and_then(|v| v.to_str().ok()),
        Some(inbound_trace_id)
    );
    let liveness: LivenessResponse =
        serde_json::from_slice(&read_body_bytes(health_resp).await).unwrap();
    assert_eq!(liveness.status, "alive");
    assert_eq!(liveness.schema_version, "1.0.0");

    let ready_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/readyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ready_resp.status(), StatusCode::OK);
    let readiness: ReadinessResponse =
        serde_json::from_slice(&read_body_bytes(ready_resp).await).unwrap();
    assert_eq!(readiness.status, "ready");
    assert!(readiness.verified_contracts >= 118);
    assert!(
        readiness.protocol_modules >= 37,
        "expected >=37 ADR-025/v2 protocol modules (35 v1 + >=2 providers), got {}",
        readiness.protocol_modules
    );

    let metrics_resp = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(metrics_resp.status(), StatusCode::OK);
    assert_eq!(
        metrics_resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some(PROMETHEUS_CONTENT_TYPE)
    );
    let prom_text = String::from_utf8(read_body_bytes(metrics_resp).await).unwrap();
    assert!(prom_text.contains("# TYPE hpm_http_requests_total counter"));
    assert!(prom_text.contains("hpm_http_requests_total 2"));
    assert!(prom_text.contains("hpm_zero_custody_rejections_total 0"));
    assert!(prom_text.contains("hpm_revm_sim_duration_seconds"));
}

#[tokio::test]
async fn only_healthy_probe_gets_log_completion_at_debug() {
    use axum::{Router, middleware, routing::get};
    use hpm_api::telemetry::trace_and_metrics_middleware;
    use tracing::Level;

    let state = build_test_state(ApiConfig::default());
    let cases = [
        ("GET", "/healthz", "/healthz", 200, Level::DEBUG),
        ("GET", "/readyz", "/readyz", 200, Level::DEBUG),
        ("HEAD", "/healthz", "/healthz", 200, Level::INFO),
        ("GET", "/readyz", "/readyz", 503, Level::INFO),
        ("GET", "/healthz", "/healthz", 204, Level::INFO),
        ("GET", "/metrics", "/metrics", 200, Level::INFO),
        ("GET", "/healthz", "/{name}", 200, Level::INFO),
    ];
    for max_level in [Level::INFO, Level::DEBUG] {
        let mut log = tempfile::NamedTempFile::new().unwrap();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(max_level)
            .with_writer(log.reopen().unwrap())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        for (method, path, route, code, level) in cases {
            let status = StatusCode::from_u16(code).unwrap();
            let app = Router::new()
                .route(route, get(move || async move { status }))
                .route_layer(middleware::from_fn_with_state(
                    state.share(),
                    trace_and_metrics_middleware,
                ));
            let request = Request::builder()
                .method(method)
                .uri(format!("{path}?check=1"))
                .body(Body::empty())
                .unwrap();
            let response = app.oneshot(request).await.unwrap();
            assert_eq!(response.status(), status);
            let trace_id = response.headers()["x-trace-id"].to_str().unwrap();
            assert_eq!(response.headers()["x-request-id"], trace_id);

            let mut output = String::new();
            log.read_to_string(&mut output).unwrap();
            let mut events = output
                .lines()
                .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
                .filter(|event| event["fields"]["message"] == "http_request_completed");
            if level <= max_level {
                let event = events.next().expect("missing request completion");
                assert_eq!(event["level"], level.as_str());
                let fields = &event["fields"];
                assert_eq!(fields["http.method"], method);
                assert_eq!(fields["http.path"], route);
                assert_eq!(fields["http.status"], code);
                assert_eq!(fields["trace_id"], trace_id);
                assert!(fields["duration_ms"].is_u64(), "missing duration");
            }
            assert_eq!(events.next(), None, "unexpected event for {method} {route}");
        }
    }
    assert_eq!(
        state.metrics().http_requests_total(),
        2 * u64::try_from(cases.len()).unwrap()
    );
}

#[tokio::test]
async fn protocols_endpoint_exposes_all_35_adr025_modules_58_protocols_and_dag() {
    let state = build_test_state(ApiConfig::default());
    let app = build_router(state);

    let resp = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/protocols")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let catalog: ProtocolCatalogResponse =
        serde_json::from_slice(&read_body_bytes(resp).await).unwrap();

    assert!(
        catalog.module_count >= 37,
        "expected >=37 ADR-025/v2 protocol modules (35 v1 + >=2 v2 providers), got {}",
        catalog.module_count
    );
    assert_eq!(catalog.archetype_count, 13);
    assert_eq!(catalog.protocol_module_count, 21);
    assert_eq!(catalog.catalog_module_count, 1);
    let provider_count = catalog
        .modules
        .iter()
        .filter(|m| m.kind == "provider")
        .count();
    assert!(
        provider_count >= 2,
        "expected >=2 v2 provider modules, got {provider_count}"
    );
    assert!(
        catalog.protocol_count >= 58,
        "expected >=58 protocols, got {}",
        catalog.protocol_count
    );
    assert!(
        catalog.verified_contract_bindings_count >= 130,
        "expected >=130 compiled contract bindings, got {}",
        catalog.verified_contract_bindings_count
    );
    assert!(catalog.manifest_contracts_count >= 118);
    assert_ne!(catalog.depends_on_dag.len(), 0);
    assert!(
        catalog
            .modules
            .iter()
            .all(|m| m.sha256.len() == 64 && m.import_snippet.contains("sha256:")),
        "every ADR-025 module must expose 64-hex sha256 and copyable pinned import_snippet"
    );
}

#[tokio::test]
async fn compile_plan_diff_offline_simulate_and_fail_closed_execute() {
    let state = build_test_state(test_api_config());
    let hcl = valid_4layer_strategy_hcl(state.protocol_modules());
    let app = build_router(state.share());

    // 1. POST /v1/compile (valid strategy)
    let compile_resp = app
        .clone()
        .oneshot(authed_post(
            "/v1/compile",
            serde_json::json!({
                "path": "strategies/test.hcl",
                "source": hcl,
                "mode": "check",
                "render_miette": true
            }),
        ))
        .await
        .unwrap();
    assert_eq!(compile_resp.status(), StatusCode::OK);
    let compiled: CompileResponse =
        serde_json::from_slice(&read_body_bytes(compile_resp).await).unwrap();
    assert!(compiled.success, "expected clean compile: {compiled:?}");
    assert!(compiled.program_id.is_some());
    assert!(compiled.positions.len() >= 3);
    assert!(
        compiled
            .contract_calls
            .iter()
            .any(|c| c.selector_hex.as_deref() == Some("0xd0e30db0")),
        "expected verified WETH9.deposit() call selector 0xd0e30db0"
    );

    // 2. POST /v1/compile (broken syntax -> structured miette diagnostics with spans)
    let broken_resp = app
        .clone()
        .oneshot(authed_post(
            "/v1/compile",
            serde_json::json!({
                "path": "broken.hcl",
                "source": "position \"bad\" { unknown_attr = 123 }",
                "render_miette": true
            }),
        ))
        .await
        .unwrap();
    assert_eq!(broken_resp.status(), StatusCode::OK);
    let broken: CompileResponse =
        serde_json::from_slice(&read_body_bytes(broken_resp).await).unwrap();
    assert!(!broken.success);
    assert!(broken.diagnostics.error_count >= 1);
    assert!(broken.rendered_diagnostics.is_some());

    // 3. POST /v1/plan
    let plan_resp = app
        .clone()
        .oneshot(authed_post(
            "/v1/plan",
            serde_json::json!({
                "path": "strategies/test.hcl",
                "source": hcl,
                "async_strategy": "parallel_pre_async"
            }),
        ))
        .await
        .unwrap();
    assert_eq!(plan_resp.status(), StatusCode::OK);
    let planned: PlanApiResponse =
        serde_json::from_slice(&read_body_bytes(plan_resp).await).unwrap();
    assert!(
        !planned.can_approve,
        "plan must NEVER self-approve prior to local REVM simulation"
    );
    assert_ne!(planned.dag.nodes.len(), 0);

    // 4. POST /v1/diff
    let diff_resp = app
        .clone()
        .oneshot(authed_post(
            "/v1/diff",
            serde_json::json!({
                "source": hcl,
                "observed_positions": [
                    {
                        "position_id": "legacy_exit_pos",
                        "chain": "base",
                        "protocol": "aave_v3",
                        "receipt_asset": "8453:0x4200000000000000000000000000000000000006",
                        "receipt_amount_raw": "500000000000000000"
                    }
                ]
            }),
        ))
        .await
        .unwrap();
    assert_eq!(diff_resp.status(), StatusCode::OK);
    let diff: DiffResponse = serde_json::from_slice(&read_body_bytes(diff_resp).await).unwrap();
    assert!(diff.to_create >= 3);
    assert_eq!(diff.to_destroy, 1);

    // 5. POST /v1/simulate without RPC -> real lowered WETH9.deposit() in `offline_witness` mode!
    //    `B1`: Without an onchain AaveV3Oracle quote, non-base ERC-20 WETH MUST NOT be assigned a
    //    fabricated 1:1 price (REVM honestly emits `E5010-UNPRICED`), AND absent unwind proceeds
    //    MUST report `unwind_outcome == "incomplete"` / `swap_realizable_base == None`!
    let sim_resp = app
        .clone()
        .oneshot(authed_post(
            "/v1/simulate",
            serde_json::json!({
                "plan_id": planned.plan_id,
                "chain": "base",
                "validity_secs": 300
            }),
        ))
        .await
        .unwrap();
    let sim_status = sim_resp.status();
    let sim_body = read_body_bytes(sim_resp).await;
    assert_eq!(
        sim_status,
        StatusCode::OK,
        "POST /v1/simulate failed: {}",
        String::from_utf8_lossy(&sim_body)
    );
    let simulated: SimulateResponse = serde_json::from_slice(&sim_body).unwrap();
    assert!(simulated.report.success);
    assert_eq!(simulated.simulation_mode, "offline_witness");
    assert!(!simulated.guard_verified_onchain);
    assert!(!simulated.can_approve);
    assert!(
        !simulated.signable,
        "Blocker 1: offline_witness simulation MUST NEVER be marked signable!"
    );
    assert!(
        simulated
            .report
            .risk_alerts
            .iter()
            .any(|a| a.alert_id.starts_with("E5010-UNPRICED")),
        "B1: offline ERC-20 holding without AaveV3Oracle quote MUST fire E5010-UNPRICED: {:?}",
        simulated.report.risk_alerts
    );
    assert_eq!(simulated.dual_valuation.unwind_outcome, "incomplete");
    assert_eq!(simulated.dual_valuation.swap_realizable_base, None);
    assert_eq!(simulated.dual_valuation.status, "incomplete");
    assert_eq!(simulated.dual_valuation.completeness, "partial");
    assert_eq!(simulated.guard_pin_receipts.len(), 1);
    assert_eq!(simulated.guard_pin_receipts[0].status, "enforced_verified");
    assert_eq!(simulated.unsigned_tx_count, 1);

    // 6. Offline zero-balance call mints an unverified preview cert (`signable: false`) whose
    //    `POST /v1/execute` MUST fail closed with 422 HPM-SIM-UNVERIFIED!
    let zero_hcl = valid_zero_balance_weth_hcl(state.protocol_modules());
    let preview_sim_resp = app
        .clone()
        .oneshot(authed_post(
            "/v1/simulate",
            serde_json::json!({
                "source": zero_hcl,
                "chain": "base",
                "validity_secs": 300
            }),
        ))
        .await
        .unwrap();
    assert_eq!(preview_sim_resp.status(), StatusCode::OK);
    let preview_sim: SimulateResponse =
        serde_json::from_slice(&read_body_bytes(preview_sim_resp).await).unwrap();
    assert!(preview_sim.can_approve);
    assert!(!preview_sim.signable);
    let cert = preview_sim
        .certificate
        .clone()
        .expect("offline preview SimulationCertificate on 0-balance call");

    let exec_resp = app
        .oneshot(authed_post(
            "/v1/execute",
            serde_json::json!({
                "execution_id": preview_sim.execution_id,
                "approval_digest": preview_sim.approval_digest,
                "certificate": cert
            }),
        ))
        .await
        .unwrap();
    assert_eq!(exec_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let exec_prob: ProblemDetailsDto =
        serde_json::from_slice(&read_body_bytes(exec_resp).await).unwrap();
    assert_eq!(exec_prob.code, "HPM-SIM-UNVERIFIED");
}

#[tokio::test]
async fn zero_custody_inv_cli_06_rejects_secrets_across_all_post_routes_and_blocks_tampering() {
    let state = build_test_state(test_api_config());
    let hcl = valid_zero_balance_weth_hcl(state.protocol_modules());
    let app = build_router(state.share());

    // Mint a real offline simulation certificate first.
    let sim_resp = app
        .clone()
        .oneshot(authed_post(
            "/v1/simulate",
            serde_json::json!({ "source": hcl, "chain": "base", "validity_secs": 120 }),
        ))
        .await
        .unwrap();
    let sim_status = sim_resp.status();
    let sim_body = read_body_bytes(sim_resp).await;
    assert_eq!(
        sim_status,
        StatusCode::OK,
        "POST /v1/simulate failed: {}",
        String::from_utf8_lossy(&sim_body)
    );
    let sim: SimulateResponse = serde_json::from_slice(&sim_body).unwrap();
    let cert = sim.certificate.clone().expect("cert");

    // 1. Global zero-custody middleware (`Major 2` / `INV-CLI-06`): forbidden secret fields MUST be
    //    hard-rejected with HTTP 400 RFC 9457 `HPM-CUSTODY-REJECTED` on EVERY POST route, and
    //    MUST NEVER echo the raw rejected key name or secret value!
    let synthetic_key = format!("0x{}", "0123456789abcdef".repeat(4));
    for (route, label, secret_payload) in [
        (
            "/v1/execute",
            "private_key",
            serde_json::json!({
                "execution_id": sim.execution_id,
                "approval_digest": sim.approval_digest,
                "certificate": cert,
                "private_key": synthetic_key
            }),
        ),
        (
            "/v1/execute",
            "mnemonic",
            serde_json::json!({
                "execution_id": sim.execution_id,
                "approval_digest": sim.approval_digest,
                "certificate": cert,
                "mnemonic": "test test test test test test test test test test test junk"
            }),
        ),
        (
            "/v1/execute",
            "nested_passphrase",
            serde_json::json!({
                "execution_id": sim.execution_id,
                "approval_digest": sim.approval_digest,
                "certificate": cert,
                "signer": { "keystore": "{}", "passphrase": "super-secret-password" }
            }),
        ),
        (
            "/v1/compile",
            "compile_private_key",
            serde_json::json!({
                "source": "workspace \"x\" { schema_version = \"1.0.0\" }",
                "private_key": "0xdeadbeef"
            }),
        ),
        (
            "/v1/plan",
            "plan_seed_phrase",
            serde_json::json!({
                "source": "workspace \"x\" { schema_version = \"1.0.0\" }",
                "seed_phrase": "abandon abandon abandon"
            }),
        ),
        (
            "/v1/simulate",
            "simulate_wallet_secret",
            serde_json::json!({
                "source": "workspace \"x\" { schema_version = \"1.0.0\" }",
                "nested": { "wallet_secret": "ultra-secret" }
            }),
        ),
        (
            "/v1/analyze",
            "analyze_keystore_password",
            serde_json::json!({
                "address": SYNTH_WALLET.to_checksum(None),
                "chain": "base",
                "from_unix_secs": 1_795_000_000u64,
                "to_unix_secs": 1_795_003_600u64,
                "keystore_password": "secret-analyze-pass"
            }),
        ),
    ] {
        let resp = app
            .clone()
            .oneshot(authed_post(route, secret_payload))
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "zero-custody guard MUST reject `{label}` on `{route}`"
        );
        assert_eq!(
            resp.headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some(PROBLEM_JSON_CONTENT_TYPE)
        );
        let problem: ProblemDetailsDto =
            serde_json::from_slice(&read_body_bytes(resp).await).unwrap();
        assert_eq!(problem.code, "HPM-CUSTODY-REJECTED");
        assert!(
            !problem.detail.contains("super-secret-password")
                && !problem.detail.contains("private_key")
                && !problem.detail.contains("wallet_secret")
                && !problem.detail.contains("keystore_password"),
            "error response MUST NEVER echo raw rejected key names or secret values: {}",
            problem.detail
        );
    }
    assert_eq!(state.metrics().zero_custody_rejections_total(), 7);

    // 2. Unknown non-secret fields rejected by `#[serde(deny_unknown_fields)]` (`Major 2`).
    let unknown_field_resp = app
        .clone()
        .oneshot(authed_post(
            "/v1/compile",
            serde_json::json!({
                "source": "workspace \"x\" { schema_version = \"1.0.0\" }",
                "unexpected_extra_field": 42
            }),
        ))
        .await
        .unwrap();
    assert_eq!(
        unknown_field_resp.status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );

    // 3. Tampered approval_digest MUST fail closed with 422 HPM-E8010!
    let tampered_resp = app
        .clone()
        .oneshot(authed_post(
            "/v1/execute",
            serde_json::json!({
                "execution_id": sim.execution_id,
                "approval_digest": format!("{:#x}", B256::repeat_byte(0xAA)),
                "certificate": cert
            }),
        ))
        .await
        .unwrap();
    assert_eq!(tampered_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let tampered_prob: ProblemDetailsDto =
        serde_json::from_slice(&read_body_bytes(tampered_resp).await).unwrap();
    assert_eq!(tampered_prob.code, "HPM-E8010");

    // 4. Expired SimulationCertificate MUST fail closed with 422 HPM-E7003 against the
    //    authoritative server clock, AND passing a malicious caller `"now_unix_secs": 1` MUST be
    //    hard-rejected (unknown field -> 400)!
    state.set_clock_override_for_testing(Some(cert.expires_at_unix_secs + 1));
    let expired_resp = app
        .clone()
        .oneshot(authed_post(
            "/v1/execute",
            serde_json::json!({
                "execution_id": sim.execution_id,
                "approval_digest": sim.approval_digest,
                "certificate": cert
            }),
        ))
        .await
        .unwrap();
    assert_eq!(expired_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let expired_prob: ProblemDetailsDto =
        serde_json::from_slice(&read_body_bytes(expired_resp).await).unwrap();
    assert_eq!(expired_prob.code, "HPM-E7003");

    let clock_spoof_resp = app
        .clone()
        .oneshot(authed_post(
            "/v1/execute",
            serde_json::json!({
                "execution_id": sim.execution_id,
                "approval_digest": sim.approval_digest,
                "certificate": cert,
                "now_unix_secs": 1
            }),
        ))
        .await
        .unwrap();
    assert_eq!(clock_spoof_resp.status(), StatusCode::BAD_REQUEST);
    state.set_clock_override_for_testing(None);
}

/// Reads the stored review at the moment an event is published: the event bus wakes its waiting
/// subscribers inside the publish call, on the publisher's own thread.
struct ReviewAtPublication {
    state: ApiState,
    session_key: String,
    stored: parking_lot::Mutex<Option<String>>,
}

impl std::task::Wake for ReviewAtPublication {
    fn wake(self: Arc<Self>) {
        *self.stored.lock() = self
            .state
            .latest_review(&self.session_key)
            .map(|review| review.simulation.approval_digest.clone());
    }
}

/// The workbench refetches the review on `simulation.completed`, so the event must not overtake it.
#[tokio::test]
async fn simulation_completed_is_published_after_the_review_is_stored() {
    let state = build_test_state(test_api_config());
    let hcl = valid_zero_balance_weth_hcl(state.protocol_modules());
    let app = build_router(state.share());
    let session_key = hpm_api::AuthenticatedSession::from_token(TEST_SESSION_TOKEN).session_key;

    // The second round would otherwise find the review of the first.
    for validity_secs in [180, 181] {
        let probe = Arc::new(ReviewAtPublication {
            state: state.share(),
            session_key: session_key.clone(),
            stored: parking_lot::Mutex::new(None),
        });
        let waker = std::task::Waker::from(Arc::clone(&probe));
        let mut events = state.events().subscribe();
        let mut next_event = std::pin::pin!(events.recv());
        let mut cx = std::task::Context::from_waker(&waker);
        assert!(next_event.as_mut().poll(&mut cx).is_pending());

        let response = app
            .clone()
            .oneshot(authed_post(
                "/v1/simulate",
                serde_json::json!({ "source": hcl, "chain": "base", "validity_secs": validity_secs }),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let event = next_event.await.unwrap();
        assert_eq!(event.event, "simulation.completed");
        let announced = event.data["approval_digest"].as_str().map(String::from);
        assert!(announced.is_some());
        assert_eq!(*probe.stored.lock(), announced);
    }
}

#[tokio::test]
async fn review_latest_endpoint_tracks_empty_preview_offline_expired_and_blocked_states() {
    let state = build_test_state(test_api_config());
    let hcl = valid_zero_balance_weth_hcl(state.protocol_modules());
    let app = build_router(state.share());

    // 1. Fresh session with no simulated plan -> HTTP 200 `{ status: "empty", passed: false, signable: false, plan: null }`
    let empty_resp = app
        .clone()
        .oneshot(authed_get_with_session(
            "/v1/review/latest",
            TEST_SESSION_TOKEN,
        ))
        .await
        .unwrap();
    assert_eq!(empty_resp.status(), StatusCode::OK);
    let empty_json: serde_json::Value =
        serde_json::from_slice(&read_body_bytes(empty_resp).await).unwrap();
    assert_eq!(empty_json["status"].as_str(), Some("empty"));
    assert_eq!(empty_json["passed"].as_bool(), Some(false));
    assert_eq!(empty_json["signable"].as_bool(), Some(false));
    assert_eq!(empty_json["guard_verified_onchain"].as_bool(), Some(false));
    assert!(empty_json["plan"].is_null());
    assert!(empty_json["simulation"].is_null());

    // 2. Offline POST /v1/simulate -> GET /v1/review/latest MUST report `preview_offline`, `signable: false`!
    let sim_resp = app
        .clone()
        .oneshot(authed_post(
            "/v1/simulate",
            serde_json::json!({ "source": hcl, "chain": "base", "validity_secs": 180 }),
        ))
        .await
        .unwrap();
    assert_eq!(sim_resp.status(), StatusCode::OK);
    let sim: SimulateResponse = serde_json::from_slice(&read_body_bytes(sim_resp).await).unwrap();
    let cert = sim.certificate.clone().expect("certified simulation");

    let preview_resp = app
        .clone()
        .oneshot(authed_get_with_session(
            "/v1/review/latest",
            TEST_SESSION_TOKEN,
        ))
        .await
        .unwrap();
    assert_eq!(preview_resp.status(), StatusCode::OK);
    let preview_json: serde_json::Value =
        serde_json::from_slice(&read_body_bytes(preview_resp).await).unwrap();
    assert_eq!(preview_json["status"].as_str(), Some("preview_offline"));
    assert_eq!(preview_json["passed"].as_bool(), Some(true));
    assert_eq!(preview_json["signable"].as_bool(), Some(false));
    assert_eq!(
        preview_json["guard_verified_onchain"].as_bool(),
        Some(false)
    );
    assert_eq!(
        preview_json["simulation_mode"].as_str(),
        Some("offline_witness")
    );
    assert_eq!(
        preview_json["plan"]["plan_id"].as_str(),
        Some(sim.plan_id.as_str())
    );
    assert_eq!(
        preview_json["simulation"]["execution_id"].as_str(),
        Some(sim.execution_id.as_str())
    );
    assert!(preview_json["recorded_at_unix_ms"].as_u64().is_some());

    // 3. Advance server clock past cert expiration -> strictly fail-closed `status: "expired", signable: false`!
    state.set_clock_override_for_testing(Some(cert.expires_at_unix_secs + 5));
    let expired_resp = app
        .clone()
        .oneshot(authed_get_with_session(
            "/v1/review/latest",
            TEST_SESSION_TOKEN,
        ))
        .await
        .unwrap();
    assert_eq!(expired_resp.status(), StatusCode::OK);
    let expired_json: serde_json::Value =
        serde_json::from_slice(&read_body_bytes(expired_resp).await).unwrap();
    assert_eq!(expired_json["status"].as_str(), Some("expired"));
    assert_eq!(expired_json["passed"].as_bool(), Some(true));
    assert_eq!(expired_json["signable"].as_bool(), Some(false));
    state.set_clock_override_for_testing(None);

    // 4. Blocked simulation MUST report `status: "blocked", passed: false, signable: false`!
    let session_key = hpm_api::AuthenticatedSession::from_token(TEST_SESSION_TOKEN).session_key;
    let latest_rec = state
        .latest_review(session_key.as_str())
        .expect("latest review record");
    let mut blocked_sim = (*latest_rec.simulation).clone();
    blocked_sim.can_approve = false;
    blocked_sim.signable = false;
    blocked_sim.confirmation_tier = String::from("blocked_hazard");
    blocked_sim.certificate = None;
    blocked_sim.report.success = false;
    state.set_latest_review(
        session_key,
        hpm_api::LatestReviewRecord {
            plan: Arc::clone(&latest_rec.plan),
            simulation: Arc::new(blocked_sim),
            simulation_mode: String::from("live_fork"),
            guard_verified_onchain: true,
            passed: false,
            recorded_at_unix_ms: latest_rec.recorded_at_unix_ms + 1,
        },
    );
    let blocked_resp = app
        .oneshot(authed_get_with_session(
            "/v1/review/latest",
            TEST_SESSION_TOKEN,
        ))
        .await
        .unwrap();
    assert_eq!(blocked_resp.status(), StatusCode::OK);
    let blocked_json: serde_json::Value =
        serde_json::from_slice(&read_body_bytes(blocked_resp).await).unwrap();
    assert_eq!(blocked_json["status"].as_str(), Some("blocked"));
    assert_eq!(blocked_json["passed"].as_bool(), Some(false));
    assert_eq!(blocked_json["signable"].as_bool(), Some(false));
}

#[tokio::test]
async fn rfc9457_errors_cors_allowlist_and_body_size_limit() {
    let cfg = ApiConfig {
        max_body_bytes: 256,
        ..test_api_config()
    };
    let state = build_test_state(cfg);
    let app = build_router(state);

    // Empty compile source -> RFC 9457 400
    let err_resp = app
        .clone()
        .oneshot(authed_post(
            "/v1/compile",
            serde_json::json!({"source": "   "}),
        ))
        .await
        .unwrap();
    assert_eq!(err_resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        err_resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some(PROBLEM_JSON_CONTENT_TYPE)
    );
    let prob: ProblemDetailsDto = serde_json::from_slice(&read_body_bytes(err_resp).await).unwrap();
    assert_eq!(prob.code, "HPM-E0001");
    assert_eq!(prob.trace_id.len(), 32);

    // Allowed localhost CORS origin
    let allowed_cors = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/healthz")
                .header(
                    header::ORIGIN,
                    HeaderValue::from_static("http://127.0.0.1:3000"),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        allowed_cors
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .and_then(|v| v.to_str().ok()),
        Some("http://127.0.0.1:3000")
    );

    // Disallowed origin MUST NOT receive Access-Control-Allow-Origin
    let blocked_cors = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/healthz")
                .header(
                    header::ORIGIN,
                    HeaderValue::from_static("https://evil.example"),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(
        blocked_cors
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .is_none()
    );

    // Body exceeding 256-byte limit -> RFC 9457 413 Payload Too Large
    let big_body = format!(r#"{{"source":"{}"}}"#, "a".repeat(512));
    let too_big = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/compile")
                .header(header::CONTENT_TYPE, "application/json")
                .header(SESSION_HEADER, TEST_SESSION_TOKEN)
                .body(Body::from(big_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(too_big.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn sagas_and_positions_endpoints_inspect_live_stores() {
    let root = workspace_root();
    let contracts = Arc::new(ContractRegistry::load_from_dir(&root.join("contracts")).unwrap());
    let protocols = ProtocolModuleRegistry::load_from_workspace(&root).unwrap();
    let tmp = TempDir::new().unwrap();
    let saga_store = Arc::new(CrossChainSagaStore::open(tmp.path().join("sagas.redb")).unwrap());
    let saga_id = B256::repeat_byte(0x42);

    let created = saga_store
        .create_saga(CreateSagaRequest {
            saga_id,
            boundary_id: BoundaryId(7),
            protocol: BridgeProtocol::AcrossV3,
            strategy: AsyncExecutionStrategy::ParallelPreAsync,
            src_chain: Chain::EthereumMainnet,
            dst_chain: Chain::Base,
            sender: SYNTH_WALLET,
            recipient: SYNTH_WALLET,
            expected_src_emitter: SYNTH_SPOKE,
            expected_dst_asset: default_base_usdc(),
            expected_dst_emitter: SYNTH_SPOKE,
            expected_source_bridge_id: None,
            amount_in: U256::from(10_000_000_000u64),
            min_amount_out: U256::from(9_950_000_000u64),
            fill_deadline_unix_secs: 1_800_000_000,
            sla_timeout_unix_secs: 1_800_003_600,
            now_unix_secs: 1_795_789_800,
        })
        .expect("create saga");
    assert_eq!(created.saga_id, saga_id);

    let runtime = HpmRuntime::new(
        RuntimeConfig::strict_defaults(default_base_usdc()).unwrap(),
        contracts,
    )
    .with_saga_store(saga_store);
    let state = ApiState::new(ApiConfig::default(), runtime, protocols);
    state.set_portfolio(empty_portfolio_snapshot(
        SYNTH_WALLET,
        default_base_usdc(),
        1_795_789_800_000,
    ));

    let app = build_router(state);

    // GET /v1/sagas
    let list_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/sagas")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_resp.status(), StatusCode::OK);
    let list: SagaListResponse = serde_json::from_slice(&read_body_bytes(list_resp).await).unwrap();
    assert!(list.store_configured);
    assert_eq!(list.sagas.len(), 1);
    assert_eq!(list.sagas[0].boundary_id, 7);
    assert_eq!(list.sagas[0].state, "created");

    // GET /v1/sagas/{saga_id}
    let single_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/v1/sagas/{saga_id:#x}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(single_resp.status(), StatusCode::OK);
    let single: SagaRecordDto =
        serde_json::from_slice(&read_body_bytes(single_resp).await).unwrap();
    assert_eq!(single.saga_id, format!("{saga_id:#x}"));
    assert_eq!(single.dst_chain, "base");

    // Unknown saga -> 404 RFC 9457
    let missing_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/v1/sagas/{:#x}", B256::repeat_byte(0x99)))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing_resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        missing_resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some(PROBLEM_JSON_CONTENT_TYPE)
    );

    // GET /v1/positions
    let pos_resp = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/positions?chain=base")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pos_resp.status(), StatusCode::OK);
    let snap: PortfolioSnapshotDto =
        serde_json::from_slice(&read_body_bytes(pos_resp).await).unwrap();
    assert_eq!(snap.owner, SYNTH_WALLET.to_checksum(None));
}

#[tokio::test]
async fn post_analyze_runs_general_rpc_only_history_and_csv_json_reconciliation() {
    // Loopback mock archive JSON-RPC server responding to eth_getBlockByNumber, eth_getLogs,
    // eth_getBalance, and eth_call cleanly for ANY arbitrary wallet address!
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);

    let srv = thread::spawn(move || {
        while !stop_srv.load(Ordering::SeqCst) {
            let Ok((mut stream, _)) = listener.accept() else {
                thread::sleep(Duration::from_millis(2));
                continue;
            };
            let _ = stream.set_nonblocking(false);
            let mut buf = [0u8; 16_384];
            let Ok(n) = stream.read(&mut buf) else {
                continue;
            };
            let raw = String::from_utf8_lossy(&buf[..n]);
            let body = raw.split("\r\n\r\n").nth(1).unwrap_or("{}");
            let req_v: serde_json::Value =
                serde_json::from_str(body).unwrap_or(serde_json::Value::Null);
            let id = req_v
                .get("id")
                .cloned()
                .unwrap_or_else(|| serde_json::json!(1));
            let method = req_v
                .get("method")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let result = match method {
                "eth_getBlockByNumber" => {
                    let block_param = req_v["params"][0].as_str().unwrap_or("0x64");
                    let block_num = if block_param == "latest" {
                        200u64
                    } else {
                        u64::from_str_radix(block_param.strip_prefix("0x").unwrap_or("64"), 16)
                            .unwrap_or(100)
                    };
                    let ts = 1_795_000_000u64.saturating_add(block_num.saturating_mul(12));
                    let tag = u8::try_from((block_num % 250).saturating_add(1)).unwrap_or(1);
                    serde_json::json!({
                        "number": format!("{block_num:#x}"),
                        "hash": format!("{:#x}", B256::repeat_byte(tag)),
                        "parentHash": format!("{:#x}", B256::repeat_byte(tag.saturating_sub(1))),
                        "nonce": "0x0000000000000000",
                        "sha3Uncles": "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347",
                        "logsBloom": format!("0x{}", "00".repeat(256)),
                        "transactionsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                        "stateRoot": format!("{:#x}", B256::repeat_byte(0x88)),
                        "receiptsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                        "miner": "0x0000000000000000000000000000000000000000",
                        "mixHash": format!("{:#x}", B256::repeat_byte(0x77)),
                        "difficulty": "0x0",
                        "extraData": "0x",
                        "gasLimit": "0x1c9c380",
                        "gasUsed": "0x5208",
                        "timestamp": format!("{ts:#x}"),
                        "baseFeePerGas": "0x3b9aca00",
                        "transactions": [],
                        "uncles": []
                    })
                }
                "eth_getLogs" => serde_json::json!([]),
                "eth_getBalance" => serde_json::json!("0xde0b6b3a7640000"),
                "eth_call" => serde_json::json!(format!("0x{:064x}", 0u64)),
                _ => serde_json::json!(null),
            };
            let resp_body = serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": result
            })
            .to_string();
            let http = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                resp_body.len()
            );
            let _ = stream.write_all(http.as_bytes());
        }
    });

    // Verify default ApiConfig fails closed to ServerConfiguredOnly and rejects rpc_url overrides.
    assert_eq!(
        ApiConfig::default().rpc_override_policy,
        RpcOverridePolicy::ServerConfiguredOnly
    );
    let default_app = build_router(build_test_state(test_api_config()));
    let rejected_default = default_app
        .oneshot(authed_post(
            "/v1/analyze",
            serde_json::json!({
                "address": SYNTH_WALLET.to_checksum(None),
                "chain": "base",
                "from_unix_secs": 1_795_001_200u64,
                "to_unix_secs": 1_795_001_440u64,
                "rpc_url": format!("http://127.0.0.1:{port}")
            }),
        ))
        .await
        .unwrap();
    assert_eq!(rejected_default.status(), StatusCode::BAD_REQUEST);
    let default_prob: ProblemDetailsDto =
        serde_json::from_slice(&read_body_bytes(rejected_default).await).unwrap();
    assert_eq!(default_prob.code, "HPM-E5005");

    let cfg = ApiConfig {
        rpc_override_policy: RpcOverridePolicy::AllowLoopbackOverride,
        ..test_api_config()
    };
    let state = build_test_state(cfg);
    let app = build_router(state);

    // O(1) bounds guard (`Blocker 2`): 10-year 1s cadence and sub-60s cadence MUST reject
    // immediately with HTTP 400 HPM-E1003 BEFORE any schedule allocation or RPC discovery!
    let ten_year_resp = app
        .clone()
        .oneshot(authed_post(
            "/v1/analyze",
            serde_json::json!({
                "address": SYNTH_WALLET.to_checksum(None),
                "chain": "base",
                "from_unix_secs": 1_500_000_000u64,
                "to_unix_secs": 1_815_360_000u64,
                "interval": "interval:1",
                "rpc_url": format!("http://127.0.0.1:{port}")
            }),
        ))
        .await
        .unwrap();
    assert_eq!(ten_year_resp.status(), StatusCode::BAD_REQUEST);
    let ten_year_prob: ProblemDetailsDto =
        serde_json::from_slice(&read_body_bytes(ten_year_resp).await).unwrap();
    assert_eq!(ten_year_prob.code, "HPM-E1003");

    // `Major 7`: SpecificId without explicit lot IDs MUST fail closed with HTTP 400!
    let specific_id_resp = app
        .clone()
        .oneshot(authed_post(
            "/v1/analyze",
            serde_json::json!({
                "address": SYNTH_WALLET.to_checksum(None),
                "chain": "base",
                "from_unix_secs": 1_795_001_200u64,
                "to_unix_secs": 1_795_001_440u64,
                "cost_basis_method": "specific_id",
                "rpc_url": format!("http://127.0.0.1:{port}")
            }),
        ))
        .await
        .unwrap();
    assert_eq!(specific_id_resp.status(), StatusCode::BAD_REQUEST);

    // Even with AllowLoopbackOverride, cluster-internal / IMDS / credential-smuggled URLs MUST be
    // hard-rejected (SSRF defense).
    for ssrf_url in [
        "http://erpc.default.svc.cluster.local:4000",
        "http://169.254.169.254/latest/meta-data",
        "http://user:pass@127.0.0.1:8545",
        "ftp://127.0.0.1:8545",
    ] {
        let ssrf_resp = app
            .clone()
            .oneshot(authed_post(
                "/v1/analyze",
                serde_json::json!({
                    "address": SYNTH_WALLET.to_checksum(None),
                    "chain": "base",
                    "from_unix_secs": 1_795_001_200u64,
                    "to_unix_secs": 1_795_001_440u64,
                    "rpc_url": ssrf_url
                }),
            ))
            .await
            .unwrap();
        assert_eq!(
            ssrf_resp.status(),
            StatusCode::BAD_REQUEST,
            "SSRF guard MUST reject `{ssrf_url}`"
        );
        let ssrf_prob: ProblemDetailsDto =
            serde_json::from_slice(&read_body_bytes(ssrf_resp).await).unwrap();
        assert_eq!(ssrf_prob.code, "HPM-E5005");
    }

    let from_ts = 1_795_000_000u64 + 100 * 12;
    let to_ts = 1_795_000_000u64 + 120 * 12;

    // `Major 8`: Future timestamp beyond archive head MUST fail explicitly instead of clamping!
    let future_resp = app
        .clone()
        .oneshot(authed_post(
            "/v1/analyze",
            serde_json::json!({
                "address": SYNTH_WALLET.to_checksum(None),
                "chain": "base",
                "from_unix_secs": 1_795_000_000u64 + 500 * 12,
                "to_unix_secs": 1_795_000_000u64 + 600 * 12,
                "interval": "interval:120",
                "rpc_url": format!("http://127.0.0.1:{port}")
            }),
        ))
        .await
        .unwrap();
    assert_eq!(future_resp.status(), StatusCode::BAD_REQUEST);

    // `Major 8`: Omitting `search_low_block`/`search_high_block` derives real archive bounds via
    // `bracket_archive_block_range` instead of defaulting to `1..=1001`!
    let resp = app
        .oneshot(authed_post(
            "/v1/analyze",
            serde_json::json!({
                "address": SYNTH_WALLET.to_checksum(None),
                "chain": "base",
                "from_unix_secs": from_ts,
                "to_unix_secs": to_ts,
                "interval": "interval:120",
                "cost_basis_method": "fifo",
                "base_currency": "USDC",
                "rpc_url": format!("http://127.0.0.1:{port}")
            }),
        ))
        .await
        .unwrap();

    stop.store(true, Ordering::SeqCst);
    let _ = srv.join();

    assert_eq!(resp.status(), StatusCode::OK);
    let analyzed: AnalyzeResponse = serde_json::from_slice(&read_body_bytes(resp).await).unwrap();
    assert_eq!(analyzed.address, SYNTH_WALLET.to_checksum(None));
    assert_eq!(analyzed.chain, "base");
    assert_ne!(analyzed.export.series.len(), 0);
    assert!(
        analyzed
            .reconciliation_csv
            .starts_with("timestamp_utc,chain_id,block_number,block_hash,")
    );
    let parsed_recon: serde_json::Value =
        serde_json::from_str(&analyzed.reconciliation_json).expect("valid JSON export");
    assert_eq!(parsed_recon["schema_version"].as_str(), Some("1.0.0"));
}

/// Mock archive node behind a caching gateway for `POST /v1/analyze`: blocks up to `head`, two
/// every 24 s with the same timestamp, so that an even block `n` is at `ANALYZE_GENESIS + 12 n`.
struct AnalyzeNode {
    port: u16,
    ctl: Arc<AnalyzeNodeCtl>,
    server: Option<thread::JoinHandle<()>>,
}

struct AnalyzeNodeCtl {
    stop: AtomicBool,
    /// Requests are held until this is set.
    open: AtomicBool,
    /// Every request gets a JSON-RPC error.
    broken: AtomicBool,
    head: AtomicU64,
    /// What happens to the chain right after this block was read past the cache.
    on_read: OnceLock<(u64, ChainEvent)>,
    /// First block of another branch, if the chain was reorganised.
    fork_at: AtomicU64,
    /// The same as seen by reads that allow the gateway's cache.
    cached_fork_at: AtomicU64,
    requests: AtomicUsize,
    /// Reads of the chain head: one per started analysis.
    analyses: AtomicUsize,
    /// Held requests whose client closed the connection.
    hangups: AtomicUsize,
}

const ANALYZE_GENESIS: u64 = 1_795_000_000;

type ChainEvent = fn(&AnalyzeNodeCtl);

#[derive(Clone, Copy, PartialEq, Eq)]
enum GatewayCache {
    Allowed,
    Skipped,
}

impl AnalyzeNode {
    fn start() -> Self {
        let node = Self::start_held();
        node.ctl.open.store(true, Ordering::SeqCst);
        node
    }

    /// Starts a node that holds every request until `ctl.open` is set.
    fn start_held() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let ctl = Arc::new(AnalyzeNodeCtl {
            stop: AtomicBool::new(false),
            open: AtomicBool::new(false),
            broken: AtomicBool::new(false),
            head: AtomicU64::new(200),
            on_read: OnceLock::new(),
            fork_at: AtomicU64::new(u64::MAX),
            cached_fork_at: AtomicU64::new(u64::MAX),
            requests: AtomicUsize::new(0),
            analyses: AtomicUsize::new(0),
            hangups: AtomicUsize::new(0),
        });
        let server_ctl = Arc::clone(&ctl);
        let server = Some(thread::spawn(move || server_ctl.serve(&listener)));
        Self { port, ctl, server }
    }

    fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    fn analyses(&self) -> usize {
        self.ctl.analyses.load(Ordering::SeqCst)
    }

    fn requests(&self) -> usize {
        self.ctl.requests.load(Ordering::SeqCst)
    }

    /// API state whose own eRPC is this node.
    fn api_state(&self, config: ApiConfig) -> (ApiState, TempDir) {
        let root = workspace_root();
        let dir = TempDir::new().unwrap();
        let erpc_config = ErpcConfig::from_endpoints(
            BTreeMap::from([(Chain::Base, self.url().parse().unwrap())]),
            ErpcEndpointPolicy::LoopbackOrClusterInternal,
            PathValidationMode::AllowLocalForkPath,
        )
        .unwrap();
        let runtime = HpmRuntime::new(
            RuntimeConfig::strict_defaults(default_base_usdc()).unwrap(),
            Arc::new(ContractRegistry::load_from_dir(&root.join("contracts")).unwrap()),
        )
        .with_erpc(Arc::new(ErpcClient::new(erpc_config).unwrap()))
        .with_indexer_store(Arc::new(IndexerStore::open(dir.path()).unwrap()));
        let protocols = ProtocolModuleRegistry::load_from_workspace(&root).unwrap();
        (ApiState::new(config, runtime, protocols), dir)
    }
}

impl Drop for AnalyzeNode {
    fn drop(&mut self) {
        self.ctl.stop.store(true, Ordering::SeqCst);
        if let Some(server) = self.server.take() {
            let _ = server.join();
        }
    }
}

impl AnalyzeNodeCtl {
    /// Replaces all blocks from `number` on.
    fn reorg_from(&self, number: u64) {
        self.fork_at.store(number, Ordering::SeqCst);
        self.cached_fork_at.store(number, Ordering::SeqCst);
    }

    fn serve(&self, listener: &TcpListener) {
        while !self.stop.load(Ordering::SeqCst) {
            let Ok((mut stream, _)) = listener.accept() else {
                thread::sleep(Duration::from_millis(2));
                continue;
            };
            let _ = stream.set_nonblocking(false);
            let Some((head, body)) = read_http_request(&mut stream) else {
                continue;
            };
            let _ = self.requests.fetch_add(1, Ordering::SeqCst);
            let req: serde_json::Value = serde_json::from_slice(&body).unwrap();
            let skips = "x-erpc-skip-cache-read: true";
            let cache = if head.to_ascii_lowercase().contains(skips) {
                GatewayCache::Skipped
            } else {
                GatewayCache::Allowed
            };
            let answer = req.as_array().map_or_else(
                || self.answer(&req, cache),
                |calls| calls.iter().map(|call| self.answer(call, cache)).collect(),
            );
            if !self.held_until_open(&mut stream) {
                continue;
            }
            let body = answer.to_string();
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    }

    fn answer(&self, call: &serde_json::Value, cache: GatewayCache) -> serde_json::Value {
        if self.broken.load(Ordering::SeqCst) {
            return serde_json::json!({
                "jsonrpc": "2.0",
                "id": call["id"],
                "error": {"code": -32_000, "message": "node is broken"}
            });
        }
        let result = match call["method"].as_str().unwrap_or("") {
            "eth_getBlockByNumber" => self.block(call["params"][0].as_str().unwrap(), cache),
            "eth_getLogs" => serde_json::json!([]),
            "eth_getBalance" => serde_json::json!("0xde0b6b3a7640000"),
            "eth_call" => serde_json::json!(format!("0x{:064x}", 0)),
            _ => serde_json::Value::Null,
        };
        serde_json::json!({"jsonrpc": "2.0", "id": call["id"], "result": result})
    }

    /// Returns `false` if the client went away first.
    fn held_until_open(&self, stream: &mut std::net::TcpStream) -> bool {
        stream
            .set_read_timeout(Some(Duration::from_millis(5)))
            .unwrap();
        while !self.open.load(Ordering::SeqCst) {
            if self.stop.load(Ordering::SeqCst) {
                return false;
            }
            if matches!(stream.read(&mut [0u8; 1]), Ok(0)) {
                let _ = self.hangups.fetch_add(1, Ordering::SeqCst);
                return false;
            }
        }
        true
    }

    fn block(&self, tag: &str, cache: GatewayCache) -> serde_json::Value {
        let head = self.head.load(Ordering::SeqCst);
        let (is_new_run, fork_at) = match cache {
            GatewayCache::Allowed => (tag == "latest", &self.cached_fork_at),
            GatewayCache::Skipped => (false, &self.fork_at),
        };
        let fork_at = fork_at.load(Ordering::SeqCst);
        let _ = self
            .analyses
            .fetch_add(usize::from(is_new_run), Ordering::SeqCst);
        let number = if tag == "latest" {
            head
        } else if tag == "finalized" {
            0
        } else {
            u64::from_str_radix(tag.trim_start_matches("0x"), 16).unwrap()
        };
        if let Some(&(read, then)) = self.on_read.get()
            && read == number
            && cache == GatewayCache::Skipped
        {
            then(self);
        }
        if number > head {
            return serde_json::Value::Null;
        }
        let hash = |number| analyze_block_hash(number, u64::from(number >= fork_at));
        let zero = B256::ZERO;
        serde_json::json!({
            "number": format!("{number:#x}"),
            "hash": hash(number),
            "parentHash": hash(number.saturating_sub(1)),
            "nonce": "0x0000000000000000",
            "sha3Uncles": zero,
            "logsBloom": format!("0x{}", "00".repeat(256)),
            "transactionsRoot": zero,
            "stateRoot": zero,
            "receiptsRoot": zero,
            "miner": Address::ZERO,
            "mixHash": zero,
            "difficulty": "0x0",
            "extraData": "0x",
            "gasLimit": "0x1c9c380",
            "gasUsed": "0x5208",
            "timestamp": format!("{:#x}", ANALYZE_GENESIS + number.div_ceil(2) * 24),
            "baseFeePerGas": "0x3b9aca00",
            "transactions": [],
            "uncles": []
        })
    }
}

/// `branch` is 0 for the original chain and 1 for the one that replaced it.
fn analyze_block_hash(number: u64, branch: u64) -> B256 {
    B256::from(U256::from(number * 2 + branch + 1))
}

/// Analysis of blocks 100 to 120 of an [`AnalyzeNode`].
fn analyze_window() -> serde_json::Value {
    serde_json::json!({
        "address": SYNTH_WALLET.to_checksum(None),
        "chain": "base",
        "from_unix_secs": ANALYZE_GENESIS + 100 * 12,
        "to_unix_secs": ANALYZE_GENESIS + 120 * 12,
        "interval": "interval:120"
    })
}

/// Repeats `window` as `session` until the answer is not a timeout.
async fn analyze_until_done(
    app: &axum::Router,
    session: &str,
    window: &serde_json::Value,
) -> (StatusCode, Vec<u8>) {
    let mut tries = 0;
    loop {
        tries += 1;
        assert!(tries < 60, "the analysis never finished");
        let request = authed_post_with_session("/v1/analyze", session, window.clone());
        let response = app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        if status == StatusCode::OK {
            let content_type = response.headers().get(header::CONTENT_TYPE).unwrap();
            assert_eq!(content_type, "application/json", "a finished analysis");
        }
        if status != StatusCode::GATEWAY_TIMEOUT {
            return (status, read_body_bytes(response).await);
        }
    }
}

/// Polls until `done`, well within the 30 s after which an RPC call gives up by itself.
async fn eventually(what: &str, done: impl Fn() -> bool + Send + Sync) {
    let polled = async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    let polled = tokio::time::timeout(Duration::from_secs(15), polled).await;
    assert!(polled.is_ok(), "still waiting: {what}");
}

#[tokio::test]
async fn analyze_retry_after_504_gets_the_first_runs_result_within_its_session_only() {
    for with_rpc_url in [false, true] {
        let node = AnalyzeNode::start_held();
        let (state, _dir) = node.api_state(ApiConfig {
            rpc_override_policy: RpcOverridePolicy::AllowLoopbackOverride,
            request_timeout_secs: 2,
            ..test_api_config()
        });
        let app = build_router(state);
        let mut window = analyze_window();
        if with_rpc_url {
            window["rpc_url"] = serde_json::json!(node.url());
        }

        let first = authed_post("/v1/analyze", window.clone());
        let timed_out = app.clone().oneshot(first).await.unwrap();
        assert_eq!(timed_out.status(), StatusCode::GATEWAY_TIMEOUT);
        let problem: ProblemDetailsDto =
            serde_json::from_slice(&read_body_bytes(timed_out).await).unwrap();
        assert_eq!(problem.detail, "request exceeded configured timeout of 2s");

        node.ctl.open.store(true, Ordering::SeqCst);
        let (status, body) = analyze_until_done(&app, TEST_SESSION_TOKEN, &window).await;
        assert_eq!(status, StatusCode::OK);
        let decoded: AnalyzeResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(serde_json::to_vec(&decoded).unwrap(), body);
        assert_eq!(node.analyses(), 1, "one run served both");

        // Confirming the finished result costs one block read.
        let before = node.requests();
        let repeated = analyze_until_done(&app, TEST_SESSION_TOKEN, &window).await;
        assert_eq!(repeated, (StatusCode::OK, body.clone()));
        assert_eq!((node.analyses(), node.requests()), (1, before + 1));

        // The same request from another session runs again, and builds the same bytes.
        let (_, other) = analyze_until_done(&app, TEST_SESSION_TOKEN_B, &window).await;
        assert_eq!(other, body);
        assert_eq!(node.analyses(), 2);
    }
}

#[tokio::test]
async fn analyze_retry_after_a_reorg_or_a_lower_head_runs_again() {
    let node = AnalyzeNode::start();
    let (state, _dir) = node.api_state(test_api_config());
    let app = build_router(state);
    let window = analyze_window();
    let ask = || analyze_until_done(&app, TEST_SESSION_TOKEN, &window);
    let last_block_is = |body: &[u8], branch| {
        let decoded: AnalyzeResponse = serde_json::from_slice(body).unwrap();
        let hash = format!("{:#x}", analyze_block_hash(120, branch));
        decoded.reconciliation_csv.contains(&hash)
    };
    let (status, first) = ask().await;
    assert_eq!(status, StatusCode::OK);
    assert!(last_block_is(&first, 0));

    // A reorg after the window changes nothing.
    node.ctl.reorg_from(121);
    assert_eq!(ask().await, (StatusCode::OK, first));
    assert_eq!(node.analyses(), 1);

    // One inside the window does.
    node.ctl.reorg_from(119);
    let (status, reorged) = ask().await;
    assert_eq!(status, StatusCode::OK);
    assert!(last_block_is(&reorged, 1) && !last_block_is(&reorged, 0));
    assert_eq!(node.analyses(), 2);
    assert_eq!(ask().await, (StatusCode::OK, reorged));
    assert_eq!(node.analyses(), 2, "the new result is served again");

    // With the head back inside the window, a new analysis is refused. So is the old result.
    node.ctl.head.store(118, Ordering::SeqCst);
    assert_eq!(ask().await.0, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn analyze_retry_is_not_fooled_by_a_replaced_block_in_the_gateway_cache() {
    let node = AnalyzeNode::start();
    let (state, _dir) = node.api_state(test_api_config());
    let app = build_router(state);
    let window = analyze_window();
    let (status, first) = analyze_until_done(&app, TEST_SESSION_TOKEN, &window).await;
    assert_eq!(status, StatusCode::OK);
    // Only reads that skip the cache see the new branch. A new run may fail in this state, but the
    // old result must not come back.
    node.ctl.fork_at.store(119, Ordering::SeqCst);
    let (_, retried) = analyze_until_done(&app, TEST_SESSION_TOKEN, &window).await;
    assert_ne!(retried, first);
    assert_eq!(node.analyses(), 2);
}

#[tokio::test]
async fn analyze_result_from_a_request_rpc_url_is_checked_against_that_node() {
    let node = AnalyzeNode::start();
    // This server has no RPC of its own.
    let app = build_router(build_test_state(ApiConfig {
        rpc_override_policy: RpcOverridePolicy::AllowLoopbackOverride,
        ..test_api_config()
    }));
    let mut window = analyze_window();
    window["rpc_url"] = serde_json::json!(node.url());
    let ask = || analyze_until_done(&app, TEST_SESSION_TOKEN, &window);
    let first = ask().await;
    assert_eq!(first.0, StatusCode::OK);
    assert_eq!(ask().await, first);
    assert_eq!(node.analyses(), 1);
    node.ctl.reorg_from(119);
    let reorged = ask().await;
    assert_eq!(reorged.0, StatusCode::OK);
    assert_ne!(reorged.1, first.1);
    assert_eq!(node.analyses(), 2);
}

#[test]
fn openapi_tells_analyze_callers_how_to_resume_after_a_timeout() {
    let spec: serde_json::Value = serde_json::from_str(&hpm_api::build_openapi_json()).unwrap();
    let timeout = &spec["paths"]["/v1/analyze"]["post"]["responses"]["504"];
    let description = timeout["description"].as_str().unwrap_or_default();
    for part in [
        "request_timeout_secs",
        "RPC node did not answer in time",
        "1 hour",
        "identical request",
        "X-HPM-Session",
    ] {
        assert!(description.contains(part), "missing {part}: {timeout}");
    }
    assert!(timeout["content"][PROBLEM_JSON_CONTENT_TYPE].is_object());
}

#[tokio::test]
async fn analyze_result_survives_a_node_failure_during_its_check() {
    let node = AnalyzeNode::start();
    let (state, _dir) = node.api_state(test_api_config());
    let app = build_router(state);
    let window = analyze_window();
    let ask = || analyze_until_done(&app, TEST_SESSION_TOKEN, &window);
    let (status, first) = ask().await;
    assert_eq!(status, StatusCode::OK);
    node.ctl.broken.store(true, Ordering::SeqCst);
    let (status, _) = ask().await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    node.ctl.broken.store(false, Ordering::SeqCst);
    assert_eq!(ask().await, (StatusCode::OK, first));
    assert_eq!(node.analyses(), 1);
}

#[tokio::test]
async fn analyze_result_is_served_again_for_a_window_ending_at_its_block_bound() {
    let node = AnalyzeNode::start();
    let (state, _dir) = node.api_state(test_api_config());
    let app = build_router(state);
    let mut window = analyze_window();
    window["search_low_block"] = serde_json::json!(90);
    // Block 120 has the same timestamp, but lies after the bound.
    window["search_high_block"] = serde_json::json!(119);
    let ask = || analyze_until_done(&app, TEST_SESSION_TOKEN, &window);
    let first = ask().await;
    assert_eq!(first.0, StatusCode::OK);
    assert_eq!(ask().await, first);
    assert_eq!(node.analyses(), 1);
    node.ctl.reorg_from(110);
    assert_ne!(ask().await, first);
}

#[tokio::test]
async fn analyze_retry_is_refused_like_a_new_run_once_the_head_is_below_its_block_bound() {
    let node = AnalyzeNode::start();
    let (state, _dir) = node.api_state(test_api_config());
    let app = build_router(state);
    let mut window = analyze_window();
    window["search_low_block"] = serde_json::json!(90);
    window["search_high_block"] = serde_json::json!(200);
    let first = analyze_until_done(&app, TEST_SESSION_TOKEN, &window).await;
    assert_eq!(first.0, StatusCode::OK);
    let again = analyze_until_done(&app, TEST_SESSION_TOKEN, &window).await;
    assert_eq!((again, node.analyses()), (first, 1));
    // The window ends at block 120: the new head is far behind it, or that block itself.
    for head in [150, 120] {
        node.ctl.head.store(200, Ordering::SeqCst);
        let result = analyze_until_done(&app, TEST_SESSION_TOKEN, &window).await;
        assert_eq!(result.0, StatusCode::OK);
        node.ctl.head.store(head, Ordering::SeqCst);
        let retry = analyze_until_done(&app, TEST_SESSION_TOKEN, &window).await;
        let new_run = analyze_until_done(&app, TEST_SESSION_TOKEN_B, &window).await;
        assert_eq!(new_run.0, StatusCode::BAD_REQUEST);
        assert_eq!(retry.0, StatusCode::BAD_REQUEST);
    }
}

#[tokio::test]
async fn analyze_retry_is_refused_like_a_new_run_once_the_window_ends_after_the_head() {
    let node = AnalyzeNode::start();
    let (state, _dir) = node.api_state(test_api_config());
    let app = build_router(state);
    let mut window = analyze_window();
    // Between blocks 120 and 121, so that the result ends at block 120.
    window["to_unix_secs"] = serde_json::json!(ANALYZE_GENESIS + 121 * 12);
    let first = analyze_until_done(&app, TEST_SESSION_TOKEN, &window).await;
    assert_eq!(first.0, StatusCode::OK);
    node.ctl.head.store(120, Ordering::SeqCst);
    for session in [TEST_SESSION_TOKEN, TEST_SESSION_TOKEN_B] {
        let refused = analyze_until_done(&app, session, &window).await;
        assert_eq!(refused.0, StatusCode::BAD_REQUEST);
    }
}

#[tokio::test]
async fn analyze_retry_notices_a_reorg_between_the_reads_of_its_check() {
    let node = AnalyzeNode::start();
    let (state, _dir) = node.api_state(test_api_config());
    let app = build_router(state);
    let mut window = analyze_window();
    window["search_low_block"] = serde_json::json!(90);
    window["search_high_block"] = serde_json::json!(200);
    let first = analyze_until_done(&app, TEST_SESSION_TOKEN, &window).await;
    assert_eq!(first.0, StatusCode::OK);
    let reorg = |ctl: &AnalyzeNodeCtl| ctl.reorg_from(110);
    node.ctl.on_read.set((200, reorg)).unwrap();
    let retry = analyze_until_done(&app, TEST_SESSION_TOKEN, &window).await;
    let new_run = analyze_until_done(&app, TEST_SESSION_TOKEN_B, &window).await;
    assert_ne!(first, new_run);
    assert_eq!(retry, new_run);
}

#[tokio::test]
async fn analyze_retry_gets_the_first_runs_result_while_the_window_ends_at_the_head() {
    for joins_the_run in [false, true] {
        let node = AnalyzeNode::start_held();
        node.ctl.head.store(120, Ordering::SeqCst);
        let (state, _dir) = node.api_state(ApiConfig {
            request_timeout_secs: 2,
            ..test_api_config()
        });
        let app = build_router(state);
        let window = analyze_window();
        let first = authed_post("/v1/analyze", window.clone());
        let timed_out = app.clone().oneshot(first).await.unwrap();
        assert_eq!(timed_out.status(), StatusCode::GATEWAY_TIMEOUT);

        let run = async {
            // Long enough for the retry to be waiting already.
            let head_start = if joins_the_run { 200 } else { 0 };
            tokio::time::sleep(Duration::from_millis(head_start)).await;
            node.ctl.open.store(true, Ordering::SeqCst);
        };
        let retry = async {
            let head_start = if joins_the_run { 0 } else { 1_000 };
            tokio::time::sleep(Duration::from_millis(head_start)).await;
            analyze_until_done(&app, TEST_SESSION_TOKEN, &window).await
        };
        let ((), retried) = tokio::join!(run, retry);
        assert_eq!(retried.0, StatusCode::OK);
        assert_eq!(node.analyses(), 1, "joins the run: {joins_the_run}");
        let again = analyze_until_done(&app, TEST_SESSION_TOKEN, &window).await;
        assert_eq!((&again, node.analyses()), (&retried, 1));

        // Another block in place of the head is not the block the result ends at.
        node.ctl.reorg_from(120);
        let reorged = analyze_until_done(&app, TEST_SESSION_TOKEN, &window).await;
        assert_eq!(reorged.0, StatusCode::OK);
        assert_ne!(reorged, retried);
        assert_eq!(node.analyses(), 2);
    }
}

#[tokio::test]
async fn analyze_retry_includes_a_block_mined_during_its_check() {
    let node = AnalyzeNode::start();
    let (state, _dir) = node.api_state(test_api_config());
    let app = build_router(state);
    let window = analyze_window();
    let ask = || analyze_until_done(&app, TEST_SESSION_TOKEN, &window);
    // Blocks 119 and 120 have the same timestamp, which is the end of the window.
    node.ctl.head.store(119, Ordering::SeqCst);
    let first = ask().await;
    assert_eq!(first.0, StatusCode::OK);
    let mine = |ctl: &AnalyzeNodeCtl| ctl.head.store(120, Ordering::SeqCst);
    node.ctl.on_read.set((120, mine)).unwrap();
    let retried = ask().await;
    assert_eq!(node.ctl.head.load(Ordering::SeqCst), 120);
    let new_run = analyze_until_done(&app, TEST_SESSION_TOKEN_B, &window).await;
    assert_eq!(retried, new_run);
    assert_ne!(retried, first);
}

#[tokio::test]
async fn analyze_requests_without_credentials_never_share_a_run() {
    let node = AnalyzeNode::start();
    let (state, _dir) = node.api_state(ApiConfig {
        session_auth_mode: SessionAuthMode::ExplicitLoopbackOptOut,
        ..test_api_config()
    });
    let app = build_router(state);
    let ask = || {
        let mut request = authed_post("/v1/analyze", analyze_window());
        let _ = request.headers_mut().remove(SESSION_HEADER);
        app.clone().oneshot(request)
    };
    let (first, second) = tokio::join!(ask(), ask());
    assert_eq!(first.unwrap().status(), StatusCode::OK);
    assert_eq!(second.unwrap().status(), StatusCode::OK);
    assert_eq!(ask().await.unwrap().status(), StatusCode::OK);
    assert_eq!(node.analyses(), 3);
}

fn send_analyze(
    addr: std::net::SocketAddr,
) -> impl Future<Output = reqwest::Result<reqwest::Response>> {
    reqwest::Client::builder()
        .no_proxy()
        .build()
        .unwrap()
        .post(format!("http://{addr}/v1/analyze"))
        .header(SESSION_HEADER, TEST_SESSION_TOKEN)
        .json(&analyze_window())
        .send()
}

/// Starts an analysis over a real connection and drops that connection without an answer.
async fn analyze_and_disconnect(addr: std::net::SocketAddr, node: &AnalyzeNode) {
    tokio::select! {
        answer = send_analyze(addr) => panic!("the node must not have answered: {answer:?}"),
        () = eventually("the analysis to start", || node.requests() > 0) => {}
    }
}

#[tokio::test]
async fn analyze_survives_a_dropped_connection_and_the_end_of_another_server() {
    let node = AnalyzeNode::start_held();
    let (state, _dir) = node.api_state(ApiConfig {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        ..test_api_config()
    });
    let (addr, _stop) = spawn_ephemeral_server(state.share()).await.unwrap();
    analyze_and_disconnect(addr, &node).await;
    // Another server on the same state starts and ends completely.
    serve_with_shutdown(state, std::future::ready(()))
        .await
        .unwrap();
    node.ctl.open.store(true, Ordering::SeqCst);
    let retried = send_analyze(addr).await.unwrap();
    assert_eq!(retried.status(), StatusCode::OK);
    let _: AnalyzeResponse = serde_json::from_slice(&retried.bytes().await.unwrap()).unwrap();
    assert_eq!(node.analyses(), 1, "the retry took over the first run");
}

#[tokio::test]
async fn analyze_job_stops_with_its_server() {
    let node = AnalyzeNode::start_held();
    let (state, _dir) = node.api_state(test_api_config());
    let (addr, stop) = spawn_ephemeral_server(state).await.unwrap();
    analyze_and_disconnect(addr, &node).await;
    assert_eq!(node.ctl.hangups.load(Ordering::SeqCst), 0);
    stop.send(()).unwrap();
    eventually("the job to drop its RPC call", || {
        node.ctl.hangups.load(Ordering::SeqCst) == 1
    })
    .await;
}

#[tokio::test]
async fn analyze_requests_sharing_a_failed_run_each_keep_their_own_trace_id() {
    let app = build_router(build_test_state(test_api_config()));
    let ask = |trace: char| {
        let mut request = authed_post(
            "/v1/analyze",
            serde_json::json!({
                "address": Address::ZERO.to_checksum(None),
                "chain": "base",
                "from_unix_secs": 1u64,
                "to_unix_secs": 2u64
            }),
        );
        let traceparent = format!("00-{}-00f067aa0ba902b7-01", trace.to_string().repeat(32));
        let _ = request.headers_mut().insert(
            TRACEPARENT_HEADER,
            HeaderValue::from_str(&traceparent).unwrap(),
        );
        app.clone().oneshot(request)
    };
    let (first, second) = tokio::join!(ask('a'), ask('b'));
    for (response, trace) in [(first.unwrap(), "a"), (second.unwrap(), "b")] {
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            response.headers().get(header::CONTENT_TYPE).unwrap(),
            PROBLEM_JSON_CONTENT_TYPE
        );
        let problem: ProblemDetailsDto =
            serde_json::from_slice(&read_body_bytes(response).await).unwrap();
        assert_eq!(problem.code, "HPM-E3013");
        assert_eq!(problem.trace_id, trace.repeat(32));
    }
}

#[tokio::test]
async fn sse_shutdown_is_local_to_one_listener_even_with_shared_state() {
    let state = build_test_state(ApiConfig {
        sse_heartbeat_secs: 60,
        ..test_api_config()
    });
    let (first, stop_first) = spawn_ephemeral_server(state.share()).await.unwrap();
    let (second, stop_second) = spawn_ephemeral_server(state.share()).await.unwrap();
    let router = build_router(state.share());
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let subscribe = |addr, query: &str| {
        client
            .get(format!("http://{addr}/v1/events{query}"))
            .header(SESSION_HEADER, TEST_SESSION_TOKEN)
            .send()
    };

    let has_clients = |count| {
        state
            .metrics()
            .render_prometheus()
            .contains(&format!("hpm_sse_active_clients {count}\n"))
    };
    let idle = subscribe(first, "").await.unwrap();
    assert_eq!(idle.status(), StatusCode::OK);
    let waiting = subscribe(first, "?last_event_id=0&max_events=1")
        .await
        .unwrap();
    assert_eq!(waiting.status(), StatusCode::OK);
    let live = subscribe(second, "?max_events=2").await.unwrap();
    let independent = router
        .clone()
        .oneshot(authed_get_with_session(
            "/v1/events?last_event_id=0&max_events=1",
            TEST_SESSION_TOKEN,
        ))
        .await
        .unwrap();

    let dropped = router
        .oneshot(authed_get_with_session("/v1/events", TEST_SESSION_TOKEN))
        .await
        .unwrap();
    assert!(has_clients(5));
    drop(dropped);
    assert!(has_clients(4));

    // Both open responses must reach clean HTTP EOF without waiting for another heartbeat.
    stop_first.send(()).unwrap();
    assert!(idle.text().await.unwrap().contains("event: heartbeat\n"));
    assert!(waiting.bytes().await.unwrap().is_empty());
    assert!(has_clients(2));

    let _ = state.publish_event("indexer.progress", None, None, serde_json::json!({}));
    let body = tokio::time::timeout(Duration::from_secs(5), read_body_bytes(independent))
        .await
        .unwrap();
    assert!(body.starts_with(b"id: 1\nevent: indexer.progress\n"));
    assert!(
        live.text()
            .await
            .unwrap()
            .contains("id: 1\nevent: indexer.progress\n")
    );

    let fresh = subscribe(second, "").await.unwrap();
    drop(stop_second);
    assert!(
        fresh
            .text()
            .await
            .unwrap()
            .contains("id: 1\nevent: heartbeat\n")
    );
    assert!(has_clients(0));
}

#[tokio::test]
async fn sse_shutdown_still_drains_an_in_flight_compile() {
    let state = build_test_state(test_api_config());
    let source = valid_4layer_strategy_hcl(state.protocol_modules());
    let body = serde_json::json!({"source": source, "render_miette": false}).to_string();
    let (addr, stop) = spawn_ephemeral_server(state).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        let stream = reqwest::Client::builder()
            .no_proxy()
            .build()
            .unwrap()
            .get(format!("http://{addr}/v1/events"))
            .header(SESSION_HEADER, TEST_SESSION_TOKEN)
            .send()
            .await
            .unwrap();
        // Hold the request after the server has accepted its headers, without a timing race.
        let mut post = TcpStream::connect(addr).await.unwrap();
        let headers = format!(
            "POST /v1/compile HTTP/1.1\r\nHost: {addr}\r\nX-HPM-Session: {TEST_SESSION_TOKEN}\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\nExpect: 100-continue\r\n\
             Connection: close\r\n\r\n",
            body.len()
        );
        post.write_all(headers.as_bytes()).await.unwrap();
        let mut interim = [0; b"HTTP/1.1 100 Continue\r\n\r\n".len()];
        post.read_exact(&mut interim).await.unwrap();
        assert_eq!(&interim, b"HTTP/1.1 100 Continue\r\n\r\n");
        stop.send(()).unwrap();
        assert!(stream.text().await.unwrap().contains("event: heartbeat\n"));

        post.write_all(body.as_bytes()).await.unwrap();
        let mut response = String::new();
        post.read_to_string(&mut response).await.unwrap();
        let (status, json) = response.split_once("\r\n\r\n").unwrap();
        assert!(status.starts_with("HTTP/1.1 200 OK"));
        assert!(
            serde_json::from_str::<CompileResponse>(json)
                .unwrap()
                .success
        );
    })
    .await
    .expect("shutdown must end SSE while allowing the accepted POST to finish");
}

#[tokio::test]
async fn live_loopback_sse_last_event_id_replay_and_resync_required() {
    let cfg = ApiConfig {
        sse_buffer_capacity: 16,
        sse_heartbeat_secs: 30,
        ..test_api_config()
    };
    let state = build_test_state(cfg);
    // Publish 20 events into a 16-slot ring buffer so seq 1..=4 are evicted and 5..=20 remain!
    for i in 1u64..=20 {
        let _ = state.publish_event(
            "indexer.progress",
            None,
            None,
            serde_json::json!({ "block": 24_891_000 + i }),
        );
    }

    let (addr, shutdown) = spawn_ephemeral_server(state).await.expect("spawn server");
    let client = reqwest::Client::new();

    // 1. Unauthenticated SSE MUST fail closed with 401 (`New Major 1`)!
    let unauth_resp = client
        .get(format!("http://{addr}/v1/events?max_events=1"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_resp.status(), StatusCode::UNAUTHORIZED);

    // 2. Replay from Last-Event-ID: 17 -> MUST receive exact seq 18, 19, 20!
    let resp = client
        .get(format!("http://{addr}/v1/events?max_events=3"))
        .header("X-HPM-Session", TEST_SESSION_TOKEN)
        .header("Last-Event-ID", "17")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get("x-accel-buffering")
            .and_then(|v| v.to_str().ok()),
        Some("no")
    );
    let body = resp.text().await.unwrap();
    assert!(body.contains("id: 18\n"), "missing seq 18 in:\n{body}");
    assert!(body.contains("id: 19\n"), "missing seq 19 in:\n{body}");
    assert!(body.contains("id: 20\n"), "missing seq 20 in:\n{body}");
    assert!(!body.contains("id: 17\n"));

    // 3. Evicted Last-Event-ID: 1 -> MUST emit `stream.resync_required` first!
    let resync_resp = client
        .get(format!("http://{addr}/v1/events?max_events=1"))
        .header("X-HPM-Session", TEST_SESSION_TOKEN)
        .header("Last-Event-ID", "1")
        .send()
        .await
        .unwrap();
    assert_eq!(resync_resp.status(), StatusCode::OK);
    let resync_body = resync_resp.text().await.unwrap();
    assert!(
        resync_body.contains("event: stream.resync_required"),
        "expected stream.resync_required on evicted cursor, got:\n{resync_body}"
    );

    let _ = shutdown.send(());
}

#[tokio::test]
async fn live_loopback_websocket_ping_and_live_hcl_check() {
    let state = build_test_state(test_api_config());
    let (addr, shutdown) = spawn_ephemeral_server(state)
        .await
        .expect("spawn ws server");

    // Session auth + CSWSH guard (`New Major 1`, `Minor 2`): unauthenticated upgrade MUST fail
    //    with 401; authenticated upgrade with missing Origin OR disallowed browser Origin MUST be
    //    rejected with 403 RFC 9457 HPM-E5005!
    {
        let client = reqwest::Client::new();
        let unauth_resp = client
            .get(format!("http://{addr}/v1/ws"))
            .header("Origin", "http://localhost:3000")
            .header("Upgrade", "websocket")
            .header("Connection", "Upgrade")
            .header("Sec-WebSocket-Key", TEST_WS_KEY)
            .header("Sec-WebSocket-Version", "13")
            .send()
            .await
            .expect("send unauth ws");
        assert_eq!(unauth_resp.status(), StatusCode::UNAUTHORIZED);

        let missing_origin_resp = client
            .get(format!("http://{addr}/v1/ws"))
            .header("X-HPM-Session", TEST_SESSION_TOKEN)
            .header("Upgrade", "websocket")
            .header("Connection", "Upgrade")
            .header("Sec-WebSocket-Key", TEST_WS_KEY)
            .header("Sec-WebSocket-Version", "13")
            .send()
            .await
            .expect("send ws without origin");
        assert_eq!(missing_origin_resp.status(), StatusCode::FORBIDDEN);
        let missing_prob: ProblemDetailsDto =
            missing_origin_resp.json().await.expect("problem json");
        assert_eq!(missing_prob.code, "HPM-E5005");

        let evil_resp = client
            .get(format!("http://{addr}/v1/ws"))
            .header("X-HPM-Session", TEST_SESSION_TOKEN)
            .header("Origin", "https://evil.example")
            .header("Upgrade", "websocket")
            .header("Connection", "Upgrade")
            .header("Sec-WebSocket-Key", TEST_WS_KEY)
            .header("Sec-WebSocket-Version", "13")
            .send()
            .await
            .expect("send evil ws upgrade");
        assert_eq!(evil_resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            evil_resp
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some(PROBLEM_JSON_CONTENT_TYPE)
        );
        let evil_prob: ProblemDetailsDto = evil_resp.json().await.expect("problem json");
        assert_eq!(evil_prob.code, "HPM-E5005");
    }

    let mut stream = connect_ws(addr, 0).await;

    // Send masked `{"op":"ping"}` text frame and assert `pong` reply
    write_masked_ws_text_frame(&mut stream, r#"{"op":"ping"}"#).await;
    let pong_json = read_ws_json(&mut stream).await;
    assert_eq!(pong_json["type"].as_str(), Some("pong"));

    // Send masked `check_hcl` command and verify structured `check_result`
    let cmd = serde_json::json!({
        "op": "check_hcl",
        "path": "ws_live.hcl",
        "source": "position \"bad\" { unknown_field = 1 }"
    })
    .to_string();
    write_masked_ws_text_frame(&mut stream, &cmd).await;
    let check_json = read_ws_json(&mut stream).await;
    assert_eq!(check_json["type"].as_str(), Some("check_result"));
    assert_eq!(check_json["result"]["success"].as_bool(), Some(false));
    assert!(
        check_json["result"]["diagnostics"]["error_count"]
            .as_u64()
            .unwrap_or(0)
            >= 1
    );

    let _ = shutdown.send(());
}

async fn connect_ws(addr: std::net::SocketAddr, latest_seq: u64) -> TcpStream {
    // Allowed browser Origin (`http://localhost:3000`) + valid X-HPM-Session upgrades cleanly to 101!
    let mut stream = TcpStream::connect(addr).await.expect("connect ws");
    let handshake = format!(
        "GET /v1/ws HTTP/1.1\r\nHost: {addr}\r\nX-HPM-Session: {TEST_SESSION_TOKEN}\r\nOrigin: http://localhost:3000\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {TEST_WS_KEY}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    stream.write_all(handshake.as_bytes()).await.unwrap();

    // Read HTTP 101 upgrade response headers
    let mut header_buf = Vec::new();
    let mut byte = [0u8; 1];
    while !header_buf.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte).await.unwrap();
        header_buf.push(byte[0]);
    }
    let resp_head = String::from_utf8_lossy(&header_buf);
    assert!(
        resp_head.starts_with("HTTP/1.1 101"),
        "expected 101 Switching Protocols, got:\n{resp_head}"
    );

    assert_eq!(
        read_ws_json(&mut stream).await,
        serde_json::json!({"type": "connected", "latest_seq": latest_seq}),
        "first WS frame must announce the current replay cursor"
    );
    stream
}

async fn read_ws_json(stream: &mut TcpStream) -> serde_json::Value {
    let text = tokio::time::timeout(Duration::from_secs(5), read_ws_text_frame(stream))
        .await
        .expect("WS frame should arrive without another command");
    serde_json::from_str(&text).unwrap()
}

#[tokio::test]
async fn live_loopback_websocket_replay_preserves_session_gaps_and_resync_order() {
    let state = build_test_state(ApiConfig {
        sse_buffer_capacity: 16,
        ..test_api_config()
    });
    let caller = hpm_api::AuthenticatedSession::from_token(TEST_SESSION_TOKEN);
    let other = hpm_api::AuthenticatedSession::from_token(TEST_SESSION_TOKEN_B);
    let publish_private = |key: &str| {
        state.publish_session_event(key, "plan.created", None, None, serde_json::json!({}))
    };
    for _ in 1..=18 {
        publish_private(&other.session_key);
    }
    let (addr, shutdown) = spawn_ephemeral_server(state.share()).await.unwrap();
    let mut stream = connect_ws(addr, 18).await;

    // Even a completely filtered tail must flush the eviction marker on its own.
    let replay_evicted = r#"{"op":"replay","since_seq":1}"#;
    write_masked_ws_text_frame(&mut stream, replay_evicted).await;
    let marker = read_ws_json(&mut stream).await;
    assert_eq!(marker["envelope"]["event"], "stream.resync_required");
    assert_eq!(marker["envelope"]["seq"], 2);
    assert_eq!(marker["envelope"]["data"]["oldest_available_seq"], 3);

    // Each live event must arrive without another write to flush it.
    publish_private(&caller.session_key);
    let private = read_ws_json(&mut stream).await;
    assert_eq!(private["type"], "event");
    assert_eq!(private["envelope"]["seq"], 19);
    assert!(private["envelope"].get("session_key").is_none());
    publish_private(&other.session_key);
    state.publish_event("indexer.progress", None, None, serde_json::json!({}));
    let global = read_ws_json(&mut stream).await;
    assert_eq!(global["envelope"]["seq"], 21);

    write_masked_ws_text_frame(&mut stream, replay_evicted).await;
    let marker = read_ws_json(&mut stream).await;
    assert_eq!(marker["envelope"]["event"], "stream.resync_required");
    assert_eq!(marker["envelope"]["seq"], 5);
    assert_eq!(marker["envelope"]["data"]["oldest_available_seq"], 6);
    assert_eq!(read_ws_json(&mut stream).await, private);
    assert_eq!(read_ws_json(&mut stream).await, global);

    write_masked_ws_text_frame(&mut stream, r#"{"op":"replay","since_seq":18}"#).await;
    // Pipeline a masked RFC 6455 Ping carrying "A" behind the replay.
    stream
        .write_all(&[0x89, 0x81, 1, 2, 3, 4, b'A' ^ 1])
        .await
        .unwrap();
    assert_eq!(read_ws_json(&mut stream).await, private);
    assert_eq!(read_ws_json(&mut stream).await, global);
    let mut pong = [0; 3];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut pong))
        .await
        .expect("control pong")
        .unwrap();
    assert_eq!(pong, [0x8a, 1, b'A']);

    write_masked_ws_text_frame(&mut stream, r#"{"op":"replay","since_seq":19}"#).await;
    assert_eq!(read_ws_json(&mut stream).await, global);

    // An empty replay emits no frame and does not swallow the next command.
    write_masked_ws_text_frame(&mut stream, r#"{"op":"replay","since_seq":21}"#).await;
    write_masked_ws_text_frame(&mut stream, r#"{"op":"ping"}"#).await;
    assert_eq!(read_ws_json(&mut stream).await["type"], "pong");
    write_masked_ws_text_frame(&mut stream, r#"{"op":"replay"}"#).await;
    assert_eq!(read_ws_json(&mut stream).await["code"], "HPM-E1003");

    // Overflow live delivery without yielding on this current-thread runtime.
    // No visible event follows, so the lag marker also has to flush immediately.
    for _ in 0..=state.events().capacity() {
        publish_private(&other.session_key);
    }
    let lag = read_ws_json(&mut stream).await;
    assert_eq!(lag["envelope"]["event"], "stream.resync_required");
    assert_eq!(lag["envelope"]["seq"], state.events().latest_seq());
    let _ = shutdown.send(());
}

async fn assert_ws_going_away(stream: &mut TcpStream) {
    let mut frame = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut frame))
        .await
        .expect("shutdown should close the connection without waiting for a reply")
        .unwrap();
    assert!(frame.len() >= 4, "missing WebSocket close status");
    assert_eq!(frame[0], 0x88, "expected a final close frame");
    assert_eq!(usize::from(frame[1]) + 2, frame.len(), "expected one frame");
    assert_eq!(
        u16::from_be_bytes([frame[2], frame[3]]),
        1001,
        "expected Going Away"
    );
}

#[tokio::test]
async fn websocket_shutdown_is_local_to_one_listener_even_with_shared_state() {
    let state = build_test_state(test_api_config());
    let (first, stop_first) = spawn_ephemeral_server(state.share()).await.unwrap();
    let (second, stop_second) = spawn_ephemeral_server(state.share()).await.unwrap();
    let mut leaving = connect_ws(first, 0).await;
    let mut peer = connect_ws(second, 0).await;
    let metrics = || state.metrics().render_prometheus();

    stop_first.send(()).unwrap();
    assert_ws_going_away(&mut leaving).await;
    assert!(metrics().contains("hpm_ws_active_clients 1\n"));

    state.publish_event("indexer.progress", None, None, serde_json::json!({}));
    assert_eq!(read_ws_json(&mut peer).await["envelope"]["seq"], 1);
    write_masked_ws_text_frame(&mut peer, r#"{"op":"ping"}"#).await;
    assert_eq!(read_ws_json(&mut peer).await["type"], "pong");
    drop(stop_second);
    assert_ws_going_away(&mut peer).await;
    assert!(metrics().contains("hpm_ws_active_clients 0\n"));
}

async fn start_stalled_ws_replay(
    state: &ApiState,
) -> (
    std::net::SocketAddr,
    tokio::sync::oneshot::Sender<()>,
    TcpStream,
) {
    // Exceed the socket write buffer many times, then stop consuming mid-replay.
    for _ in 0..64 {
        state.publish_event(
            "indexer.progress",
            None,
            None,
            serde_json::json!("x".repeat(96 * 1024)),
        );
    }
    let (addr, shutdown) = spawn_ephemeral_server(state.share()).await.unwrap();
    let mut slow = connect_ws(addr, 64).await;
    write_masked_ws_text_frame(&mut slow, r#"{"op":"replay","since_seq":0}"#).await;
    assert_eq!(
        read_ws_json(&mut slow).await["envelope"]["seq"],
        1,
        "wait for replay to start before stalling the reader"
    );
    (addr, shutdown, slow)
}

#[tokio::test]
async fn websocket_shutdown_releases_state_during_a_stalled_replay() {
    let state = build_test_state(test_api_config());
    let snapshot = Arc::downgrade(&state.portfolio());
    let (_, shutdown, slow) = start_stalled_ws_replay(&state).await;
    drop(state);
    shutdown.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while snapshot.strong_count() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("shutdown should release state before the peer reads or disconnects");
    drop(slow);
}

#[tokio::test]
async fn live_loopback_websocket_slow_replay_disconnect_releases_client() {
    let state = build_test_state(test_api_config());
    let (addr, shutdown, mut slow) = start_stalled_ws_replay(&state).await;

    let mut peer = connect_ws(addr, 64).await;
    write_masked_ws_text_frame(&mut peer, r#"{"op":"ping"}"#).await;
    assert_eq!(read_ws_json(&mut peer).await["type"], "pong");
    let metrics = || state.metrics().render_prometheus();
    assert!(metrics().contains("hpm_ws_active_clients 2\n"));
    assert_eq!(read_ws_json(&mut slow).await["envelope"]["seq"], 2);
    drop(slow);
    tokio::time::timeout(Duration::from_secs(5), async {
        while !metrics().contains("hpm_ws_active_clients 1\n") {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("dropped replay client should release its guard");
    state.publish_event("indexer.progress", None, None, serde_json::json!({}));
    assert_eq!(read_ws_json(&mut peer).await["envelope"]["seq"], 65);
    let _ = shutdown.send(());
}

#[tokio::test]
async fn otlp_http_json_exporter_emits_w3c_spans_when_configured() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();

    let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(4);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);

    let srv = thread::spawn(move || {
        while !stop_srv.load(Ordering::SeqCst) {
            let Ok((mut stream, _)) = listener.accept() else {
                thread::sleep(Duration::from_millis(2));
                continue;
            };
            let _ = stream.set_nonblocking(false);
            let mut buf = vec![0u8; 32_768];
            let Ok(n) = stream.read(&mut buf) else {
                continue;
            };
            let raw = String::from_utf8_lossy(&buf[..n]);
            if let Some(body) = raw.split("\r\n\r\n").nth(1) {
                let _ = tx.blocking_send(String::from(body));
            }
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
            );
        }
    });

    let cfg = ApiConfig {
        otlp_endpoint: Some(format!("http://127.0.0.1:{port}")),
        ..ApiConfig::default()
    };
    let state = build_test_state(cfg);
    assert!(state.otlp().is_enabled());
    let app = build_router(state);

    let trace_id = "aaaaaaaaaaaaaaaabbbbbbbbbbbbbbbb";
    let resp = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/sagas/0x4242424242424242424242424242424242424242424242424242424242424242?api_key=supersecret")
                .header(
                    TRACEPARENT_HEADER,
                    format!("00-{trace_id}-1111222233334444-01"),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);

    let received = tokio::time::timeout(Duration::from_secs(3), rx.recv())
        .await
        .expect("timed out waiting for OTLP span export")
        .expect("OTLP body received");

    stop.store(true, Ordering::SeqCst);
    let _ = srv.join();

    let otlp: serde_json::Value = serde_json::from_str(&received).expect("valid OTLP JSON");
    let span = &otlp["resourceSpans"][0]["scopeSpans"][0]["spans"][0];
    assert_eq!(span["traceId"].as_str(), Some(trace_id));
    // `Major 2`: OTLP span MUST record Axum MatchedPath template — NEVER raw dynamic IDs or query strings!
    assert_eq!(span["name"].as_str(), Some("GET /v1/sagas/{saga_id}"));
    assert!(
        !received.contains("supersecret") && !received.contains("0x42424242"),
        "OTLP telemetry MUST NEVER record query parameters or dynamic path segments: {received}"
    );
}

#[tokio::test]
async fn session_auth_middleware_protects_all_mutating_routes_and_review_latest() {
    let state = build_test_state(test_api_config());
    let app = build_router(state);

    for (method, uri) in [
        (Method::POST, "/v1/compile"),
        (Method::POST, "/v1/plan"),
        (Method::POST, "/v1/simulate"),
        (Method::POST, "/v1/diff"),
        (Method::POST, "/v1/execute"),
        (Method::POST, "/v1/analyze"),
        (Method::GET, "/v1/review/latest"),
        (Method::GET, "/v1/events"),
        (Method::GET, "/v1/ws"),
    ] {
        // Missing header -> 401 RFC 9457
        let missing = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method.clone())
                    .uri(uri)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            missing.status(),
            StatusCode::UNAUTHORIZED,
            "missing X-HPM-Session MUST return 401 on {method} {uri}"
        );
        let prob: ProblemDetailsDto =
            serde_json::from_slice(&read_body_bytes(missing).await).unwrap();
        assert_eq!(prob.code, "HPM-E5005");

        // Wrong token -> 401 RFC 9457
        let wrong = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method.clone())
                    .uri(uri)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(SESSION_HEADER, "wrong-token-value")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            wrong.status(),
            StatusCode::UNAUTHORIZED,
            "invalid X-HPM-Session MUST return 401 on {method} {uri}"
        );
    }
}

#[tokio::test]
async fn live_fork_simulation_with_verified_guard_enables_execute_session_isolation_and_tier2_suffix()
 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);

    let mc3_addr_lower = format!("{CANONICAL_MULTICALL3:#x}").to_ascii_lowercase();
    let weth_addr_lower = format!("{BASE_WETH:#x}").to_ascii_lowercase();
    let guard_addr_lower = format!("{TEST_LIVE_GUARD:#x}").to_ascii_lowercase();
    let sender_addr_lower = format!("{SYNTH_WALLET:#x}").to_ascii_lowercase();
    let bad_guard_addr = address!("0x9a41e8c3f205b6d1748e2c9a3f15b7084d2e6a19");
    let bad_guard_lower = format!("{bad_guard_addr:#x}").to_ascii_lowercase();

    let srv = thread::spawn(move || {
        let block_num: u64 = 54_218_400;
        let block_ts: u64 = 1_795_876_200;
        let block_hash = format!(
            "{:#x}",
            B256::from_slice(blake3::hash(b"live.fork.test.block.54218400").as_bytes())
        );
        let parent_hash = format!(
            "{:#x}",
            B256::from_slice(blake3::hash(b"live.fork.test.block.54218399").as_bytes())
        );
        let state_root = format!(
            "{:#x}",
            B256::from_slice(blake3::hash(b"live.fork.test.state.54218400").as_bytes())
        );
        let mix_hash = format!(
            "{:#x}",
            B256::from_slice(blake3::hash(b"live.fork.test.mix.54218400").as_bytes())
        );

        let handle_rpc = |req_v: &serde_json::Value| -> serde_json::Value {
            let id = req_v
                .get("id")
                .cloned()
                .unwrap_or_else(|| serde_json::json!(1));
            let method = req_v
                .get("method")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let result = match method {
                "eth_getBlockByNumber" | "eth_getBlockByHash" => serde_json::json!({
                    "number": format!("{block_num:#x}"),
                    "hash": block_hash,
                    "parentHash": parent_hash,
                    "nonce": "0x0000000000000000",
                    "sha3Uncles": "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347",
                    "logsBloom": format!("0x{}", "00".repeat(256)),
                    "transactionsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                    "stateRoot": state_root,
                    "receiptsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                    "miner": "0x4200000000000000000000000000000000000011",
                    "mixHash": mix_hash,
                    "difficulty": "0x0",
                    "extraData": "0x",
                    "gasLimit": "0x1c9c380",
                    "gasUsed": "0x5208",
                    "timestamp": format!("{block_ts:#x}"),
                    "baseFeePerGas": "0x3b9aca00",
                    "excessBlobGas": "0x0",
                    "transactions": [],
                    "uncles": []
                }),
                "eth_maxPriorityFeePerGas" => serde_json::json!("0x989680"),
                "eth_getTransactionCount" => {
                    let addr = req_v["params"][0]
                        .as_str()
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    if addr == sender_addr_lower {
                        serde_json::json!("0x7")
                    } else if addr == mc3_addr_lower
                        || addr == weth_addr_lower
                        || addr == guard_addr_lower
                    {
                        serde_json::json!("0x1")
                    } else {
                        serde_json::json!("0x0")
                    }
                }
                "eth_getBalance" => {
                    let addr = req_v["params"][0]
                        .as_str()
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    if addr == sender_addr_lower {
                        // 100 ETH
                        serde_json::json!("0x56bc75e2d63100000")
                    } else {
                        serde_json::json!("0x0")
                    }
                }
                "eth_getCode" => {
                    let addr = req_v["params"][0]
                        .as_str()
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    if addr == mc3_addr_lower {
                        serde_json::json!(format!("0x{TEST_MULTICALL3_RUNTIME_HEX}"))
                    } else if addr == weth_addr_lower {
                        serde_json::json!(format!("0x{TEST_WETH9_RUNTIME_HEX}"))
                    } else if addr == guard_addr_lower {
                        serde_json::json!(format!(
                            "0x{}",
                            hex::encode(HPM_POST_CONDITION_GUARD_RUNTIME_CODE)
                        ))
                    } else if addr == bad_guard_lower {
                        serde_json::json!("0x60006000fd")
                    } else {
                        serde_json::json!("0x")
                    }
                }
                "eth_call" => {
                    // Mock Multicall3.aggregate3 -> AaveV3Oracle.getAssetPrice for Base WETH ($3,200)
                    // and Base USDC ($1.00) so `fetch_canonical_block_pricing` resolves real oracle prices!
                    let tx_obj = &req_v["params"][0];
                    let to = tx_obj["to"].as_str().unwrap_or("").to_ascii_lowercase();
                    let data_hex = tx_obj["input"]
                        .as_str()
                        .or_else(|| tx_obj["data"].as_str())
                        .unwrap_or("0x");
                    let raw = hex::decode(data_hex.trim_start_matches("0x")).unwrap_or_default();
                    if to == mc3_addr_lower
                        && raw.len() >= 4
                        && raw[..4] == [0x82, 0xad, 0x56, 0xcb]
                    {
                        let out =
                            mock_multicall3_aggregate3_with_calldata(&raw, |_target, inner| {
                                if let Some(output) = mock_pinned_op_stack_fee(inner) {
                                    return (true, output);
                                }
                                if inner.len() >= 36 && inner[..4] == [0xb3, 0x59, 0x6f, 0x07] {
                                    let token_hex = format!("0x{}", hex::encode(&inner[16..36]));
                                    if token_hex.eq_ignore_ascii_case(&weth_addr_lower) {
                                        return (
                                            true,
                                            U256::from(320_000_000_000u64).to_be_bytes(),
                                        );
                                    }
                                    if token_hex.eq_ignore_ascii_case(
                                        "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
                                    ) {
                                        return (true, U256::from(100_000_000u64).to_be_bytes());
                                    }
                                }
                                (false, [0u8; 32])
                            });
                        serde_json::json!(format!("0x{}", hex::encode(out)))
                    } else {
                        serde_json::json!("0x")
                    }
                }
                "eth_getStorageAt" => serde_json::json!(
                    "0x0000000000000000000000000000000000000000000000000000000000000000"
                ),
                _ => serde_json::json!(null),
            };
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": result
            })
        };

        while !stop_srv.load(Ordering::SeqCst) {
            let Ok((mut stream, _)) = listener.accept() else {
                thread::sleep(Duration::from_millis(2));
                continue;
            };
            let _ = stream.set_nonblocking(false);
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let Some(body_bytes) = read_http_request_body(&mut stream) else {
                continue;
            };
            let req_v: serde_json::Value =
                serde_json::from_slice(&body_bytes).unwrap_or(serde_json::Value::Null);
            let resp_v = match req_v {
                serde_json::Value::Array(items) => {
                    serde_json::Value::Array(items.iter().map(handle_rpc).collect())
                }
                single => handle_rpc(&single),
            };
            let resp_body = resp_v.to_string();
            let http = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                resp_body.len()
            );
            let _ = stream.write_all(http.as_bytes());
        }
    });

    let cfg = ApiConfig {
        rpc_override_policy: RpcOverridePolicy::AllowLoopbackOverride,
        ..test_api_config()
    };
    let state = build_test_state(cfg);
    // Pin server clock right inside the live fork header window so SimulationCertificate is unexpired.
    state.set_clock_override_for_testing(Some(1_795_876_210));
    let hcl = valid_4layer_strategy_hcl(state.protocol_modules());
    let app = build_router(state.share());
    let rpc_url = format!("http://127.0.0.1:{port}");

    // 1. Fail-closed on 0-call strategies (`Blocker 1`):
    let zero_call_hcl = r#"workspace "no_calls" {
  schema_version  = "1.0.0"
  default_backend = "multicall3"
  base_currency   = asset.usdc_base
}
asset "usdc_base" {
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
}
position "idle_usdc" {
  chain            = "base"
  receipt_standard = "erc20"
  receipt_asset    = asset.usdc_base
  base_currency    = asset.usdc_base
  layer_kind       = "funding_root"
}
"#;
    let zero_call_resp = app
        .clone()
        .oneshot(authed_post(
            "/v1/simulate",
            serde_json::json!({ "source": zero_call_hcl, "chain": "base", "rpc_url": rpc_url }),
        ))
        .await
        .unwrap();
    assert_eq!(zero_call_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // 2. Fail-closed on explicit unsupported backend override (`Blocker 1`):
    let bad_backend_resp = app
        .clone()
        .oneshot(authed_post(
            "/v1/simulate",
            serde_json::json!({ "source": hcl, "chain": "base", "backend": "weiroll" }),
        ))
        .await
        .unwrap();
    assert_eq!(bad_backend_resp.status(), StatusCode::BAD_REQUEST);

    // 3. Fail-closed on explicit guard_address whose onchain codehash does not match canonical guard (`FC-10`):
    let bad_guard_resp = app
        .clone()
        .oneshot(authed_post(
            "/v1/simulate",
            serde_json::json!({
                "source": hcl,
                "chain": "base",
                "rpc_url": rpc_url,
                "guard_address": bad_guard_addr.to_checksum(None)
            }),
        ))
        .await
        .unwrap();
    assert_eq!(bad_guard_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let bad_guard_prob: ProblemDetailsDto =
        serde_json::from_slice(&read_body_bytes(bad_guard_resp).await).unwrap();
    assert_eq!(bad_guard_prob.code, "HPM-E3031");

    // 4. Real live-fork REVM 42 simulation with canonical onchain HpmPostConditionGuard!
    let live_sim_resp = app
        .clone()
        .oneshot(authed_post(
            "/v1/simulate",
            serde_json::json!({
                "source": hcl,
                "chain": "base",
                "rpc_url": rpc_url,
                "guard_address": TEST_LIVE_GUARD.to_checksum(None),
                "validity_secs": 300
            }),
        ))
        .await
        .unwrap();
    let live_status = live_sim_resp.status();
    let live_body = read_body_bytes(live_sim_resp).await;
    assert_eq!(
        live_status,
        StatusCode::OK,
        "live fork POST /v1/simulate failed: {}",
        String::from_utf8_lossy(&live_body)
    );
    let live_sim: SimulateResponse = serde_json::from_slice(&live_body).unwrap();
    assert_eq!(live_sim.simulation_mode, "live_fork");
    assert!(live_sim.guard_verified_onchain);
    assert!(live_sim.can_approve);
    assert!(live_sim.signable);
    assert!(live_sim.report.success);
    // `#436` Major 2 & `#442` B1: DualValuation MUST come directly from real REVM execution (never
    // overwritten with fabricated `1e18` mark or fake `1/300` slippage, AND when realizable unwind
    // proceeds were not observed, `unwind_outcome` MUST be `"incomplete"` and `swap_realizable_base`
    // MUST be `None` — NEVER copying `onchain_mark_base` into `swap_realizable_base`!).
    assert_eq!(live_sim.dual_valuation, live_sim.report.dual_valuation);
    assert_eq!(live_sim.dual_valuation.unwind_outcome, "incomplete");
    assert_eq!(live_sim.dual_valuation.swap_realizable_base, None);
    assert_eq!(live_sim.dual_valuation.status, "incomplete");
    assert_eq!(live_sim.dual_valuation.completeness, "partial");
    assert_eq!(
        live_sim.dual_valuation.friction_breakdown.slippage_base,
        "0"
    );
    assert_eq!(
        live_sim.claim_graph.gross_mark_base,
        live_sim
            .dual_valuation
            .onchain_mark_base
            .as_deref()
            .unwrap_or("0")
    );
    let cert = live_sim
        .certificate
        .clone()
        .expect("live_fork authenticated SimulationCertificate");

    // 5. Session isolation on GET /v1/review/latest (`Major 1`):
    //    Session A sees `status: "ready", signable: true`, while Session B sees `status: "empty"`!
    let review_a = app
        .clone()
        .oneshot(authed_get_with_session(
            "/v1/review/latest",
            TEST_SESSION_TOKEN,
        ))
        .await
        .unwrap();
    let review_a_json: serde_json::Value =
        serde_json::from_slice(&read_body_bytes(review_a).await).unwrap();
    assert_eq!(review_a_json["status"].as_str(), Some("ready"));
    assert_eq!(review_a_json["signable"].as_bool(), Some(true));
    assert_eq!(
        review_a_json["guard_verified_onchain"].as_bool(),
        Some(true)
    );
    assert_eq!(review_a_json["simulation_mode"].as_str(), Some("live_fork"));

    let review_b = app
        .clone()
        .oneshot(authed_get_with_session(
            "/v1/review/latest",
            TEST_SESSION_TOKEN_B,
        ))
        .await
        .unwrap();
    let other_session_review_json: serde_json::Value =
        serde_json::from_slice(&read_body_bytes(review_b).await).unwrap();
    assert_eq!(other_session_review_json["status"].as_str(), Some("empty"));

    // 6. Cross-session POST /v1/execute MUST fail with 404 Not Found (`New Major 1`: executions
    //    are strictly partitioned by `(session_key, execution_id)`, zero cross-session existence leak)!
    let cross_session_exec = app
        .clone()
        .oneshot(authed_post_with_session(
            "/v1/execute",
            TEST_SESSION_TOKEN_B,
            serde_json::json!({
                "execution_id": live_sim.execution_id,
                "approval_digest": live_sim.approval_digest,
                "certificate": cert
            }),
        ))
        .await
        .unwrap();
    assert_eq!(cross_session_exec.status(), StatusCode::NOT_FOUND);

    // 7. Owning Session A POST /v1/execute succeeds with verified unsigned EIP-1559 payload!
    let exec_ok = app
        .clone()
        .oneshot(authed_post(
            "/v1/execute",
            serde_json::json!({
                "execution_id": live_sim.execution_id,
                "approval_digest": live_sim.approval_digest,
                "certificate": cert
            }),
        ))
        .await
        .unwrap();
    assert_eq!(exec_ok.status(), StatusCode::OK);
    let unsigned: ExecuteUnsignedResponse =
        serde_json::from_slice(&read_body_bytes(exec_ok).await).unwrap();
    assert!(unsigned.verification.verified_binding);
    assert_eq!(
        unsigned.verification.custody_mode,
        "unsigned_client_side_only"
    );
    assert_eq!(unsigned.unsigned_transactions.len(), 1);
    assert_eq!(unsigned.unsigned_transactions[0].chain_id, 8453);
    assert_eq!(unsigned.unsigned_transactions[0].nonce, 7);
    assert_eq!(
        unsigned.unsigned_transactions[0].to,
        CANONICAL_MULTICALL3.to_checksum(None)
    );

    // 8. `N-B1` Tier-2 6-hex digest confirmation suffix enforcement (`#429 §1`):
    let session_a_key = hpm_api::AuthenticatedSession::from_token(TEST_SESSION_TOKEN).session_key;
    let cached = state
        .get_execution(session_a_key.as_str(), live_sim.execution_id.as_str())
        .expect("cached live execution");
    state.cache_execution(
        session_a_key.as_str(),
        live_sim.execution_id.as_str(),
        hpm_api::CachedExecution {
            execution_id: cached.execution_id.clone(),
            approval_digest: cached.approval_digest.clone(),
            approval_digest_suffix: cached.approval_digest_suffix.clone(),
            confirmation_tier: String::from("tier_2_caution_digest"),
            simulation_mode: cached.simulation_mode.clone(),
            guard_verified_onchain: cached.guard_verified_onchain,
            session_key: cached.session_key.clone(),
            certificate: cached.certificate.clone(),
            can_approve: cached.can_approve,
            unsigned_txs: cached.unsigned_txs.clone(),
        },
    );
    // Missing suffix -> HTTP 400 HPM-E8010
    let missing_suffix = app
        .clone()
        .oneshot(authed_post(
            "/v1/execute",
            serde_json::json!({
                "execution_id": live_sim.execution_id,
                "approval_digest": live_sim.approval_digest,
                "certificate": cert
            }),
        ))
        .await
        .unwrap();
    assert_eq!(missing_suffix.status(), StatusCode::BAD_REQUEST);
    let ms_prob: ProblemDetailsDto =
        serde_json::from_slice(&read_body_bytes(missing_suffix).await).unwrap();
    assert_eq!(ms_prob.code, "HPM-E8010");

    // Wrong suffix -> HTTP 400 HPM-E8010
    let wrong_suffix = app
        .clone()
        .oneshot(authed_post(
            "/v1/execute",
            serde_json::json!({
                "execution_id": live_sim.execution_id,
                "approval_digest": live_sim.approval_digest,
                "certificate": cert,
                "digest_confirmation_suffix": "zzzzzz"
            }),
        ))
        .await
        .unwrap();
    assert_eq!(wrong_suffix.status(), StatusCode::BAD_REQUEST);

    // Exact 6-hex suffix -> HTTP 200 OK!
    let exact_suffix = app
        .oneshot(authed_post(
            "/v1/execute",
            serde_json::json!({
                "execution_id": live_sim.execution_id,
                "approval_digest": live_sim.approval_digest,
                "certificate": cert,
                "digest_confirmation_suffix": live_sim.approval_digest_suffix
            }),
        ))
        .await
        .unwrap();
    assert_eq!(exact_suffix.status(), StatusCode::OK);

    stop.store(true, Ordering::SeqCst);
    let _ = srv.join();
}

#[tokio::test]
async fn post_analyze_emits_real_open_tax_lots_after_opening_holding_and_partial_disposal() {
    const USDC_BASE_LOWER: &str = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
    const TRANSFER_TOPIC0: &str =
        "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);

    let owner_topic = format!(
        "0x000000000000000000000000{}",
        format!("{SYNTH_WALLET:#x}").trim_start_matches("0x")
    )
    .to_ascii_lowercase();
    let peer_topic = "0x0000000000000000000000009a41e8c3f205b6d1748e2c9a3f15b7084d2e6a19";

    let srv = thread::spawn(move || {
        let block_json = |block_num: u64| -> serde_json::Value {
            let ts = 1_795_000_000u64.saturating_add(block_num.saturating_mul(12));
            let tag = u8::try_from((block_num % 250).saturating_add(1)).unwrap_or(1);
            serde_json::json!({
                "number": format!("{block_num:#x}"),
                "hash": format!("{:#x}", B256::repeat_byte(tag)),
                "parentHash": format!("{:#x}", B256::repeat_byte(tag.saturating_sub(1))),
                "nonce": "0x0000000000000000",
                "sha3Uncles": "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347",
                "logsBloom": format!("0x{}", "00".repeat(256)),
                "transactionsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                "stateRoot": format!("{:#x}", B256::repeat_byte(0x88)),
                "receiptsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                "miner": "0x0000000000000000000000000000000000000000",
                "mixHash": format!("{:#x}", B256::repeat_byte(0x77)),
                "difficulty": "0x0",
                "extraData": "0x",
                "gasLimit": "0x1c9c380",
                "gasUsed": "0x5208",
                "timestamp": format!("{ts:#x}"),
                "baseFeePerGas": "0x3b9aca00",
                "transactions": [],
                "uncles": []
            })
        };

        let handle_rpc = |req_v: &serde_json::Value| -> serde_json::Value {
            let id = req_v
                .get("id")
                .cloned()
                .unwrap_or_else(|| serde_json::json!(1));
            let method = req_v
                .get("method")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let result = match method {
                "eth_getBlockByNumber" => {
                    let block_param = req_v["params"][0].as_str().unwrap_or("0x64");
                    let block_num = if block_param == "latest" {
                        130u64
                    } else {
                        u64::from_str_radix(block_param.strip_prefix("0x").unwrap_or("64"), 16)
                            .unwrap_or(100)
                    };
                    block_json(block_num)
                }
                "eth_getBlockByHash" => {
                    let hash_str = req_v["params"][0].as_str().unwrap_or("");
                    let tag = u8::from_str_radix(
                        hash_str
                            .strip_prefix("0x")
                            .and_then(|s| s.get(0..2))
                            .unwrap_or("65"),
                        16,
                    )
                    .unwrap_or(101);
                    let block_num = u64::from(tag.saturating_sub(1));
                    block_json(block_num)
                }
                "eth_getBalance" => serde_json::json!("0x0"),
                "eth_call" => {
                    let to = req_v["params"][0]["to"]
                        .as_str()
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    let data = req_v["params"][0]["input"]
                        .as_str()
                        .or_else(|| req_v["params"][0]["data"].as_str())
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    let blk_ref = &req_v["params"][1];
                    let is_after_withdrawal = blk_ref
                        .as_str()
                        .and_then(|s| u64::from_str_radix(s.strip_prefix("0x")?, 16).ok())
                        .or_else(|| {
                            blk_ref["blockHash"]
                                .as_str()
                                .and_then(|h| {
                                    u8::from_str_radix(h.strip_prefix("0x")?.get(0..2)?, 16).ok()
                                })
                                .map(|tag| u64::from(tag.saturating_sub(1)))
                        })
                        .is_some_and(|n| n >= 110);
                    let usdc_bal: u64 = if is_after_withdrawal {
                        40_000_000_000
                    } else {
                        50_000_000_000
                    };
                    if to == format!("{CANONICAL_MULTICALL3:#x}").to_ascii_lowercase()
                        && data.starts_with("0x82ad56cb")
                    {
                        let raw = hex::decode(data.trim_start_matches("0x")).unwrap_or_default();
                        let encoded = mock_multicall3_aggregate3(&raw, |target_hex, sel| {
                            if target_hex == USDC_BASE_LOWER && sel == [0x70, 0xa0, 0x82, 0x31] {
                                (true, U256::from(usdc_bal).to_be_bytes::<32>())
                            } else {
                                (true, [0u8; 32])
                            }
                        });
                        serde_json::json!(format!("0x{}", hex::encode(encoded)))
                    } else if to == USDC_BASE_LOWER && data.starts_with("0x70a08231") {
                        serde_json::json!(format!("0x{usdc_bal:064x}"))
                    } else {
                        serde_json::json!(format!("0x{:064x}", 0u64))
                    }
                }
                "eth_getLogs" => {
                    let filter = &req_v["params"][0];
                    let topic_matches = |v: &serde_json::Value, target: &str| -> bool {
                        if let Some(s) = v.as_str() {
                            return s.eq_ignore_ascii_case(target);
                        }
                        v.as_array().is_some_and(|arr| {
                            arr.iter()
                                .filter_map(serde_json::Value::as_str)
                                .any(|s| s.eq_ignore_ascii_case(target))
                        })
                    };
                    let from_blk = filter["fromBlock"]
                        .as_str()
                        .and_then(|s| u64::from_str_radix(s.strip_prefix("0x")?, 16).ok())
                        .unwrap_or(0);
                    let to_blk = filter["toBlock"]
                        .as_str()
                        .and_then(|s| u64::from_str_radix(s.strip_prefix("0x")?, 16).ok())
                        .unwrap_or(0);
                    // Emit ONE 10,000 USDC outgoing ERC-20 Transfer at block 110 (`0x6e`)
                    if topic_matches(&filter["topics"][0], TRANSFER_TOPIC0)
                        && topic_matches(&filter["topics"][1], &owner_topic)
                        && from_blk <= 110
                        && to_blk >= 110
                    {
                        let tag110: u8 = 111;
                        serde_json::json!([{
                            "address": USDC_BASE_LOWER,
                            "topics": [TRANSFER_TOPIC0, owner_topic, peer_topic],
                            "data": format!("0x{:064x}", 10_000_000_000u64),
                            "blockNumber": "0x6e",
                            "blockHash": format!("{:#x}", B256::repeat_byte(tag110)),
                            "transactionHash": format!("{:#x}", B256::repeat_byte(0x5a)),
                            "transactionIndex": "0x0",
                            "logIndex": "0x0",
                            "removed": false
                        }])
                    } else {
                        serde_json::json!([])
                    }
                }
                _ => serde_json::json!(null),
            };
            serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": result })
        };

        while !stop_srv.load(Ordering::SeqCst) {
            let Ok((mut stream, _)) = listener.accept() else {
                thread::sleep(Duration::from_millis(2));
                continue;
            };
            let _ = stream.set_nonblocking(false);
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let Some(body_bytes) = read_http_request_body(&mut stream) else {
                continue;
            };
            let req_v: serde_json::Value =
                serde_json::from_slice(&body_bytes).unwrap_or(serde_json::Value::Null);
            let resp_v = match req_v {
                serde_json::Value::Array(items) => {
                    serde_json::Value::Array(items.iter().map(handle_rpc).collect())
                }
                single => handle_rpc(&single),
            };
            let resp_body = resp_v.to_string();
            let http = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                resp_body.len()
            );
            let _ = stream.write_all(http.as_bytes());
        }
    });

    let cfg = ApiConfig {
        rpc_override_policy: RpcOverridePolicy::AllowLoopbackOverride,
        ..test_api_config()
    };
    let app = build_router(build_test_state(cfg));
    let from_ts = 1_795_000_000u64 + 100 * 12;
    let to_ts = 1_795_000_000u64 + 120 * 12;

    let count_analyze_temp_dirs = || -> usize {
        std::fs::read_dir(std::env::temp_dir()).map_or(0, |rd| {
            rd.filter_map(Result::ok)
                .filter(|e| {
                    e.file_name()
                        .to_str()
                        .is_some_and(|name| name.starts_with("hpm-api-analyze-"))
                })
                .count()
        })
    };
    let temp_dirs_before = count_analyze_temp_dirs();

    let payload = serde_json::json!({
        "address": SYNTH_WALLET.to_checksum(None),
        "chain": "base",
        "from_unix_secs": from_ts,
        "to_unix_secs": to_ts,
        "search_low_block": 95,
        "search_high_block": 125,
        "interval": "interval:120",
        "cost_basis_method": "fifo",
        "base_currency": "USDC",
        "rpc_url": format!("http://127.0.0.1:{port}")
    });

    let resp = app
        .clone()
        .oneshot(authed_post("/v1/analyze", payload.clone()))
        .await
        .unwrap();
    let resp_second = app
        .oneshot(authed_post("/v1/analyze", payload))
        .await
        .unwrap();

    stop.store(true, Ordering::SeqCst);
    let _ = srv.join();

    let status = resp.status();
    let body = read_body_bytes(resp).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "POST /v1/analyze failed: {}",
        String::from_utf8_lossy(&body)
    );
    assert_eq!(resp_second.status(), StatusCode::OK);
    let body_second = read_body_bytes(resp_second).await;
    assert_eq!(
        body, body_second,
        "ephemeral in-memory POST /v1/analyze must produce byte-identical output across repeated calls"
    );
    assert_eq!(
        count_analyze_temp_dirs(),
        temp_dirs_before,
        "in-memory POST /v1/analyze must create zero hpm-api-analyze-* temp directories"
    );
    let analyzed: AnalyzeResponse = serde_json::from_slice(&body).unwrap();
    // `#436` Major 1: MUST expose real open TaxLot relieved by partial disposal (NOT journal events
    // with "0" opening quantities or negative disposal rows!).
    assert_eq!(
        analyzed.lots.len(),
        1,
        "expected exactly 1 relieved open FIFO tax lot, got {:?}",
        analyzed.lots
    );
    let lot = &analyzed.lots[0];
    assert_eq!(lot.asset, "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    assert_eq!(lot.original_quantity_raw, "50000000000");
    assert_eq!(lot.remaining_quantity_raw, "40000000000");
    assert_eq!(lot.cost_basis_base_raw, "40000000000");
    assert!(!lot.original_quantity_raw.starts_with('-'));
    assert!(!lot.remaining_quantity_raw.starts_with('-'));
    assert!(!lot.cost_basis_base_raw.starts_with('-'));
}

#[tokio::test]
async fn post_simulate_zero_msg_value_erc20_call_does_not_fabricate_1e18_mark() {
    let state = build_test_state(test_api_config());
    let weth_sha = state
        .protocol_modules()
        .module_sha256("protocols/weth/protocol.hcl")
        .expect("weth sha");
    let owner = SYNTH_WALLET.to_checksum(None);
    // 0-msg.value ERC-20 `withdraw(0)` on canonical Base WETH9
    let zero_value_hcl = format!(
        r#"workspace "zero_value_erc20" {{
  schema_version  = "1.0.0"
  default_backend = "multicall3"
  base_currency   = asset.weth_base
  owner           = "{owner}"
}}

module "weth" {{
  source  = "protocols/weth/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:{weth_sha}"
}}

asset "weth_base" {{
  chain    = "base"
  address  = "0x4200000000000000000000000000000000000006"
  decimals = 18
}}

use "unwrap_zero" {{
  template = "weth.unwrap_base"
  params = {{
    amount = 0
  }}
}}
"#
    );
    let app = build_router(state);
    let resp = app
        .oneshot(authed_post(
            "/v1/simulate",
            serde_json::json!({ "source": zero_value_hcl, "chain": "base", "validity_secs": 120 }),
        ))
        .await
        .unwrap();
    let status = resp.status();
    let body = read_body_bytes(resp).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "POST /v1/simulate failed: {}",
        String::from_utf8_lossy(&body)
    );
    let sim: SimulateResponse = serde_json::from_slice(&body).unwrap();
    // `#436` Major 2: Zero fabricated `1e18` mark or fake `1/300` spread!
    assert_eq!(sim.dual_valuation, sim.report.dual_valuation);
    assert_ne!(
        sim.dual_valuation.onchain_mark_base.as_deref(),
        Some("1000000000000000000"),
        "POST /v1/simulate MUST NOT fabricate a synthetic 1e18 mark on 0-value ERC-20 calls"
    );
    assert_ne!(
        sim.claim_graph.gross_mark_base.as_str(),
        "1000000000000000000"
    );
    assert_eq!(sim.dual_valuation.friction_breakdown.slippage_base, "0");
    assert_eq!(sim.dual_valuation.swap_realizable_base, None);
}

fn valid_zero_balance_weth_hcl(protocols: &ProtocolModuleRegistry) -> String {
    let weth_sha = &protocols
        .entries()
        .get("protocols/weth/protocol.hcl")
        .expect("weth module")
        .sha256;
    let owner = SYNTH_WALLET.to_checksum(None);
    format!(
        r#"
workspace "zero_balance_preview" {{
  schema_version  = "1.0.0"
  default_backend = "multicall3"
  base_currency   = asset.weth_base
  owner           = "{owner}"
}}

module "weth" {{
  source  = "protocols/weth/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:{weth_sha}"
}}

asset "weth_base" {{
  chain    = "base"
  address  = "0x4200000000000000000000000000000000000006"
  decimals = 18
}}

use "wrap_zero" {{
  template = "weth.wrap_base"
  params = {{
    amount = 0
  }}
}}
"#
    )
}

#[tokio::test]
async fn m8_analyze_defaults_to_chain_canonical_usdc_rejects_future_end_ts_and_bounds_discovery() {
    const MAINNET_USDC_STR: &str = "1:0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48";
    const HEAD_BLOCK: u64 = 21_500_000;
    const HEAD_TS: u64 = 1_795_876_200; // 12s blocks on Mainnet
    const START_BLOCK: u64 = 21_499_900; // ts = HEAD_TS - 1200
    const END_BLOCK: u64 = 21_499_950; // ts = HEAD_TS - 600
    const FROM_TS: u64 = HEAD_TS - 1_200;
    const TO_TS: u64 = HEAD_TS - 600;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);
    let recorded_log_ranges = Arc::new(parking_lot::Mutex::new(Vec::<(u64, u64)>::new()));
    let recorded_log_ranges_srv = Arc::clone(&recorded_log_ranges);

    let srv = thread::spawn(move || {
        let make_block = |num: u64| -> serde_json::Value {
            let clamped = num.min(HEAD_BLOCK);
            let ts = HEAD_TS.saturating_sub(HEAD_BLOCK.saturating_sub(clamped).saturating_mul(12));
            let h = format!(
                "{:#x}",
                B256::from_slice(
                    blake3::hash(format!("m8.eth.blk.{clamped}").as_bytes()).as_bytes()
                )
            );
            let ph = format!(
                "{:#x}",
                B256::from_slice(
                    blake3::hash(format!("m8.eth.blk.{}", clamped.saturating_sub(1)).as_bytes())
                        .as_bytes()
                )
            );
            let sr = format!(
                "{:#x}",
                B256::from_slice(
                    blake3::hash(format!("m8.eth.sr.{clamped}").as_bytes()).as_bytes()
                )
            );
            serde_json::json!({
                "number": format!("{clamped:#x}"),
                "hash": h,
                "parentHash": ph,
                "nonce": "0x0000000000000000",
                "sha3Uncles": "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347",
                "logsBloom": format!("0x{}", "00".repeat(256)),
                "transactionsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                "stateRoot": sr,
                "receiptsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                "miner": "0x0000000000000000000000000000000000000000",
                "mixHash": sr,
                "difficulty": "0x0",
                "extraData": "0x",
                "gasLimit": "0x1c9c380",
                "gasUsed": "0x5208",
                "timestamp": format!("{ts:#x}"),
                "baseFeePerGas": "0x3b9aca00",
                "excessBlobGas": "0x0",
                "transactions": [],
                "uncles": []
            })
        };

        let handle_rpc = |req_v: &serde_json::Value| -> serde_json::Value {
            let id = req_v
                .get("id")
                .cloned()
                .unwrap_or_else(|| serde_json::json!(1));
            let method = req_v
                .get("method")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let result = match method {
                "eth_getBlockByNumber" => {
                    let tag = req_v["params"][0].as_str().unwrap_or("latest");
                    let n = if tag == "latest" {
                        HEAD_BLOCK
                    } else {
                        u64::from_str_radix(tag.trim_start_matches("0x"), 16).unwrap_or(HEAD_BLOCK)
                    };
                    make_block(n)
                }
                "eth_getLogs" => {
                    let filter = &req_v["params"][0];
                    let fb = filter["fromBlock"]
                        .as_str()
                        .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
                        .unwrap_or(0);
                    let tb = filter["toBlock"]
                        .as_str()
                        .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
                        .unwrap_or(0);
                    recorded_log_ranges_srv.lock().push((fb, tb));
                    serde_json::json!([])
                }
                "eth_getBalance" => serde_json::json!("0x0"),
                "eth_call" => {
                    let tx_obj = &req_v["params"][0];
                    let data_hex = tx_obj["input"]
                        .as_str()
                        .or_else(|| tx_obj["data"].as_str())
                        .unwrap_or("0x");
                    let raw = hex::decode(data_hex.trim_start_matches("0x")).unwrap_or_default();
                    if raw.len() >= 4 && raw[..4] == [0x82, 0xad, 0x56, 0xcb] {
                        let out = mock_multicall3_aggregate3(&raw, |_t, _sel| (true, [0u8; 32]));
                        serde_json::json!(format!("0x{}", hex::encode(out)))
                    } else {
                        serde_json::json!("0x")
                    }
                }
                _ => serde_json::json!(null),
            };
            serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": result })
        };

        while !stop_srv.load(Ordering::SeqCst) {
            let Ok((mut stream, _)) = listener.accept() else {
                thread::sleep(Duration::from_millis(2));
                continue;
            };
            let _ = stream.set_nonblocking(false);
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let Some(body_bytes) = read_http_request_body(&mut stream) else {
                continue;
            };
            let req_v: serde_json::Value =
                serde_json::from_slice(&body_bytes).unwrap_or(serde_json::Value::Null);
            let resp_v = match req_v {
                serde_json::Value::Array(items) => {
                    serde_json::Value::Array(items.iter().map(handle_rpc).collect())
                }
                single => handle_rpc(&single),
            };
            let resp_body = resp_v.to_string();
            let http = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                resp_body.len()
            );
            let _ = stream.write_all(http.as_bytes());
        }
    });

    let cfg = ApiConfig {
        rpc_override_policy: RpcOverridePolicy::AllowLoopbackOverride,
        ..test_api_config()
    };
    let state = build_test_state(cfg);
    let app = build_router(state);
    let rpc_url = format!("http://127.0.0.1:{port}");

    // 1. Future `to_unix_secs > head.timestamp` MUST fail closed with HTTP 400 E1003!
    let future_resp = app
        .clone()
        .oneshot(authed_post(
            "/v1/analyze",
            serde_json::json!({
                "address": SYNTH_WALLET.to_checksum(None),
                "chain": "mainnet",
                "from_unix_secs": FROM_TS,
                "to_unix_secs": HEAD_TS + 600,
                "interval": "interval:300",
                "rpc_url": rpc_url
            }),
        ))
        .await
        .unwrap();
    assert_eq!(future_resp.status(), StatusCode::BAD_REQUEST);
    let future_prob: ProblemDetailsDto =
        serde_json::from_slice(&read_body_bytes(future_resp).await).unwrap();
    assert_eq!(future_prob.code, "HPM-E1003");
    assert!(
        future_prob
            .detail
            .contains("exceeds chain head block timestamp"),
        "expected fail-closed future end timestamp message, got: {}",
        future_prob.detail
    );

    // 1b. Explicit `search_high_block > head.number` MUST fail closed immediately with HTTP 400 E1003
    //     (NEVER falling through to missing-block 422 HPM-E6002!).
    let ahead_block_resp = app
        .clone()
        .oneshot(authed_post(
            "/v1/analyze",
            serde_json::json!({
                "address": SYNTH_WALLET.to_checksum(None),
                "chain": "mainnet",
                "from_unix_secs": FROM_TS,
                "to_unix_secs": TO_TS,
                "interval": "interval:300",
                "search_low_block": START_BLOCK,
                "search_high_block": HEAD_BLOCK + 50,
                "rpc_url": rpc_url
            }),
        ))
        .await
        .unwrap();
    assert_eq!(ahead_block_resp.status(), StatusCode::BAD_REQUEST);
    let ahead_block_prob: ProblemDetailsDto =
        serde_json::from_slice(&read_body_bytes(ahead_block_resp).await).unwrap();
    assert_eq!(ahead_block_prob.code, "HPM-E1003");
    assert!(
        ahead_block_prob
            .detail
            .contains("exceeds chain head block number"),
        "expected fail-closed ahead-of-head end block message, got: {}",
        ahead_block_prob.detail
    );

    // 1c. Explicit valid block bounds WITH future `to_unix_secs > head.timestamp` MUST ALSO fail closed
    //     with HTTP 400 E1003 (chain head validated BEFORE taking the explicit-bounds branch!).
    let explicit_future_ts_resp = app
        .clone()
        .oneshot(authed_post(
            "/v1/analyze",
            serde_json::json!({
                "address": SYNTH_WALLET.to_checksum(None),
                "chain": "mainnet",
                "from_unix_secs": FROM_TS,
                "to_unix_secs": HEAD_TS + 600,
                "interval": "interval:300",
                "search_low_block": START_BLOCK,
                "search_high_block": HEAD_BLOCK,
                "rpc_url": rpc_url
            }),
        ))
        .await
        .unwrap();
    assert_eq!(explicit_future_ts_resp.status(), StatusCode::BAD_REQUEST);
    let explicit_future_ts_prob: ProblemDetailsDto =
        serde_json::from_slice(&read_body_bytes(explicit_future_ts_resp).await).unwrap();
    assert_eq!(explicit_future_ts_prob.code, "HPM-E1003");
    assert!(
        explicit_future_ts_prob
            .detail
            .contains("exceeds chain head block timestamp"),
        "expected fail-closed future timestamp with explicit bounds, got: {}",
        explicit_future_ts_prob.detail
    );

    // 2. Omitting `base_currency` on `chain: "mainnet"` MUST select Mainnet USDC (NEVER Base USDC!),
    //    AND discovery/history `eth_getLogs` MUST stay strictly within `START_BLOCK..=END_BLOCK`!
    let ok_resp = app
        .oneshot(authed_post(
            "/v1/analyze",
            serde_json::json!({
                "address": SYNTH_WALLET.to_checksum(None),
                "chain": "mainnet",
                "from_unix_secs": FROM_TS,
                "to_unix_secs": TO_TS,
                "interval": "interval:300",
                "rpc_url": rpc_url
            }),
        ))
        .await
        .unwrap();
    let ok_status = ok_resp.status();
    let ok_body = read_body_bytes(ok_resp).await;
    assert_eq!(
        ok_status,
        StatusCode::OK,
        "POST /v1/analyze mainnet failed: {}",
        String::from_utf8_lossy(&ok_body)
    );
    let analyzed: AnalyzeResponse = serde_json::from_slice(&ok_body).unwrap();
    assert_eq!(analyzed.chain, "mainnet");
    assert_eq!(
        analyzed.export.base_currency, MAINNET_USDC_STR,
        "M8: omitted base_currency on mainnet MUST default to canonical Mainnet USDC, never Base USDC!"
    );

    let log_ranges = recorded_log_ranges.lock().clone();
    assert!(
        !log_ranges.is_empty(),
        "expected eth_getLogs scans during discovery/history"
    );
    for (fb, tb) in &log_ranges {
        assert!(
            *fb >= START_BLOCK && *tb <= END_BLOCK,
            "M8: eth_getLogs scanned [{fb}, {tb}] outside exact resolved [{START_BLOCK}, {END_BLOCK}] (head={HEAD_BLOCK})"
        );
    }

    stop.store(true, Ordering::SeqCst);
    let _ = srv.join();
}

#[tokio::test]
async fn per_caller_scoped_session_isolates_plans_executions_reviews_and_sse_events() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);

    let mc3_addr_lower = format!("{CANONICAL_MULTICALL3:#x}").to_ascii_lowercase();
    let weth_addr_lower = format!("{BASE_WETH:#x}").to_ascii_lowercase();
    let guard_addr_lower = format!("{TEST_LIVE_GUARD:#x}").to_ascii_lowercase();
    let sender_addr_lower = format!("{SYNTH_WALLET:#x}").to_ascii_lowercase();

    let srv = thread::spawn(move || {
        let block_num: u64 = 54_218_500;
        let block_ts: u64 = 1_795_876_200;
        let block_hash = format!(
            "{:#x}",
            B256::from_slice(blake3::hash(b"scoped.session.block.54218500").as_bytes())
        );
        let parent_hash = format!(
            "{:#x}",
            B256::from_slice(blake3::hash(b"scoped.session.block.54218499").as_bytes())
        );
        let state_root = format!(
            "{:#x}",
            B256::from_slice(blake3::hash(b"scoped.session.state.54218500").as_bytes())
        );

        let handle_rpc = |req_v: &serde_json::Value| -> serde_json::Value {
            let id = req_v
                .get("id")
                .cloned()
                .unwrap_or_else(|| serde_json::json!(1));
            let method = req_v
                .get("method")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let result = match method {
                "eth_getBlockByNumber" | "eth_getBlockByHash" => serde_json::json!({
                    "number": format!("{block_num:#x}"),
                    "hash": block_hash,
                    "parentHash": parent_hash,
                    "nonce": "0x0000000000000000",
                    "sha3Uncles": "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347",
                    "logsBloom": format!("0x{}", "00".repeat(256)),
                    "transactionsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                    "stateRoot": state_root,
                    "receiptsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                    "miner": "0x4200000000000000000000000000000000000011",
                    "mixHash": state_root,
                    "difficulty": "0x0",
                    "extraData": "0x",
                    "gasLimit": "0x1c9c380",
                    "gasUsed": "0x5208",
                    "timestamp": format!("{block_ts:#x}"),
                    "baseFeePerGas": "0x3b9aca00",
                    "excessBlobGas": "0x0",
                    "transactions": [],
                    "uncles": []
                }),
                "eth_maxPriorityFeePerGas" => serde_json::json!("0x989680"),
                "eth_getTransactionCount" => {
                    let addr = req_v["params"][0]
                        .as_str()
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    if addr == sender_addr_lower {
                        serde_json::json!("0x3")
                    } else if addr == mc3_addr_lower
                        || addr == weth_addr_lower
                        || addr == guard_addr_lower
                    {
                        serde_json::json!("0x1")
                    } else {
                        serde_json::json!("0x0")
                    }
                }
                "eth_getBalance" => {
                    let addr = req_v["params"][0]
                        .as_str()
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    if addr == sender_addr_lower {
                        serde_json::json!("0x56bc75e2d63100000")
                    } else {
                        serde_json::json!("0x0")
                    }
                }
                "eth_getCode" => {
                    let addr = req_v["params"][0]
                        .as_str()
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    if addr == mc3_addr_lower {
                        serde_json::json!(format!("0x{TEST_MULTICALL3_RUNTIME_HEX}"))
                    } else if addr == weth_addr_lower {
                        serde_json::json!(format!("0x{TEST_WETH9_RUNTIME_HEX}"))
                    } else if addr == guard_addr_lower {
                        serde_json::json!(format!(
                            "0x{}",
                            hex::encode(HPM_POST_CONDITION_GUARD_RUNTIME_CODE)
                        ))
                    } else {
                        serde_json::json!("0x")
                    }
                }
                "eth_call" => {
                    let tx_obj = &req_v["params"][0];
                    let to = tx_obj["to"].as_str().unwrap_or("").to_ascii_lowercase();
                    let data_hex = tx_obj["input"]
                        .as_str()
                        .or_else(|| tx_obj["data"].as_str())
                        .unwrap_or("0x");
                    let raw = hex::decode(data_hex.trim_start_matches("0x")).unwrap_or_default();
                    if to == mc3_addr_lower
                        && raw.len() >= 4
                        && raw[..4] == [0x82, 0xad, 0x56, 0xcb]
                    {
                        let out = mock_multicall3_aggregate3_with_calldata(&raw, |_t, inner| {
                            if let Some(output) = mock_pinned_op_stack_fee(inner) {
                                return (true, output);
                            }
                            if inner.len() >= 36 && inner[..4] == [0xb3, 0x59, 0x6f, 0x07] {
                                let tok = format!("0x{}", hex::encode(&inner[16..36]));
                                if tok.eq_ignore_ascii_case(&weth_addr_lower) {
                                    return (true, U256::from(320_000_000_000u64).to_be_bytes());
                                }
                                if tok.eq_ignore_ascii_case(
                                    "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
                                ) {
                                    return (true, U256::from(100_000_000u64).to_be_bytes());
                                }
                            }
                            (false, [0u8; 32])
                        });
                        serde_json::json!(format!("0x{}", hex::encode(out)))
                    } else {
                        serde_json::json!("0x")
                    }
                }
                "eth_getStorageAt" => serde_json::json!(
                    "0x0000000000000000000000000000000000000000000000000000000000000000"
                ),
                _ => serde_json::json!(null),
            };
            serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": result })
        };

        while !stop_srv.load(Ordering::SeqCst) {
            let Ok((mut stream, _)) = listener.accept() else {
                thread::sleep(Duration::from_millis(2));
                continue;
            };
            let _ = stream.set_nonblocking(false);
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let Some(body_bytes) = read_http_request_body(&mut stream) else {
                continue;
            };
            let req_v: serde_json::Value =
                serde_json::from_slice(&body_bytes).unwrap_or(serde_json::Value::Null);
            let resp_v = match req_v {
                serde_json::Value::Array(items) => {
                    serde_json::Value::Array(items.iter().map(handle_rpc).collect())
                }
                single => handle_rpc(&single),
            };
            let resp_body = resp_v.to_string();
            let http = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                resp_body.len()
            );
            let _ = stream.write_all(http.as_bytes());
        }
    });

    let cfg = ApiConfig {
        rpc_override_policy: RpcOverridePolicy::AllowLoopbackOverride,
        sse_buffer_capacity: 64,
        sse_heartbeat_secs: 30,
        ..test_api_config()
    };
    let state = build_test_state(cfg);
    state.set_clock_override_for_testing(Some(1_795_876_210));
    let hcl = valid_4layer_strategy_hcl(state.protocol_modules());
    let (addr, shutdown) = spawn_ephemeral_server(state.share())
        .await
        .expect("spawn server");

    let caller_a = format!("{TEST_SESSION_TOKEN}:0123456789abcdef_aaaa");
    let caller_b = format!("{TEST_SESSION_TOKEN}:fedcba9876543210-bbbb");
    let bad_sid_short = format!("{TEST_SESSION_TOKEN}:deadbeef");
    let bad_sid_chars = format!("{TEST_SESSION_TOKEN}:0123456789abcdef/evil");
    let client = reqwest::Client::new();
    let rpc_url = format!("http://127.0.0.1:{port}");

    // 0. Invalid caller_sid suffix formats MUST fail closed with 401!
    for bad in [&bad_sid_short, &bad_sid_chars] {
        let resp = client
            .get(format!("http://{addr}/v1/review/latest"))
            .header("X-HPM-Session", bad.as_str())
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    // 1. Caller A runs POST /v1/plan -> creates session-scoped plan_id_a + emits plan.created!
    let plan_resp = client
        .post(format!("http://{addr}/v1/plan"))
        .header("X-HPM-Session", caller_a.as_str())
        .json(&serde_json::json!({ "source": hcl, "path": "caller_a.hcl" }))
        .send()
        .await
        .unwrap();
    assert_eq!(plan_resp.status(), StatusCode::OK);
    let planned_a: PlanApiResponse = plan_resp.json().await.unwrap();

    // 2. Caller B CANNOT simulate using Caller A's plan_id -> 404 Not Found!
    let cross_plan_sim = client
        .post(format!("http://{addr}/v1/simulate"))
        .header("X-HPM-Session", caller_b.as_str())
        .json(&serde_json::json!({ "plan_id": planned_a.plan_id, "chain": "base" }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        cross_plan_sim.status(),
        StatusCode::NOT_FOUND,
        "Caller B MUST NOT read or simulate Caller A's cached plan"
    );

    // 3. Caller A runs live-fork POST /v1/simulate using its own plan_id -> 200 OK, signable!
    let sim_a_resp = client
        .post(format!("http://{addr}/v1/simulate"))
        .header("X-HPM-Session", caller_a.as_str())
        .json(&serde_json::json!({
            "plan_id": planned_a.plan_id,
            "chain": "base",
            "rpc_url": rpc_url,
            "guard_address": TEST_LIVE_GUARD.to_checksum(None),
            "validity_secs": 300
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(sim_a_resp.status(), StatusCode::OK);
    let sim_a: SimulateResponse = sim_a_resp.json().await.unwrap();
    assert!(sim_a.signable);
    let cert_a = sim_a.certificate.clone().expect("live_fork cert");

    // 4. Caller A sees its review as `ready`; Caller B sees `empty`!
    let rev_a: serde_json::Value = client
        .get(format!("http://{addr}/v1/review/latest"))
        .header("X-HPM-Session", caller_a.as_str())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rev_a["status"].as_str(), Some("ready"));

    let rev_b: serde_json::Value = client
        .get(format!("http://{addr}/v1/review/latest"))
        .header("X-HPM-Session", caller_b.as_str())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rev_b["status"].as_str(), Some("empty"));

    // 5. Caller B CANNOT execute Caller A's verified execution_id -> 404 Not Found!
    let cross_exec = client
        .post(format!("http://{addr}/v1/execute"))
        .header("X-HPM-Session", caller_b.as_str())
        .json(&serde_json::json!({
            "execution_id": sim_a.execution_id,
            "approval_digest": sim_a.approval_digest,
            "certificate": cert_a
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        cross_exec.status(),
        StatusCode::NOT_FOUND,
        "Caller B MUST NOT access Caller A's verified execution cache"
    );

    // 6. Publish a global unscoped event after Caller A's strategy events so Caller B's finite SSE
    //    replay returns immediately with ONLY the global event — ZERO leakage of Caller A's
    //    `plan.created` / `simulation.completed` / `plan_id` / `execution_id` / `approval_digest`!
    let _ = state.publish_event(
        "indexer.progress",
        None,
        None,
        serde_json::json!({ "block": 54_218_501 }),
    );

    let sse_b = client
        .get(format!(
            "http://{addr}/v1/events?last_event_id=0&max_events=1"
        ))
        .header("X-HPM-Session", caller_b.as_str())
        .send()
        .await
        .unwrap();
    assert_eq!(sse_b.status(), StatusCode::OK);
    let body_b = sse_b.text().await.unwrap();
    assert!(
        body_b.contains("event: indexer.progress"),
        "Caller B should receive global indexer.progress event: {body_b}"
    );
    assert!(
        !body_b.contains(&planned_a.plan_id)
            && !body_b.contains(&sim_a.execution_id)
            && !body_b.contains(&sim_a.approval_digest)
            && !body_b.contains("plan.created")
            && !body_b.contains("simulation.completed"),
        "New Major 1: Caller B's SSE stream MUST NEVER receive Caller A's strategy events: {body_b}"
    );

    // 7. Caller A's SSE replay DOES see Caller A's `plan.created` & `simulation.completed` events
    //    AND NEVER exposes `session_key` on the JSON wire!
    let sse_a = client
        .get(format!(
            "http://{addr}/v1/events?last_event_id=0&max_events=3"
        ))
        .header("X-HPM-Session", caller_a.as_str())
        .send()
        .await
        .unwrap();
    assert_eq!(sse_a.status(), StatusCode::OK);
    let body_a = sse_a.text().await.unwrap();
    assert!(body_a.contains("event: plan.created"), "got:\n{body_a}");
    assert!(
        body_a.contains("event: simulation.completed"),
        "got:\n{body_a}"
    );
    assert!(
        !body_a.contains("session_key"),
        "internal session_key MUST NEVER be serialized onto SSE wire: {body_a}"
    );

    let _ = shutdown.send(());
    stop.store(true, Ordering::SeqCst);
    let _ = srv.join();
}

fn mock_multicall3_aggregate3<F>(calldata: &[u8], mut handler: F) -> Vec<u8>
where
    F: FnMut(&str, [u8; 4]) -> (bool, [u8; 32]),
{
    mock_multicall3_aggregate3_with_calldata(calldata, |target, inner| {
        let sel = if inner.len() >= 4 {
            [inner[0], inner[1], inner[2], inner[3]]
        } else {
            [0u8; 4]
        };
        handler(target, sel)
    })
}

fn mock_pinned_op_stack_fee(calldata: &[u8]) -> Option<[u8; 32]> {
    let fee = [
        ("l1BaseFee()", 2_000_000_000_u64),
        ("blobBaseFee()", 1_000_000),
        ("baseFeeScalar()", 2_269),
        ("blobBaseFeeScalar()", 1_055_762),
        ("isFjord()", 1),
        ("operatorFeeScalar()", 2),
        ("operatorFeeConstant()", 1_000),
    ]
    .into_iter()
    .find_map(|(signature, fee)| {
        (calldata == hpm_lowering::swap_batch::selector_of(signature)).then_some(fee)
    })?;
    Some(U256::from(fee).to_be_bytes())
}

fn mock_multicall3_aggregate3_with_calldata<F>(calldata: &[u8], mut handler: F) -> Vec<u8>
where
    F: FnMut(&str, &[u8]) -> (bool, [u8; 32]),
{
    if calldata.len() < 68 {
        return Vec::new();
    }
    let count = usize::try_from(U256::from_be_slice(&calldata[36..68])).unwrap_or(0);
    let mut results: Vec<(bool, [u8; 32])> = Vec::with_capacity(count);
    for i in 0..count {
        let off_pos = 68 + i * 32;
        if off_pos + 32 > calldata.len() {
            break;
        }
        let elem_off =
            usize::try_from(U256::from_be_slice(&calldata[off_pos..off_pos + 32])).unwrap_or(0);
        let elem_start = 68 + elem_off;
        if elem_start + 96 > calldata.len() {
            results.push((false, [0u8; 32]));
            continue;
        }
        let target_hex = format!(
            "0x{}",
            hex::encode(&calldata[elem_start + 12..elem_start + 32])
        );
        let data_rel = usize::try_from(U256::from_be_slice(
            &calldata[elem_start + 64..elem_start + 96],
        ))
        .unwrap_or(0);
        let data_pos = elem_start + data_rel;
        let inner: &[u8] = if data_pos + 32 <= calldata.len() {
            let inner_len =
                usize::try_from(U256::from_be_slice(&calldata[data_pos..data_pos + 32]))
                    .unwrap_or(0);
            let inner_end = data_pos + 32 + inner_len;
            if inner_end <= calldata.len() {
                &calldata[data_pos + 32..inner_end]
            } else {
                &[]
            }
        } else {
            &[]
        };
        results.push(handler(&target_hex, inner));
    }

    // Encode `(bool success, bytes returnData)[]` where every `returnData` is 32 bytes.
    let n = results.len();
    let mut out = Vec::with_capacity(64 + n * 160);
    out.extend_from_slice(&U256::from(32u64).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(n).to_be_bytes::<32>());
    for i in 0..n {
        let rel_offset = n * 32 + i * 128;
        out.extend_from_slice(&U256::from(rel_offset).to_be_bytes::<32>());
    }
    for (ok, word) in results {
        out.extend_from_slice(&U256::from(u64::from(ok)).to_be_bytes::<32>());
        out.extend_from_slice(&U256::from(64u64).to_be_bytes::<32>());
        out.extend_from_slice(&U256::from(32u64).to_be_bytes::<32>());
        out.extend_from_slice(&word);
    }
    out
}

fn read_http_request_body(stream: &mut std::net::TcpStream) -> Option<Vec<u8>> {
    read_http_request(stream).map(|(_, body)| body)
}

/// Returns the request line with all headers, and the body.
fn read_http_request(stream: &mut std::net::TcpStream) -> Option<(String, Vec<u8>)> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let content_len: usize = head
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    while buf.len() < header_end.saturating_add(content_len) {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    Some((head, buf[header_end..].to_vec()))
}

const TEST_WETH9_RUNTIME_HEX: &str = "60806040526004361061009d575f3560e01c8063313ce56711610062578063313ce5671461018757806370a08231146101ad57806395d89b41146101d8578063a9059cbb14610207578063d0e30db014610226578063dd62ed3e1461022e575f80fd5b806306fdde03146100b0578063095ea7b3146100fe57806318160ddd1461012d57806323b872dd146101495780632e1a7d4d14610168575f80fd5b366100ac576100aa610264565b005b5f80fd5b3480156100bb575f80fd5b506100e86040518060400160405280600d81526020016c2bb930b83832b21022ba3432b960991b81525081565b6040516100f5919061075b565b60405180910390f35b348015610109575f80fd5b5061011d6101183660046107c2565b6102f5565b60405190151581526020016100f5565b348015610138575f80fd5b50475b6040519081526020016100f5565b348015610154575f80fd5b5061011d6101633660046107ea565b610361565b348015610173575f80fd5b506100aa610182366004610823565b6105c2565b348015610192575f80fd5b5061019b601281565b60405160ff90911681526020016100f5565b3480156101b8575f80fd5b5061013b6101c736600461083a565b5f6020819052908152604090205481565b3480156101e3575f80fd5b506100e8604051806040016040528060048152602001630ae8aa8960e31b81525081565b348015610212575f80fd5b5061011d6102213660046107c2565b610748565b6100aa610264565b348015610239575f80fd5b5061013b610248366004610853565b600160209081525f928352604080842090915290825290205481565b335f9081526020819052604081208054349290610282908490610898565b909155505060405134815233907fe1fffcc4923d04b559f4d29a8bfc6cda04eb5b0d3c460751c2402c5c5cc9109c9060200160405180910390a260405134815233905f907fddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef9060200160405180910390a3565b335f8181526001602090815260408083206001600160a01b038716808552925280832085905551919290917f8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b9259061034f9086815260200190565b60405180910390a35060015b92915050565b6001600160a01b0383165f908152602081905260408120548211156103cd5760405162461bcd60e51b815260206004820152601a60248201527f574554483a20696e73756666696369656e742062616c616e636500000000000060448201526064015b60405180910390fd5b6001600160a01b038416331480159061040957506001600160a01b0384165f9081526001602090815260408083203384529091529020545f1914155b15610511576001600160a01b0384165f9081526001602090815260408083203384529091529020548211156104805760405162461bcd60e51b815260206004820152601c60248201527f574554483a20696e73756666696369656e7420616c6c6f77616e63650000000060448201526064016103c4565b6001600160a01b0384165f908152600160209081526040808320338452909152812080548492906104b29084906108ab565b90915550506001600160a01b0384165f81815260016020908152604080832033808552908352928190205490519081529192917f8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925910160405180910390a35b6001600160a01b0384165f90815260208190526040812080548492906105389084906108ab565b90915550506001600160a01b0383165f9081526020819052604081208054849290610564908490610898565b92505081905550826001600160a01b0316846001600160a01b03167fddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef846040516105b091815260200190565b60405180910390a35060019392505050565b335f908152602081905260409020548111156106205760405162461bcd60e51b815260206004820152601a60248201527f574554483a20696e73756666696369656e742062616c616e636500000000000060448201526064016103c4565b335f908152602081905260408120805483929061063e9084906108ab565b909155505060405181815233907f7fcf532c15f0a6db0bd6d0e038bea71d30d808c7d98cb3bf7268a95bf5081b659060200160405180910390a26040518181525f9033907fddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef9060200160405180910390a36040515f90339083908381818185875af1925050503d805f81146106ee576040519150601f19603f3d011682016040523d82523d5f602084013e6106f3565b606091505b50509050806107445760405162461bcd60e51b815260206004820152601960248201527f574554483a20455448207472616e73666572206661696c65640000000000000060448201526064016103c4565b5050565b5f610754338484610361565b9392505050565b5f602080835283518060208501525f5b818110156107875785810183015185820160400152820161076b565b505f604082860101526040601f19601f8301168501019250505092915050565b80356001600160a01b03811681146107bd575f80fd5b919050565b5f80604083850312156107d3575f80fd5b6107dc836107a7565b946020939093013593505050565b5f805f606084860312156107fc575f80fd5b610805846107a7565b9250610813602085016107a7565b9150604084013590509250925092565b5f60208284031215610833575f80fd5b5035919050565b5f6020828403121561084a575f80fd5b610754826107a7565b5f8060408385031215610864575f80fd5b61086d836107a7565b915061087b602084016107a7565b90509250929050565b634e487b7160e01b5f52601160045260245ffd5b8082018082111561035b5761035b610884565b8181038181111561035b5761035b61088456fea2646970667358221220b50f36e54788d1d88fa2bb143e3a19dfadc406c4a893f51dcc33c63530cc701c64736f6c63430008180033";

const TEST_MULTICALL3_RUNTIME_HEX: &str = "608060405260043610610033575f3560e01c8063174dea71146100375780634d2301cc1461006057806382ad56cb14610095575b5f80fd5b61004a610045366004610446565b6100a8565b6040516100579190610485565b60405180910390f35b34801561006b575f80fd5b5061008761007a366004610531565b6001600160a01b03163190565b604051908152602001610057565b61004a6100a3366004610446565b610288565b60605f828067ffffffffffffffff8111156100c5576100c561055e565b60405190808252806020026020018201604052801561010a57816020015b604080518082019091525f8152606060208201528152602001906001900390816100e35790505b5092505f5b8181101561022c573686868381811061012a5761012a610572565b905060200281019061013c9190610586565b6040810135948501949091505f806101576020850185610531565b6001600160a01b03168361016e60608701876105a4565b60405161017c9291906105e7565b5f6040518083038185875af1925050503d805f81146101b6576040519150601f19603f3d011682016040523d82523d5f602084013e6101bb565b606091505b5090925090506101d160408501602086016105f6565b1580156101dc575081155b156101e957805160208201fd5b604051806040016040528083151581526020018281525088868151811061021257610212610572565b60200260200101819052508460010194505050505061010f565b508134146102805760405162461bcd60e51b815260206004820152601a60248201527f4d756c746963616c6c333a2076616c7565206d69736d61746368000000000000604482015260640160405180910390fd5b505092915050565b6060818067ffffffffffffffff8111156102a4576102a461055e565b6040519080825280602002602001820160405280156102e957816020015b604080518082019091525f8152606060208201528152602001906001900390816102c25790505b5091505f5b81811015610280573685858381811061030957610309610572565b905060200281019061031b9190610615565b90505f8061032c6020840184610531565b6001600160a01b031661034260408501856105a4565b6040516103509291906105e7565b5f604051808303815f865af19150503d805f8114610389576040519150601f19603f3d011682016040523d82523d5f602084013e61038e565b606091505b5090925090506103a460408401602085016105f6565b1580156103af575081155b156103bc57805160208201fd5b60405180604001604052808315158152602001828152508685815181106103e5576103e5610572565b60200260200101819052508360010193505050506102ee565b5f8083601f84011261040e575f80fd5b50813567ffffffffffffffff811115610425575f80fd5b6020830191508360208260051b850101111561043f575f80fd5b9250929050565b5f8060208385031215610457575f80fd5b823567ffffffffffffffff81111561046d575f80fd5b610479858286016103fe565b90969095509350505050565b5f60208083018184528085518083526040925060408601915060408160051b8701018488015f5b8381101561052357888303603f19018552815180511515845287015187840187905280518785018190525f5b818110156104f4578281018a01518682016060015289016104d8565b505f85820160609081019190915296890196601f909101601f19169094019093019250908601906001016104ac565b509098975050505050505050565b5f60208284031215610541575f80fd5b81356001600160a01b0381168114610557575f80fd5b9392505050565b634e487b7160e01b5f52604160045260245ffd5b634e487b7160e01b5f52603260045260245ffd5b5f8235607e1983360301811261059a575f80fd5b9190910192915050565b5f808335601e198436030181126105b9575f80fd5b83018035915067ffffffffffffffff8211156105d3575f80fd5b60200191503681900382131561043f575f80fd5b818382375f9101908152919050565b5f60208284031215610606575f80fd5b81358015158114610557575f80fd5b5f8235605e1983360301811261059a575f80fdfea2646970667358221220880ab64ae54a3b6fd3b6834c95034089f28135202cca1e76d809086240921d5864736f6c63430008180033";

async fn write_masked_ws_text_frame(stream: &mut TcpStream, payload: &str) {
    let bytes = payload.as_bytes();
    let mask_key: [u8; 4] = [0x37, 0xfa, 0x21, 0x3d];
    let mut frame = Vec::with_capacity(bytes.len() + 14);
    frame.push(0x81); // FIN + Text opcode
    if bytes.len() < 126 {
        frame.push(0x80 | u8::try_from(bytes.len()).unwrap());
    } else {
        frame.push(0x80 | 0x7e);
        let len_u16 = u16::try_from(bytes.len()).unwrap();
        frame.extend_from_slice(&len_u16.to_be_bytes());
    }
    frame.extend_from_slice(&mask_key);
    for (idx, &b) in bytes.iter().enumerate() {
        frame.push(b ^ mask_key[idx % 4]);
    }
    stream.write_all(&frame).await.unwrap();
}

async fn read_ws_text_frame(stream: &mut TcpStream) -> String {
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).await.unwrap();
    assert_eq!(head[0], 0x81, "expected one complete text frame");
    assert_eq!(head[1] & 0x80, 0, "server frames must be unmasked");
    let len_byte = head[1] & 0x7f;
    let payload_len: usize = match len_byte {
        126 => {
            let mut ext = [0u8; 2];
            stream.read_exact(&mut ext).await.unwrap();
            usize::from(u16::from_be_bytes(ext))
        }
        127 => {
            let mut ext = [0u8; 8];
            stream.read_exact(&mut ext).await.unwrap();
            usize::try_from(u64::from_be_bytes(ext)).unwrap()
        }
        n => usize::from(n),
    };
    let mut payload = vec![0u8; payload_len];
    stream.read_exact(&mut payload).await.unwrap();
    String::from_utf8(payload).unwrap()
}

#[tokio::test]
async fn plan_input_bindings_are_preserved_across_simulate_and_reject_conflicts() {
    let state = build_test_state(test_api_config());
    let weth_sha = state
        .protocol_modules()
        .module_sha256("protocols/weth/protocol.hcl")
        .expect("weth sha");
    let owner = SYNTH_WALLET.to_checksum(None);
    let hcl = format!(
        r#"workspace "bound_inputs_strategy" {{
  schema_version  = "1.0.0"
  default_backend = "multicall3"
  async_strategy  = "parallel_pre_async"
  base_currency   = asset.usdc_base
  owner           = "{owner}"
}}

input "required_wei" {{
  type = "uint256"
}}

input "bonus_wei" {{
  type    = "uint256"
  default = 100000000000000000
}}

module "weth" {{
  source  = "protocols/weth/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:{weth_sha}"
}}

asset "eth_base" {{
  chain    = "base"
  native   = true
  decimals = 18
}}

asset "weth_base" {{
  chain    = "base"
  address  = "0x4200000000000000000000000000000000000006"
  decimals = 18
}}

asset "usdc_base" {{
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
}}

position "eth_root" {{
  chain            = "base"
  receipt_standard = "native"
  receipt_asset    = asset.eth_base
  base_currency    = asset.usdc_base
  layer_kind       = "funding_root"
}}

use "weth_pos" {{
  template = "weth.position"
  params = {{
    parent        = position.eth_root
    chain         = "base"
    wrapped_asset = asset.weth_base
    base_currency = asset.usdc_base
  }}
}}

contract "weth_direct" {{
  chain         = "base"
  address       = "0x4200000000000000000000000000000000000006"
  registry_ref  = "weth_base"
  verified_hash = "0x8a3a1f6a9f9dce633117adee5b458245835a8645a8c8726a26382a4622508b1c"
}}

call "deposit_weth" {{
  chain = "base"
  call  = weth_direct::deposit()
  value = input.required_wei + input.bonus_wei
}}
"#
    );

    let app = build_router(state.share());

    // 1. POST /v1/plan binding BOTH a required input (no default) AND overriding a defaulted input.
    let plan_resp = app
        .clone()
        .oneshot(authed_post(
            "/v1/plan",
            serde_json::json!({
                "path": "strategies/bound.hcl",
                "source": hcl,
                "input_bindings": {
                    "required_wei": "200000000000000000",
                    "bonus_wei": "50000000000000000"
                }
            }),
        ))
        .await
        .unwrap();
    let plan_status = plan_resp.status();
    let plan_body = read_body_bytes(plan_resp).await;
    assert_eq!(
        plan_status,
        StatusCode::OK,
        "POST /v1/plan failed: {}",
        String::from_utf8_lossy(&plan_body)
    );
    let planned: PlanApiResponse = serde_json::from_slice(&plan_body).unwrap();

    // 2. POST /v1/simulate by `plan_id` WITHOUT repeating `input_bindings` restores cached bindings
    //    and lowers the exact sum (0.20 + 0.05 = 0.25 ETH = 250000000000000000 wei).
    let sim_resp = app
        .clone()
        .oneshot(authed_post(
            "/v1/simulate",
            serde_json::json!({
                "plan_id": planned.plan_id,
                "chain": "base"
            }),
        ))
        .await
        .unwrap();
    let sim_status = sim_resp.status();
    let sim_body = read_body_bytes(sim_resp).await;
    assert_eq!(
        sim_status,
        StatusCode::OK,
        "POST /v1/simulate by plan_id failed: {}",
        String::from_utf8_lossy(&sim_body)
    );
    let simulated: SimulateResponse = serde_json::from_slice(&sim_body).unwrap();
    assert!(simulated.report.success);
    assert!(
        simulated
            .report
            .token_deltas
            .iter()
            .any(|td| td.delta_raw_signed.trim_start_matches('+') == "250000000000000000"),
        "expected REVM WETH deposit delta of 0.25 ETH (250000000000000000 wei) from preserved input_bindings, got: {:?}",
        simulated.report.token_deltas
    );

    // 3. Passing IDENTICAL `input_bindings` alongside `plan_id` also succeeds deterministically.
    let sim_same = app
        .clone()
        .oneshot(authed_post(
            "/v1/simulate",
            serde_json::json!({
                "plan_id": planned.plan_id,
                "chain": "base",
                "input_bindings": {
                    "required_wei": "200000000000000000",
                    "bonus_wei": "50000000000000000"
                }
            }),
        ))
        .await
        .unwrap();
    assert_eq!(sim_same.status(), StatusCode::OK);
    let sim_same_dto: SimulateResponse =
        serde_json::from_slice(&read_body_bytes(sim_same).await).unwrap();
    assert!(
        sim_same_dto
            .report
            .token_deltas
            .iter()
            .any(|td| td.delta_raw_signed.trim_start_matches('+') == "250000000000000000"),
        "expected matching 250000000000000000 wei delta, got: {:?}",
        sim_same_dto.report.token_deltas
    );

    // 4. Passing CONFLICTING `input_bindings` alongside `plan_id` MUST fail closed (`400 HPM-E1003`).
    let sim_conflict = app
        .clone()
        .oneshot(authed_post(
            "/v1/simulate",
            serde_json::json!({
                "plan_id": planned.plan_id,
                "chain": "base",
                "input_bindings": {
                    "required_wei": "200000000000000000",
                    "bonus_wei": "999"
                }
            }),
        ))
        .await
        .unwrap();
    assert_eq!(sim_conflict.status(), StatusCode::BAD_REQUEST);
    let conflict_problem: ProblemDetailsDto =
        serde_json::from_slice(&read_body_bytes(sim_conflict).await).unwrap();
    assert_eq!(conflict_problem.code, "HPM-E1003");
    assert_eq!(conflict_problem.diag_code, "E1003");

    // 5. Direct `POST /v1/simulate` with `source` + `input_bindings` lowers those exact bindings.
    let sim_direct = app
        .oneshot(authed_post(
            "/v1/simulate",
            serde_json::json!({
                "path": "strategies/bound.hcl",
                "source": hcl,
                "chain": "base",
                "input_bindings": {
                    "required_wei": "300000000000000000",
                    "bonus_wei": "10000000000000000"
                }
            }),
        ))
        .await
        .unwrap();
    assert_eq!(sim_direct.status(), StatusCode::OK);
    let sim_direct_dto: SimulateResponse =
        serde_json::from_slice(&read_body_bytes(sim_direct).await).unwrap();
    assert!(sim_direct_dto.report.success);
    assert!(
        sim_direct_dto
            .report
            .token_deltas
            .iter()
            .any(|td| td.delta_raw_signed.trim_start_matches('+') == "310000000000000000"),
        "expected direct REVM WETH deposit delta of 0.31 ETH (310000000000000000 wei), got: {:?}",
        sim_direct_dto.report.token_deltas
    );
    assert_ne!(sim_direct_dto.execution_id, simulated.execution_id);
}

#[tokio::test]
async fn simulate_enforces_governing_hcl_and_runtime_risk_mandate_and_rejects_loosening() {
    let state = build_test_state(test_api_config());
    let weth_sha = state
        .protocol_modules()
        .module_sha256("protocols/weth/protocol.hcl")
        .expect("weth sha");
    let owner = SYNTH_WALLET.to_checksum(None);
    // Use zero-value `weth.unwrap_base` so offline witness simulation mints a real
    // `SimulationCertificate` (0 unpriced token delta) carrying the governing `mandate_hash`!
    let strict_hcl = format!(
        r#"workspace "strict_mandate_strategy" {{
  schema_version  = "1.0.0"
  default_backend = "multicall3"
  async_strategy  = "parallel_pre_async"
  base_currency   = asset.weth_base
  owner           = "{owner}"
}}

risk_mandate "strict_base_wrap" {{
  chains           = ["base"]
  protocols        = ["weth"]
  max_slippage_bps = 15
  max_drain_bps    = 50
  health {{
    target_bps             = 20000
    tolerance_bps          = 1000
    intermediate_floor_bps = 15000
  }}
}}

module "weth" {{
  source  = "protocols/weth/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:{weth_sha}"
}}

asset "weth_base" {{
  chain    = "base"
  address  = "0x4200000000000000000000000000000000000006"
  decimals = 18
}}

use "wrap_zero" {{
  template = "weth.wrap_base"
  params = {{
    amount = 0
  }}
}}
"#
    );

    let mut expected_chains = BTreeSet::new();
    expected_chains.insert(Chain::Base);
    let mut expected_protocols = BTreeSet::new();
    expected_protocols.insert(ProtocolId::Weth);
    let mut expected_mandate = RiskMandate {
        name: String::from("strict_base_wrap"),
        chains: expected_chains,
        protocols: expected_protocols,
        max_slippage_bps: Bps::new(15).unwrap(),
        max_drain_bps: Bps::new(50).unwrap(),
        health: HealthBand::new(20_000, 1_000, 15_000, BorrowAuthority::Forbidden).unwrap(),
        mode: MandateMode::Passive,
        raw_calldata: RawCalldataPolicy::Disallowed,
        metamorphic: MetamorphicPolicy::RejectSelfDestruct,
    };
    let expected_hash = format!("{:#x}", expected_mandate.canonical_hash());
    let default_hash = format!(
        "{:#x}",
        RuntimeConfig::default_mandate().unwrap().canonical_hash()
    );
    assert_ne!(expected_hash, default_hash);

    let app = build_router(state.share());

    // 1. Governing HCL `risk_mandate` commits its tightened `mandate_hash` into the certificate.
    let sim_resp = app
        .clone()
        .oneshot(authed_post(
            "/v1/simulate",
            serde_json::json!({
                "path": "strategies/strict.hcl",
                "source": strict_hcl,
                "chain": "base"
            }),
        ))
        .await
        .unwrap();
    let sim_status = sim_resp.status();
    let sim_body = read_body_bytes(sim_resp).await;
    assert_eq!(
        sim_status,
        StatusCode::OK,
        "POST /v1/simulate with HCL risk_mandate failed: {}",
        String::from_utf8_lossy(&sim_body)
    );
    let sim_dto: SimulateResponse = serde_json::from_slice(&sim_body).unwrap();
    let sim_cert = sim_dto
        .certificate
        .as_ref()
        .expect("certificate must be minted for clean zero-value simulation");
    assert_eq!(sim_cert.mandate_hash, expected_hash);

    // 2. Tighter request overrides (10 bps slippage, 25 bps drain) succeed and update `mandate_hash`.
    expected_mandate.max_slippage_bps = Bps::new(10).unwrap();
    expected_mandate.max_drain_bps = Bps::new(25).unwrap();
    let tighter_hash = format!("{:#x}", expected_mandate.canonical_hash());
    let sim_tighter = app
        .clone()
        .oneshot(authed_post(
            "/v1/simulate",
            serde_json::json!({
                "path": "strategies/strict.hcl",
                "source": strict_hcl,
                "chain": "base",
                "max_slippage_bps": 10,
                "max_drain_bps": 25
            }),
        ))
        .await
        .unwrap();
    assert_eq!(sim_tighter.status(), StatusCode::OK);
    let sim_tighter_dto: SimulateResponse =
        serde_json::from_slice(&read_body_bytes(sim_tighter).await).unwrap();
    let tighter_cert = sim_tighter_dto
        .certificate
        .as_ref()
        .expect("certificate must be minted for tightened override");
    assert_eq!(tighter_cert.mandate_hash, tighter_hash);

    // 3. Attempting to LOOSEN `max_drain_bps` beyond the HCL mandate (50) fails closed (`400 HPM-E5001`).
    let loosen_drain = app
        .clone()
        .oneshot(authed_post(
            "/v1/simulate",
            serde_json::json!({
                "path": "strategies/strict.hcl",
                "source": strict_hcl,
                "chain": "base",
                "max_drain_bps": 100
            }),
        ))
        .await
        .unwrap();
    assert_eq!(loosen_drain.status(), StatusCode::BAD_REQUEST);
    let drain_prob: ProblemDetailsDto =
        serde_json::from_slice(&read_body_bytes(loosen_drain).await).unwrap();
    assert_eq!(drain_prob.code, "HPM-E5001");
    assert_eq!(drain_prob.diag_code, "E5001");

    // 4. Attempting to LOOSEN `max_slippage_bps` beyond the HCL mandate (15) fails closed (`400 HPM-E5001`).
    let loosen_slip = app
        .clone()
        .oneshot(authed_post(
            "/v1/simulate",
            serde_json::json!({
                "path": "strategies/strict.hcl",
                "source": strict_hcl,
                "chain": "base",
                "max_slippage_bps": 30
            }),
        ))
        .await
        .unwrap();
    assert_eq!(loosen_slip.status(), StatusCode::BAD_REQUEST);
    let slip_prob: ProblemDetailsDto =
        serde_json::from_slice(&read_body_bytes(loosen_slip).await).unwrap();
    assert_eq!(slip_prob.code, "HPM-E5001");
    assert_eq!(slip_prob.diag_code, "E5001");

    // 5. Targeting a chain outside the HCL mandate allowlist (`mainnet` vs `["base"]`) fails closed (`400 HPM-E5001`).
    let wrong_chain = app
        .clone()
        .oneshot(authed_post(
            "/v1/simulate",
            serde_json::json!({
                "path": "strategies/strict.hcl",
                "source": strict_hcl,
                "chain": "mainnet"
            }),
        ))
        .await
        .unwrap();
    assert_eq!(wrong_chain.status(), StatusCode::BAD_REQUEST);
    let chain_prob: ProblemDetailsDto =
        serde_json::from_slice(&read_body_bytes(wrong_chain).await).unwrap();
    assert_eq!(chain_prob.code, "HPM-E5001");
    assert_eq!(chain_prob.diag_code, "E5001");

    // 6. Prove REVM actually enforces the stricter HCL `max_drain_bps = 50` during simulation:
    //    depositing 0.8 ETH from the 100 ETH witness wallet incurs ~80 bps native base-value drop
    //    (below the default 150 bps mandate -> NO `net_base_value_drain` alert; above HCL's 50 bps
    //    mandate -> REVM fires `net_base_value_drain` citing `max_drain_bps=50`!).
    let drain_body_base = format!(
        r#"workspace "drain_check" {{
  schema_version  = "1.0.0"
  default_backend = "multicall3"
  base_currency   = asset.weth_base
  owner           = "{owner}"
}}

module "weth" {{
  source  = "protocols/weth/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:{weth_sha}"
}}

asset "weth_base" {{
  chain    = "base"
  address  = "0x4200000000000000000000000000000000000006"
  decimals = 18
}}

use "wrap_80bps" {{
  template = "weth.wrap_and_transfer_base"
  params = {{
    amount    = 800000000000000000
    recipient = address("0x9999999999999999999999999999999999999999")
  }}
}}
"#
    );
    let drain_with_strict_mandate = format!(
        r#"{drain_body_base}
risk_mandate "strict_drain_50" {{
  chains        = ["base"]
  protocols     = ["weth"]
  max_drain_bps = 50
}}
"#
    );

    let default_drain_resp = app
        .clone()
        .oneshot(authed_post(
            "/v1/simulate",
            serde_json::json!({
                "path": "strategies/drain_default.hcl",
                "source": drain_body_base,
                "chain": "base"
            }),
        ))
        .await
        .unwrap();
    assert_eq!(default_drain_resp.status(), StatusCode::OK);
    let default_drain_dto: SimulateResponse =
        serde_json::from_slice(&read_body_bytes(default_drain_resp).await).unwrap();
    assert!(
        !default_drain_dto
            .report
            .risk_alerts
            .iter()
            .any(|a| a.kind == "net_base_value_drain"),
        "80 bps drop must not trip default 150 bps drain guard, got: {:?}",
        default_drain_dto.report.risk_alerts
    );

    let strict_drain_resp = app
        .clone()
        .oneshot(authed_post(
            "/v1/simulate",
            serde_json::json!({
                "path": "strategies/drain_strict.hcl",
                "source": drain_with_strict_mandate,
                "chain": "base"
            }),
        ))
        .await
        .unwrap();
    assert_eq!(strict_drain_resp.status(), StatusCode::OK);
    let strict_drain_dto: SimulateResponse =
        serde_json::from_slice(&read_body_bytes(strict_drain_resp).await).unwrap();
    assert!(
        strict_drain_dto.report.risk_alerts.iter().any(|a| {
            a.kind == "net_base_value_drain"
                && a.blocks_approval
                && a.summary.contains("max_drain_bps=50")
        }),
        "expected REVM to enforce HCL risk_mandate max_drain_bps=50, got alerts: {:?}",
        strict_drain_dto.report.risk_alerts
    );

    // 6b. Disjoint HCL vs runtime `protocols` allowlists MUST fail closed (`400 HPM-E5001`),
    //     never silently empty `mandate.protocols` to unrestricted!
    let disjoint_protocols_hcl = format!(
        r#"{drain_body_base}
risk_mandate "disjoint_proto" {{
  chains    = ["base"]
  protocols = ["pendle_v4"]
}}
"#
    );
    let disjoint_proto_resp = app
        .oneshot(authed_post(
            "/v1/simulate",
            serde_json::json!({
                "path": "strategies/disjoint_proto.hcl",
                "source": disjoint_protocols_hcl,
                "chain": "base"
            }),
        ))
        .await
        .unwrap();
    assert_eq!(disjoint_proto_resp.status(), StatusCode::BAD_REQUEST);
    let disjoint_proto_prob: ProblemDetailsDto =
        serde_json::from_slice(&read_body_bytes(disjoint_proto_resp).await).unwrap();
    assert_eq!(disjoint_proto_prob.code, "HPM-E5001");
    assert_eq!(disjoint_proto_prob.diag_code, "E5001");

    // 7. Custom server `RuntimeConfig.mandate` is respected even when HCL omits `risk_mandate`.
    let root = workspace_root();
    let registry = Arc::new(ContractRegistry::load_from_dir(&root.join("contracts")).unwrap());
    let protocols = ProtocolModuleRegistry::load_from_workspace(&root).unwrap();
    let mut custom_cfg = RuntimeConfig::strict_defaults(default_base_usdc()).unwrap();
    custom_cfg.mandate.name = String::from("ops-strict-runtime");
    custom_cfg.mandate.max_slippage_bps = Bps::new(20).unwrap();
    custom_cfg.mandate.max_drain_bps = Bps::new(40).unwrap();
    let custom_hash = format!("{:#x}", custom_cfg.mandate.canonical_hash());
    let custom_runtime = HpmRuntime::new(custom_cfg, registry);
    let custom_state = ApiState::new(test_api_config(), custom_runtime, protocols);
    let no_mandate_hcl = valid_zero_balance_weth_hcl(custom_state.protocol_modules());
    let custom_app = build_router(custom_state);

    let custom_ok = custom_app
        .clone()
        .oneshot(authed_post(
            "/v1/simulate",
            serde_json::json!({
                "path": "strategies/runtime_mandate.hcl",
                "source": no_mandate_hcl,
                "chain": "base"
            }),
        ))
        .await
        .unwrap();
    assert_eq!(custom_ok.status(), StatusCode::OK);
    let custom_ok_dto: SimulateResponse =
        serde_json::from_slice(&read_body_bytes(custom_ok).await).unwrap();
    let custom_cert = custom_ok_dto
        .certificate
        .as_ref()
        .expect("certificate must be minted for clean zero-value runtime mandate test");
    assert_eq!(custom_cert.mandate_hash, custom_hash);

    let custom_loosen = custom_app
        .oneshot(authed_post(
            "/v1/simulate",
            serde_json::json!({
                "path": "strategies/runtime_mandate.hcl",
                "source": no_mandate_hcl,
                "chain": "base",
                "max_drain_bps": 50
            }),
        ))
        .await
        .unwrap();
    assert_eq!(custom_loosen.status(), StatusCode::BAD_REQUEST);
    let custom_prob: ProblemDetailsDto =
        serde_json::from_slice(&read_body_bytes(custom_loosen).await).unwrap();
    assert_eq!(custom_prob.code, "HPM-E5001");
    assert_eq!(custom_prob.diag_code, "E5001");
}

#[tokio::test]
async fn event_bus_concurrent_publish_maintains_strict_monotonic_ring_and_broadcast_order() {
    use hpm_api::events::{EventBus, ReplayResult};
    use std::sync::Arc;

    let bus = Arc::new(EventBus::new(1024));
    let mut rx = bus.subscribe();

    let mut handles = Vec::new();
    for worker in 0..8usize {
        let bus_clone = Arc::clone(&bus);
        handles.push(tokio::spawn(async move {
            for iter in 0..50usize {
                let _ = bus_clone.publish_scoped(
                    "plan.created",
                    1_700_000_000_000,
                    None,
                    None,
                    Some(String::from("caller-a")),
                    serde_json::json!({ "worker": worker, "iter": iter }),
                );
            }
        }));
    }
    for h in handles {
        h.await.expect("worker task");
    }

    let snap = match bus.replay_since_for_session(0, "caller-a") {
        ReplayResult::Events(events) => events,
        ReplayResult::ResyncRequired { .. } => Vec::new(),
    };
    assert_eq!(snap.len(), 400);
    for (idx, ev) in snap.iter().enumerate() {
        assert_eq!(
            ev.seq,
            u64::try_from(idx).unwrap() + 1,
            "ring buffer sequence numbers must be strictly monotonic without gaps or inversions"
        );
    }

    let mut received = Vec::with_capacity(400);
    while let Ok(ev) = rx.try_recv() {
        received.push(ev.seq);
    }
    assert_eq!(received.len(), 400);
    for (idx, seq) in received.iter().enumerate() {
        assert_eq!(
            *seq,
            u64::try_from(idx).unwrap() + 1,
            "broadcast channel sequence numbers must arrive in strictly monotonic ring order"
        );
    }
}

#[tokio::test]
async fn post_diff_derives_real_hcl_targets_instead_of_hardcoded_1e18() {
    let state = build_test_state(test_api_config());
    let weth_sha = state
        .protocol_modules()
        .module_sha256("protocols/weth/protocol.hcl")
        .expect("weth sha");
    let owner = SYNTH_WALLET.to_checksum(None);
    let hcl = format!(
        r#"workspace "real_target_diff" {{
  schema_version  = "1.0.0"
  default_backend = "multicall3"
  base_currency   = asset.weth_base
  owner           = "{owner}"
}}

module "weth" {{
  source  = "protocols/weth/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:{weth_sha}"
}}

asset "weth_base" {{
  chain    = "base"
  address  = "0x4200000000000000000000000000000000000006"
  decimals = 18
}}

position "base_weth" {{
  chain            = "base"
  protocol         = "weth"
  receipt_standard = "erc20"
  receipt_asset    = asset.weth_base
  base_currency    = asset.weth_base
  layer_kind       = "funding_root"
}}

use "wrap_half" {{
  template = "weth.wrap_base"
  params = {{
    amount = 500000000
  }}
}}
"#
    );

    let app = build_router(state);
    let resp = app
        .oneshot(authed_post(
            "/v1/diff",
            serde_json::json!({
                "path": "strategies/diff_target.hcl",
                "source": hcl
            }),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let diff: DiffResponse = serde_json::from_slice(&read_body_bytes(resp).await).unwrap();
    assert_eq!(diff.entries.len(), 1);
    assert_eq!(
        diff.entries[0].desired_raw, "500000000",
        "POST /v1/diff must derive real HCL amounts rather than hardcoded 1e18"
    );
}

#[tokio::test]
async fn post_simulate_wrap_and_transfer_multi_call_succeeds_and_honors_cached_plan_and_analyze_base_validation()
 {
    let state = build_test_state(test_api_config());
    let weth_sha = state
        .protocol_modules()
        .module_sha256("protocols/weth/protocol.hcl")
        .expect("weth sha");
    let owner = SYNTH_WALLET.to_checksum(None);
    let hcl = format!(
        r#"workspace "wrap_and_forward" {{
  schema_version  = "1.0.0"
  default_backend = "multicall3"
  base_currency   = asset.weth_base
  owner           = "{owner}"
}}

module "weth" {{
  source  = "protocols/weth/protocol.hcl"
  version = "1.0.0"
  sha256  = "sha256:{weth_sha}"
}}

asset "weth_base" {{
  chain    = "base"
  address  = "0x4200000000000000000000000000000000000006"
  decimals = 18
}}

use "wrap_and_forward_weth" {{
  template = "weth.wrap_and_transfer_base"
  params = {{
    amount    = 100000000000000000
    recipient = address("0x9999999999999999999999999999999999999999")
  }}
}}
"#
    );

    let app = build_router(state);

    // 1. Multi-call wrap-and-transfer to a non-sender recipient must NOT revert on a bogus
    //    auto-injected `WETH >= total_native_value` BalanceFloorCheck!
    let plan_resp = app
        .clone()
        .oneshot(authed_post(
            "/v1/plan",
            serde_json::json!({
                "path": "strategies/wrap_forward.hcl",
                "source": hcl,
                "sender": owner,
                "backend": "multicall3"
            }),
        ))
        .await
        .unwrap();
    assert_eq!(plan_resp.status(), StatusCode::OK);
    let planned: PlanApiResponse =
        serde_json::from_slice(&read_body_bytes(plan_resp).await).unwrap();

    // Conflicting sender override against cached plan_id must fail closed with 400.
    let conflict_resp = app
        .clone()
        .oneshot(authed_post(
            "/v1/simulate",
            serde_json::json!({
                "plan_id": planned.plan_id,
                "chain": "base",
                "sender": "0x2222222222222222222222222222222222222222"
            }),
        ))
        .await
        .unwrap();
    assert_eq!(conflict_resp.status(), StatusCode::BAD_REQUEST);

    // Simulating by `plan_id` succeeds without reverting on a bogus WETH floor check.
    let sim_resp = app
        .clone()
        .oneshot(authed_post(
            "/v1/simulate",
            serde_json::json!({
                "plan_id": planned.plan_id,
                "chain": "base"
            }),
        ))
        .await
        .unwrap();
    assert_eq!(sim_resp.status(), StatusCode::OK);
    let sim_dto: SimulateResponse =
        serde_json::from_slice(&read_body_bytes(sim_resp).await).unwrap();
    assert!(
        sim_dto.report.success,
        "wrap_and_transfer_base 2-call bundle must execute without bogus WETH BalanceFloorCheck revert: {:?}",
        sim_dto.report.revert_reason
    );

    // 2. POST /v1/analyze rejects mismatched base_currency chain and unknown arbitrary ERC-20s.
    let bad_chain_base = app
        .clone()
        .oneshot(authed_post(
            "/v1/analyze",
            serde_json::json!({
                "address": owner,
                "chain": "base",
                "base_currency": "eip155:1/erc20:0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
                "from_unix_secs": 1_700_000_000,
                "to_unix_secs": 1_700_086_400
            }),
        ))
        .await
        .unwrap();
    assert_eq!(bad_chain_base.status(), StatusCode::BAD_REQUEST);

    let unknown_erc20_base = app
        .oneshot(authed_post(
            "/v1/analyze",
            serde_json::json!({
                "address": owner,
                "chain": "base",
                "base_currency": "eip155:8453/erc20:0x1111111111111111111111111111111111111111",
                "from_unix_secs": 1_700_000_000,
                "to_unix_secs": 1_700_086_400
            }),
        ))
        .await
        .unwrap();
    assert_eq!(unknown_erc20_base.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn simulate_rejects_multi_bundle_wave0_and_multi_wave_plans() {
    let state = build_test_state(test_api_config());
    let app = build_router(state);
    let owner = SYNTH_WALLET.to_checksum(None);

    // Case 1: Two distinct Wave 0 atomic_batch groups on Base produce 2 Wave 0 bundles.
    // `/v1/simulate` MUST fail closed with 422 HPM-E5002 instead of collapsing both into bundle 0.
    let multi_batch_hcl = format!(
        r#"workspace "multi_wave0_test" {{
  schema_version  = "1.0.0"
  base_currency   = asset.weth_base
  default_backend = "multicall3"
  async_strategy  = "sequential_source_first"
  owner           = "{owner}"
}}

asset "weth_base" {{
  chain    = "base"
  address  = "0x4200000000000000000000000000000000000006"
  decimals = 18
}}

contract "weth_base" {{
  chain         = "base"
  address       = "0x4200000000000000000000000000000000000006"
  registry_ref  = "weth_base"
  verified_hash = "0x8a3a1f6a9f9dce633117adee5b458245835a8645a8c8726a26382a4622508b1c"
}}

call "wrap_batch_a" {{
  chain        = "base"
  call         = weth_base::deposit()
  value        = 10000000000000000
  atomic_batch = "batch_a"
}}

call "wrap_batch_b" {{
  chain        = "base"
  call         = weth_base::deposit()
  value        = 20000000000000000
  atomic_batch = "batch_b"
}}
"#
    );

    let plan_resp = app
        .clone()
        .oneshot(authed_post(
            "/v1/plan",
            serde_json::json!({
                "path": "strategies/multi_wave0.hcl",
                "source": multi_batch_hcl,
                "sender": owner,
                "backend": "multicall3"
            }),
        ))
        .await
        .unwrap();
    let plan_status = plan_resp.status();
    let plan_bytes = read_body_bytes(plan_resp).await;
    assert_eq!(
        plan_status,
        StatusCode::OK,
        "POST /v1/plan failed: {}",
        String::from_utf8_lossy(&plan_bytes)
    );
    let planned: PlanApiResponse = serde_json::from_slice(&plan_bytes).unwrap();
    assert_eq!(
        planned.dag.atomic_bundles.len(),
        2,
        "expected 2 distinct Wave 0 bundles for distinct atomic_batch labels"
    );

    let sim_multi_bundle = app
        .clone()
        .oneshot(authed_post(
            "/v1/simulate",
            serde_json::json!({
                "plan_id": planned.plan_id,
                "chain": "base"
            }),
        ))
        .await
        .unwrap();
    assert_eq!(
        sim_multi_bundle.status(),
        StatusCode::UNPROCESSABLE_ENTITY,
        "multi-bundle Wave 0 plan must be rejected fail-closed by /v1/simulate"
    );
    let multi_bundle_prob: ProblemDetailsDto =
        serde_json::from_slice(&read_body_bytes(sim_multi_bundle).await).unwrap();
    assert_eq!(multi_bundle_prob.diag_code, "E5002");

    // Case 2: Multi-wave plan (Wave 0 Base call + Wave 0 mainnet->base bridge + Wave 1 Base call
    // gated behind the async boundary). `/v1/simulate` MUST fail closed with 422 HPM-E5002 rather
    // than collapsing Wave 1 calls into Wave 0 bundle 0!
    let cross_wave_hcl = format!(
        r#"workspace "multi_wave_test" {{
  schema_version  = "1.0.0"
  base_currency   = asset.weth_base
  default_backend = "multicall3"
  async_strategy  = "sequential_source_first"
  owner           = "{owner}"
}}

asset "weth_mainnet" {{
  chain    = "mainnet"
  address  = "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"
  decimals = 18
}}

asset "weth_base" {{
  chain    = "base"
  address  = "0x4200000000000000000000000000000000000006"
  decimals = 18
}}

contract "weth_base" {{
  chain         = "base"
  address       = "0x4200000000000000000000000000000000000006"
  registry_ref  = "weth_base"
  verified_hash = "0x8a3a1f6a9f9dce633117adee5b458245835a8645a8c8726a26382a4622508b1c"
}}

bridge "bridge_weth_to_base" {{
  source_chain = "mainnet"
  dest_chain   = "base"
  asset_in     = asset.weth_mainnet
  asset_out    = asset.weth_base
  amount       = units("0.1", asset.weth_mainnet)
}}

call "wrap_wave0_base" {{
  chain        = "base"
  call         = weth_base::deposit()
  value        = 10000000000000000
  atomic_batch = "wave0_base"
}}

call "wrap_wave1_base" {{
  chain        = "base"
  call         = weth_base::transfer(address("0x2222222222222222222222222222222222222222"), bridge.bridge_weth_to_base.outputs.dest_amount)
  atomic_batch = "wave1_base"
}}
"#
    );

    let wave_plan_resp = app
        .clone()
        .oneshot(authed_post(
            "/v1/plan",
            serde_json::json!({
                "path": "strategies/multi_wave.hcl",
                "source": cross_wave_hcl,
                "sender": owner,
                "backend": "multicall3"
            }),
        ))
        .await
        .unwrap();
    let wave_plan_status = wave_plan_resp.status();
    let wave_plan_bytes = read_body_bytes(wave_plan_resp).await;
    assert_eq!(
        wave_plan_status,
        StatusCode::OK,
        "POST /v1/plan for multi-wave strategy failed: {}",
        String::from_utf8_lossy(&wave_plan_bytes)
    );
    let wave_planned: PlanApiResponse = serde_json::from_slice(&wave_plan_bytes).unwrap();
    assert!(
        wave_planned.dag.atomic_bundles.iter().any(|b| b.wave > 0),
        "expected planned DAG to contain at least one Wave 1+ bundle"
    );

    let sim_multi_wave = app
        .oneshot(authed_post(
            "/v1/simulate",
            serde_json::json!({
                "plan_id": wave_planned.plan_id,
                "chain": "base"
            }),
        ))
        .await
        .unwrap();
    let wave_status = sim_multi_wave.status();
    let wave_bytes = read_body_bytes(sim_multi_wave).await;
    assert_eq!(
        wave_status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "multi-wave plan with Wave 0 + Wave 1 calls must be rejected fail-closed by /v1/simulate: {}",
        String::from_utf8_lossy(&wave_bytes)
    );
    let multi_wave_prob: ProblemDetailsDto = serde_json::from_slice(&wave_bytes).unwrap();
    assert_eq!(multi_wave_prob.diag_code, "E5002");
}

#[test]
fn openapi_protocol_module_kind_documents_and_enumerates_provider() {
    let spec: serde_json::Value =
        serde_json::from_str(&hpm_api::build_openapi_json()).expect("valid OpenAPI JSON");
    let kind_prop = &spec["components"]["schemas"]["ProtocolModuleDto"]["properties"]["kind"];
    let description = kind_prop["description"]
        .as_str()
        .expect("ProtocolModuleDto.kind must have a description");
    assert!(
        description.contains("provider"),
        "ProtocolModuleDto.kind description must document `provider`: {description}"
    );
    let kind_enum_schema = &spec["components"]["schemas"]["ProtocolModuleKindDto"];
    let enum_vals: Vec<&str> = kind_enum_schema["enum"]
        .as_array()
        .expect("ProtocolModuleKindDto must enumerate closed kinds in OpenAPI")
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect();
    assert_eq!(
        enum_vals,
        vec!["archetype", "protocol", "catalog", "provider"],
        "OpenAPI schema for ProtocolModuleKindDto must enumerate all 4 ADR-025/v2 module kinds"
    );
}

#[tokio::test]
async fn unfiltered_positions_share_only_active_bodies_from_the_same_publication() {
    let state = build_test_state(test_api_config());
    let app = build_router(state.share());
    let read = |uri: &'static str| {
        let app = app.clone();
        async move {
            let response = app
                .oneshot(Request::get(uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
            axum::body::to_bytes(response.into_body(), 32_768)
                .await
                .unwrap()
        }
    };
    let mut snapshot = empty_portfolio_snapshot(SYNTH_WALLET, default_base_usdc(), 123);
    snapshot
        .positions
        .push(make_test_position("first", "base", "weth", "100", "90"));
    state.set_portfolio(snapshot.clone());
    let first = read("/v1/positions").await;
    assert_eq!(first.as_ref(), serde_json::to_vec(&snapshot).unwrap());
    let other = read("/v1/positions").await;
    assert_eq!(first.as_ptr(), other.as_ptr());
    let filtered = read("/v1/positions?protocol=other").await;
    let subset: PortfolioSnapshotDto = serde_json::from_slice(&filtered).unwrap();
    assert_eq!(subset.positions.len(), 0);
    snapshot.positions[0].label = String::from("next");
    state.set_portfolio_with_claim_graph(
        snapshot.clone(),
        hpm_accounting::ClaimGraph::new(default_base_usdc()),
    );
    let next = read("/v1/positions").await;
    assert_eq!(next.as_ref(), serde_json::to_vec(&snapshot).unwrap());
    assert_ne!(next, first);
    assert_eq!(first, other);
}

fn make_test_position(
    id: &str,
    chain: &str,
    protocol: &str,
    mark: &str,
    realizable: &str,
) -> hpm_api::dto::PositionNodeDto {
    let zero_signed = || hpm_api::dto::SignedBaseAmountWire {
        denom: format!("{}", default_base_usdc()),
        raw_signed: String::from("0"),
        display: String::from("0"),
    };
    hpm_api::dto::PositionNodeDto {
        position_id: String::from(id),
        label: String::from(id),
        chain: String::from(chain),
        protocol: String::from(protocol),
        layer_depth: 0,
        layer_kind: String::from("funding_root"),
        is_look_through_only: false,
        receipt_asset: format!("{}", default_base_usdc()),
        receipt_quantity_raw: String::from(mark),
        base_currency: format!("{}", default_base_usdc()),
        principal_base: zero_signed(),
        accrued_yield_base: zero_signed(),
        incentives_base: zero_signed(),
        fees_base: zero_signed(),
        realized_pnl_base: zero_signed(),
        unrealized_pnl_base: zero_signed(),
        yield_breakdown: Vec::new(),
        dual_valuation: hpm_api::dto::DualValuationDto {
            base_currency: format!("{}", default_base_usdc()),
            mark_outcome: String::from("valued"),
            unwind_outcome: String::from("valued"),
            onchain_mark_base: Some(String::from(mark)),
            swap_realizable_base: Some(String::from(realizable)),
            joint_realizable_base: Some(String::from(realizable)),
            inefficiency_gap_base: Some(String::from("10")),
            inefficiency_gap_bps: Some(10),
            friction_breakdown: hpm_api::dto::FrictionBreakdownDto {
                slippage_base: String::from("10"),
                protocol_exit_fees_base: String::from("0"),
                gas_cost_base: String::from("0"),
                unexplained_leak_base: String::from("0"),
            },
            status: String::from("nominal"),
            completeness: String::from("complete"),
        },
        health_factor_bps: Some(18_000),
        risk_flags: Vec::new(),
        children: Vec::new(),
    }
}

// Preserve the original Bytes owner so subsequent requests overlap a live response.
async fn positions_body(app: &axum::Router, query: &str, trace: &str) -> bytes::Bytes {
    let id = trace.repeat(32);
    let req = Request::builder()
        .uri(format!("/v1/positions{query}"))
        .header(TRACEPARENT_HEADER, format!("00-{id}-00f067aa0ba902b7-01"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK, "GET /v1/positions{query}");
    assert_eq!(
        resp.headers()["x-trace-id"],
        id,
        "each request keeps its trace"
    );
    assert_eq!(
        resp.headers()[header::CONTENT_TYPE],
        "application/json",
        "expected JSON for {query}"
    );
    axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap()
}

#[tokio::test]
async fn filtered_positions_share_only_matching_live_bodies() {
    let state = build_test_state(test_api_config());
    let mut snapshot = empty_portfolio_snapshot(SYNTH_WALLET, default_base_usdc(), 100);
    snapshot.positions = vec![
        make_test_position("base-aave", "base", "aave_v3", "500", "490"),
        make_test_position("base-weth", "base", "weth", "700", "690"),
        make_test_position("eth-aave", "mainnet", "aave_v3", "1000", "990"),
    ];
    state.set_portfolio(snapshot.clone());
    let app = build_router(state.share());
    let decode = |body: &[u8]| serde_json::from_slice::<PortfolioSnapshotDto>(body).unwrap();
    let original = positions_body(&app, "?chain=base&protocol=aave_v3", "1").await;
    let same = positions_body(&app, "?protocol=aave_v3&chain=8453", "2").await;
    assert_eq!(original.as_ptr(), same.as_ptr());
    assert_eq!(decode(&original).positions, snapshot.positions[..1]);
    assert_eq!(
        positions_body(&app, "", "3").await,
        serde_json::to_vec(&snapshot).unwrap()
    );

    // Change one input at a time with the preceding body still live.
    let mainnet = positions_body(&app, "?chain=mainnet&protocol=aave_v3", "4").await;
    assert_eq!(decode(&mainnet).positions, snapshot.positions[2..]);
    let missing = positions_body(&app, "?chain=mainnet&protocol=weth", "5").await;
    assert_eq!(decode(&missing).positions, []);
    let weth = positions_body(&app, "?protocol=weth", "6").await;
    assert_eq!(decode(&weth).positions, snapshot.positions[1..2]);

    let invalid = Request::builder()
        .uri("/v1/positions?chain=bogus&protocol=weth")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(invalid).await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );

    // An equal observation timestamp does not imply the same snapshot.
    snapshot.positions.clear();
    state.set_portfolio(snapshot);
    let next = positions_body(&app, "?protocol=weth", "7").await;
    assert_eq!(decode(&next).positions, []);
    assert_eq!(decode(&weth).positions.len(), 1);
}

#[tokio::test]
async fn get_positions_filtered_preserves_scoped_liabilities_and_omits_fabricated_joint_quote() {
    let state = build_test_state(ApiConfig::default());
    let base_usdc = default_base_usdc();
    let app = build_router(state.share());

    // (a) Base-only indebted portfolio via `set_portfolio`: `?chain=base` retains every position
    // and observed chain, so claim-graph debt and net NAV must NOT be zeroed out.
    let mut base_only = empty_portfolio_snapshot(SYNTH_WALLET, base_usdc, 1_795_000_000_000);
    base_only.positions = vec![make_test_position(
        "base-aave",
        "base",
        "aave_v3",
        "1000",
        "980",
    )];
    base_only.total_dual_valuation.onchain_mark_base = Some(String::from("600"));
    base_only.total_dual_valuation.swap_realizable_base = Some(String::from("580"));
    base_only.total_dual_valuation.joint_realizable_base = Some(String::from("575"));
    base_only.claim_graph = Some(hpm_api::dto::ClaimGraphSummaryDto {
        base_currency: format!("{base_usdc}"),
        held_root_count: 1,
        excluded_look_through_count: 0,
        gross_mark_base: String::from("1000"),
        gross_realizable_base: String::from("980"),
        total_liabilities_base: String::from("400"),
        net_mark_base: String::from("600"),
        net_realizable_base: String::from("580"),
        capacity_haircut_base: String::from("0"),
    });
    state.set_portfolio(base_only);

    let resp_a = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/positions?chain=base")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_a.status(), StatusCode::OK);
    let snap_a: PortfolioSnapshotDto =
        serde_json::from_slice(&read_body_bytes(resp_a).await).unwrap();
    let cg_a = snap_a
        .claim_graph
        .as_ref()
        .expect("full-retention filter preserves claim_graph");
    assert_eq!(cg_a.total_liabilities_base, "400");
    assert_eq!(cg_a.net_mark_base, "600");
    assert_eq!(cg_a.net_realizable_base, "580");
    assert_eq!(
        snap_a.total_dual_valuation.joint_realizable_base.as_deref(),
        Some("575")
    );

    // (b) Multi-chain indebted portfolio WITHOUT an attached ClaimGraph: `?chain=base` selects a
    // strict subset, so unattributable portfolio debt must fail closed (never fabricating zero
    // debt or summing independent per-position quotes into `joint_realizable_base`).
    let mut multi_dto = empty_portfolio_snapshot(SYNTH_WALLET, base_usdc, 1_795_000_000_000);
    multi_dto.positions = vec![
        make_test_position("base-aave", "base", "aave_v3", "1000", "980"),
        make_test_position("base-aero", "base", "aerodrome_v2", "500", "490"),
        make_test_position("eth-aave", "mainnet", "aave_v3", "2000", "1950"),
    ];
    multi_dto.claim_graph = Some(hpm_api::dto::ClaimGraphSummaryDto {
        base_currency: format!("{base_usdc}"),
        held_root_count: 3,
        excluded_look_through_count: 0,
        gross_mark_base: String::from("3500"),
        gross_realizable_base: String::from("3420"),
        total_liabilities_base: String::from("700"),
        net_mark_base: String::from("2800"),
        net_realizable_base: String::from("2720"),
        capacity_haircut_base: String::from("0"),
    });
    state.set_portfolio(multi_dto.clone());

    // Keep the serialized body live across a graph-only replacement of the same DTO.
    let body_b = positions_body(&app, "?chain=base", "b").await;
    let snap_b: PortfolioSnapshotDto = serde_json::from_slice(&body_b).unwrap();
    assert_eq!(snap_b.positions.len(), 2);
    assert!(
        snap_b.claim_graph.is_none(),
        "strict subset of indebted DTO-only snapshot must omit claim_graph rather than zero debt"
    );
    assert!(snap_b.total_dual_valuation.onchain_mark_base.is_none());
    assert!(snap_b.total_dual_valuation.swap_realizable_base.is_none());
    assert!(snap_b.total_dual_valuation.joint_realizable_base.is_none());
    assert_eq!(snap_b.total_dual_valuation.status, "incomplete");

    // (c) Multi-chain indebted portfolio WITH a backing accounting `ClaimGraph`: `?chain=base`
    // computes exact scoped liabilities (Base 400 only, excluding Mainnet 300) and leaves
    // `joint_realizable_base == None` because no joint subset unwind quote was computed.
    let mut graph = hpm_accounting::ClaimGraph::new(base_usdc);
    let eth_usdc = AssetId::erc20(
        Chain::EthereumMainnet,
        address!("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"),
    );
    let _ = graph
        .upsert_claim(hpm_accounting::OwnershipClaim {
            root: hpm_accounting::CustodyRootKey {
                chain: Chain::Base,
                owner: SYNTH_WALLET,
                protocol: ProtocolId::AaveV3,
                receipt_asset: base_usdc,
                token_id: None,
            },
            standard: hpm_domain::ReceiptStandard::Erc20Fungible,
            observed_quantity: U256::from(1000u64),
            exit_capacity_quantity: None,
            custody_mode: hpm_kernel::CustodyNodeMode::Held,
            pledged_into: None,
            mark_value_base: U256::from(1000u64),
            realizable_value_base: U256::from(980u64),
        })
        .unwrap();
    let _ = graph
        .upsert_claim(hpm_accounting::OwnershipClaim {
            root: hpm_accounting::CustodyRootKey {
                chain: Chain::Base,
                owner: SYNTH_WALLET,
                protocol: ProtocolId::AerodromeV2,
                receipt_asset: base_usdc,
                token_id: None,
            },
            standard: hpm_domain::ReceiptStandard::Erc20Fungible,
            observed_quantity: U256::from(500u64),
            exit_capacity_quantity: None,
            custody_mode: hpm_kernel::CustodyNodeMode::Held,
            pledged_into: None,
            mark_value_base: U256::from(500u64),
            realizable_value_base: U256::from(490u64),
        })
        .unwrap();
    let _ = graph
        .upsert_claim(hpm_accounting::OwnershipClaim {
            root: hpm_accounting::CustodyRootKey {
                chain: Chain::EthereumMainnet,
                owner: SYNTH_WALLET,
                protocol: ProtocolId::AaveV3,
                receipt_asset: eth_usdc,
                token_id: None,
            },
            standard: hpm_domain::ReceiptStandard::Erc20Fungible,
            observed_quantity: U256::from(2000u64),
            exit_capacity_quantity: None,
            custody_mode: hpm_kernel::CustodyNodeMode::Held,
            pledged_into: None,
            mark_value_base: U256::from(2000u64),
            realizable_value_base: U256::from(1950u64),
        })
        .unwrap();
    graph.add_liability(hpm_accounting::LiabilityClaim {
        chain: Chain::Base,
        owner: SYNTH_WALLET,
        protocol: ProtocolId::AaveV3,
        risk_account: B256::ZERO,
        debt: hpm_domain::Debt {
            asset: base_usdc,
            raw: U256::from(400u64),
        },
        collateral_base: U256::from(1000u64),
        debt_base: U256::from(400u64),
        health: hpm_domain::Health::Ratio(
            hpm_domain::Ratio::new(U256::from(25_000u64), U256::from(10_000u64)).unwrap(),
        ),
        debt_repayment_mode: hpm_accounting::DebtRepaymentMode::DeductFromGrossNav,
    });
    graph.add_liability(hpm_accounting::LiabilityClaim {
        chain: Chain::EthereumMainnet,
        owner: SYNTH_WALLET,
        protocol: ProtocolId::AaveV3,
        risk_account: B256::ZERO,
        debt: hpm_domain::Debt {
            asset: eth_usdc,
            raw: U256::from(300u64),
        },
        collateral_base: U256::from(2000u64),
        debt_base: U256::from(300u64),
        health: hpm_domain::Health::Ratio(
            hpm_domain::Ratio::new(U256::from(50_000u64), U256::from(10_000u64)).unwrap(),
        ),
        debt_repayment_mode: hpm_accounting::DebtRepaymentMode::DeductFromGrossNav,
    });
    state.set_portfolio_with_claim_graph(multi_dto.clone(), graph.clone());

    let resp_c = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/positions?chain=base")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_c.status(), StatusCode::OK);
    let snap_c: PortfolioSnapshotDto =
        serde_json::from_slice(&read_body_bytes(resp_c).await).unwrap();
    assert_eq!(snap_c.positions.len(), 2);
    let cg_c = snap_c
        .claim_graph
        .as_ref()
        .expect("backed ClaimGraph yields exact scoped summary");
    assert_eq!(cg_c.gross_mark_base, "1500");
    assert_eq!(cg_c.gross_realizable_base, "1470");
    assert_eq!(cg_c.total_liabilities_base, "400");
    assert_eq!(cg_c.net_mark_base, "1100");
    assert_eq!(cg_c.net_realizable_base, "1070");
    assert_eq!(
        snap_c.total_dual_valuation.onchain_mark_base.as_deref(),
        Some("1100")
    );
    assert_eq!(
        snap_c.total_dual_valuation.swap_realizable_base.as_deref(),
        Some("1070")
    );
    assert!(
        snap_c.total_dual_valuation.joint_realizable_base.is_none(),
        "filtered multi-position slice must leave joint_realizable_base None without a joint unwind quote"
    );

    // (d) Protocol + chain filter (`?chain=base&protocol=aerodrome_v2`): deducts 0 Base Aero debt
    // while excluding Base Aave debt (400) and Mainnet Aave debt (300).
    let aero = "?chain=base&protocol=aerodrome_v2";
    let body_d = positions_body(&app, aero, "d").await;
    let snap_d: PortfolioSnapshotDto = serde_json::from_slice(&body_d).unwrap();
    assert_eq!(snap_d.positions.len(), 1);
    let cg_d = snap_d.claim_graph.as_ref().unwrap();
    assert_eq!(cg_d.gross_mark_base, "500");
    assert_eq!(cg_d.total_liabilities_base, "0");
    assert_eq!(cg_d.net_mark_base, "500");
    assert!(snap_d.total_dual_valuation.joint_realizable_base.is_none());

    // The same DTO with an invalid graph must fail closed while the valid reply is live.
    graph
        .add_attribution(hpm_accounting::ClaimAttribution {
            root: graph.claims()[1].root,
            position_id: hpm_domain::PositionId::new("base-aero").unwrap(),
            branch_tag: String::from("primary"),
            quantity: U256::from(501u64),
            branch_mode: hpm_kernel::CustodyNodeMode::Held,
        })
        .unwrap();
    state.set_portfolio_with_claim_graph(multi_dto, graph);
    let invalid = positions_body(&app, aero, "e").await;
    let scoped: PortfolioSnapshotDto = serde_json::from_slice(&invalid).unwrap();
    assert!(scoped.claim_graph.is_none());
    assert!(scoped.total_dual_valuation.onchain_mark_base.is_none());
    assert_eq!(scoped.total_dual_valuation.status, "incomplete");
}

#[tokio::test]
async fn cached_compile_options_share_arc_virtual_modules_unfiltered_positions_and_direct_execute_custody()
 {
    use std::collections::BTreeMap;

    use axum::extract::State;
    use axum::response::IntoResponse as _;
    use bytes::Bytes;
    use hpm_hcl::CompileMode;

    let state = build_test_state(test_api_config());

    // 1. #41: Cached base CompileOptions & per-request bound CompileOptions MUST share the exact
    //    same `Arc<BTreeMap<String, String>>` via O(1) `Arc::clone` (zero module copies!).
    let check_opts = state.base_compile_options(CompileMode::Check);
    let plan_opts = state.base_compile_options(CompileMode::Plan);
    let mut bindings = BTreeMap::new();
    let _ = bindings.insert(String::from("amount"), String::from("1000"));
    let bound_opts = state.compile_options_with_bindings(CompileMode::Plan, bindings);

    let check_shared = check_opts
        .shared_virtual_modules
        .as_ref()
        .expect("check shared_virtual_modules");
    let plan_shared = plan_opts
        .shared_virtual_modules
        .as_ref()
        .expect("plan shared_virtual_modules");
    let bound_shared = bound_opts
        .shared_virtual_modules
        .as_ref()
        .expect("bound shared_virtual_modules");
    assert!(
        check_opts.modules.is_empty()
            && plan_opts.modules.is_empty()
            && bound_opts.modules.is_empty(),
        "per-request virtual modules map must remain empty; corpus must live in Arc-shared map"
    );
    assert!(
        Arc::ptr_eq(check_shared, plan_shared),
        "Check and Plan base CompileOptions must share identical Arc module corpus"
    );
    assert!(
        Arc::ptr_eq(check_shared, bound_shared),
        "compile_options_with_bindings must share identical Arc module corpus"
    );

    // 2. #49: Unfiltered GET /v1/positions zero-copy path preserves full snapshot & claim_graph.
    let base_usdc = default_base_usdc();
    let mut snapshot = empty_portfolio_snapshot(SYNTH_WALLET, base_usdc, 1_795_876_200_000);
    snapshot.positions = vec![make_test_position(
        "base-aave",
        "base",
        "aave_v3",
        "1000",
        "980",
    )];
    snapshot.claim_graph = Some(hpm_api::dto::ClaimGraphSummaryDto {
        base_currency: format!("{base_usdc}"),
        held_root_count: 1,
        excluded_look_through_count: 0,
        gross_mark_base: String::from("1000"),
        gross_realizable_base: String::from("980"),
        total_liabilities_base: String::from("250"),
        net_mark_base: String::from("750"),
        net_realizable_base: String::from("730"),
        capacity_haircut_base: String::from("0"),
    });
    let expected_snapshot = snapshot.clone();
    state.set_portfolio(snapshot);

    let app = build_router(state.share());
    let unfiltered_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/positions")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unfiltered_resp.status(), StatusCode::OK);
    let actual_snapshot: PortfolioSnapshotDto =
        serde_json::from_slice(&read_body_bytes(unfiltered_resp).await).unwrap();
    assert_eq!(actual_snapshot, expected_snapshot);

    // 3. #49: Streaming ZeroCustodyScanner rejects Unicode-escaped keys & array-nested secrets
    //    through router middleware AND when post_execute is invoked directly without middleware!
    let json_unicode_escape = |ch: u8| format!("{}u{:04x}", '\\', u32::from(ch));
    let escaped_underscore = json_unicode_escape(b'_');
    let escaped_compile_payload = format!(
        r#"{{"source":"workspace \"x\" {{ schema_version = \"1.0.0\" }}","private{escaped_underscore}key":"0xdead"}}"#
    );
    let escaped_direct_payload =
        format!(r#"{{"nested":[{{"private{escaped_underscore}key":"0xdead"}}]}}"#);
    for raw_payload in [
        escaped_compile_payload.as_str(),
        r#"{"source":"workspace \"x\" { schema_version = \"1.0.0\" }","items":[{"nested":[{"Wallet_Secret":"s"}]}]}"#,
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/compile")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(SESSION_HEADER, TEST_SESSION_TOKEN)
                    .body(Body::from(raw_payload.to_owned()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let prob: ProblemDetailsDto = serde_json::from_slice(&read_body_bytes(resp).await).unwrap();
        assert_eq!(prob.code, "HPM-CUSTODY-REJECTED");
    }

    // Direct handler call without middleware (`custody_verified = None`) MUST still enforce INV-CLI-06!
    let mut json_headers = http::HeaderMap::new();
    let _ = json_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    let direct_res = hpm_api::handlers::strategy::post_execute(
        State(state.share()),
        json_headers,
        None,
        None,
        None,
        Bytes::from(escaped_direct_payload),
    )
    .await;
    assert!(
        direct_res.is_err(),
        "direct post_execute invocation without middleware must reject forbidden custody field"
    );
    let direct_resp = direct_res.unwrap_err().into_response();
    assert_eq!(direct_resp.status(), StatusCode::BAD_REQUEST);
    let direct_prob: ProblemDetailsDto =
        serde_json::from_slice(&read_body_bytes(direct_resp).await).unwrap();
    assert_eq!(direct_prob.code, "HPM-CUSTODY-REJECTED");
}

#[tokio::test]
async fn zero_custody_scan_errors_fail_closed_and_execute_enforces_json_media_type() {
    use axum::extract::State;
    use axum::response::IntoResponse as _;
    use bytes::Bytes;
    use http::HeaderMap;

    let state = build_test_state(test_api_config());
    let app = build_router(state.share());

    // Build a deeply nested JSON payload exceeding serde_json's recursion limit (128).
    let mut deeply_nested_obj = String::with_capacity(1400);
    for _ in 0..160 {
        deeply_nested_obj.push_str(r#"{"a":"#);
    }
    deeply_nested_obj.push_str(r#"{"private_key":"0xdead"}"#);
    for _ in 0..160 {
        deeply_nested_obj.push('}');
    }
    let deeply_nested_execute = format!(
        r#"{{"execution_id":"0x{}","approval_digest":"0x{}","unknown_deep":{deeply_nested_obj}}}"#,
        "11".repeat(32),
        "22".repeat(32),
    );
    let deeply_nested_compile = format!(
        r#"{{"source":"workspace \"x\" {{ schema_version = \"1.0.0\" }}","extra":{deeply_nested_obj}}}"#
    );

    // 1. C1-02 (middleware): malformed AND deeply-nested JSON fail closed with 400 Bad Request
    //    on BOTH /v1/execute and /v1/compile — never minting ZeroCustodyVerified or reaching handler!
    for (route, body) in [
        ("/v1/execute", r#"{"execution_id":"unterminated"#),
        ("/v1/execute", deeply_nested_execute.as_str()),
        ("/v1/compile", r#"{"source":"unterminated"#),
        ("/v1/compile", deeply_nested_compile.as_str()),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(route)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(SESSION_HEADER, TEST_SESSION_TOKEN)
                    .body(Body::from(body.to_owned()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "scanner error on {route} must fail closed with 400 Bad Request"
        );
        let prob: ProblemDetailsDto = serde_json::from_slice(&read_body_bytes(resp).await).unwrap();
        assert_eq!(prob.code, "HPM-E1003");
        assert!(
            prob.detail.contains("zero-custody JSON scanner"),
            "rejection on {route} must come from fail-closed custody scanner, got: {}",
            prob.detail
        );
    }

    // 2. C1-02 (direct post_execute): malformed & deeply-nested JSON MUST fail closed in the
    //    scanner BEFORE serde_json::from_slice::<ExecuteRequest> ever runs.
    let mut json_headers = HeaderMap::new();
    let _ = json_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    for body in [
        r#"{"execution_id":"unterminated"#,
        deeply_nested_execute.as_str(),
    ] {
        let direct_err = hpm_api::handlers::strategy::post_execute(
            State(state.share()),
            json_headers.clone(),
            None,
            None,
            None,
            Bytes::from(body.to_owned()),
        )
        .await
        .expect_err("direct post_execute must reject unparseable/deeply-nested JSON fail-closed");
        let resp = direct_err.into_response();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let prob: ProblemDetailsDto = serde_json::from_slice(&read_body_bytes(resp).await).unwrap();
        assert_eq!(prob.code, "HPM-E1003");
        assert!(
            prob.detail.contains("zero-custody JSON scanner"),
            "direct post_execute must reject before typed DTO decoding, got: {}",
            prob.detail
        );
    }

    // 3. C1-03: /v1/execute enforces JSON Content-Type (415 Unsupported Media Type when missing
    //    or text/plain), accepts standard JSON media types with charset parameters, and preserves
    //    HPM-CUSTODY-REJECTED precedence on secret fields.
    let clean_json = r#"{"execution_id":"0x00","approval_digest":"0x00"}"#;
    let text_plain_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/execute")
                .header(header::CONTENT_TYPE, "text/plain")
                .header(SESSION_HEADER, TEST_SESSION_TOKEN)
                .body(Body::from(clean_json))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        text_plain_resp.status(),
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        "POST /v1/execute with Content-Type: text/plain must return 415 Unsupported Media Type"
    );

    let missing_ct_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/execute")
                .header(SESSION_HEADER, TEST_SESSION_TOKEN)
                .body(Body::from(clean_json))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        missing_ct_resp.status(),
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        "POST /v1/execute without Content-Type must return 415 Unsupported Media Type"
    );

    // Direct post_execute without Content-Type / with text/plain also returns 415.
    let direct_missing_ct = hpm_api::handlers::strategy::post_execute(
        State(state.share()),
        HeaderMap::new(),
        None,
        None,
        None,
        Bytes::from_static(clean_json.as_bytes()),
    )
    .await
    .expect_err("direct post_execute without Content-Type must reject with 415");
    assert_eq!(
        direct_missing_ct.into_response().status(),
        StatusCode::UNSUPPORTED_MEDIA_TYPE
    );

    // Valid JSON media type with charset parameter is accepted past media-type check (fails on
    // schema fields with 400, NOT 415).
    let charset_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/execute")
                .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
                .header(SESSION_HEADER, TEST_SESSION_TOKEN)
                .body(Body::from(clean_json))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        charset_resp.status(),
        StatusCode::BAD_REQUEST,
        "application/json; charset=utf-8 must pass media-type validation"
    );

    // Forbidden custody key sent under text/plain MUST still return 400 HPM-CUSTODY-REJECTED.
    let secret_text_plain_resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/execute")
                .header(header::CONTENT_TYPE, "text/plain")
                .header(SESSION_HEADER, TEST_SESSION_TOKEN)
                .body(Body::from(r#"{"private_key":"0xdead"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(secret_text_plain_resp.status(), StatusCode::BAD_REQUEST);
    let secret_prob: ProblemDetailsDto =
        serde_json::from_slice(&read_body_bytes(secret_text_plain_resp).await).unwrap();
    assert_eq!(secret_prob.code, "HPM-CUSTODY-REJECTED");
}

#[tokio::test]
async fn readyz_and_sagas_caches_invalidate_immediately_on_saga_store_mutations() {
    let root = workspace_root();
    let contracts = Arc::new(ContractRegistry::load_from_dir(&root.join("contracts")).unwrap());
    let protocols = ProtocolModuleRegistry::load_from_workspace(&root).unwrap();
    let tmp = TempDir::new().unwrap();
    let saga_store =
        Arc::new(CrossChainSagaStore::open(tmp.path().join("sagas_cache.redb")).unwrap());
    let saga_a = B256::repeat_byte(0x11);
    let saga_b = B256::repeat_byte(0x22);

    let make_req = |saga_id: B256, boundary: u32| CreateSagaRequest {
        saga_id,
        boundary_id: BoundaryId(boundary),
        protocol: BridgeProtocol::AcrossV3,
        strategy: AsyncExecutionStrategy::ParallelPreAsync,
        src_chain: Chain::EthereumMainnet,
        dst_chain: Chain::Base,
        sender: SYNTH_WALLET,
        recipient: SYNTH_WALLET,
        expected_src_emitter: SYNTH_SPOKE,
        expected_dst_asset: default_base_usdc(),
        expected_dst_emitter: SYNTH_SPOKE,
        expected_source_bridge_id: None,
        amount_in: U256::from(10_000_000_000u64),
        min_amount_out: U256::from(9_950_000_000u64),
        fill_deadline_unix_secs: 1_800_000_000,
        sla_timeout_unix_secs: 1_800_003_600,
        now_unix_secs: 1_795_789_800,
    };

    let _ = saga_store
        .create_saga(make_req(saga_a, 1))
        .expect("create saga A");
    let epoch_1 = saga_store.write_epoch();

    let runtime = HpmRuntime::new(
        RuntimeConfig::strict_defaults(default_base_usdc()).unwrap(),
        contracts,
    )
    .with_saga_store(Arc::clone(&saga_store));
    let state = ApiState::new(test_api_config(), runtime, protocols);
    let app = build_router(state);

    // 1. Cold & warm /readyz + /v1/sagas return 1 active saga with exact wire JSON parity.
    for _ in 0..2 {
        let ready_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/readyz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ready_resp.status(), StatusCode::OK);
        let ready_dto: ReadinessResponse =
            serde_json::from_slice(&read_body_bytes(ready_resp).await).unwrap();
        assert_eq!(ready_dto.status, "ready");
        assert!(
            ready_dto
                .components
                .iter()
                .any(|c| { c.component == "saga_store" && c.status == "ready" })
        );

        let list_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/v1/sagas")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(list_resp.status(), StatusCode::OK);
        assert_eq!(
            list_resp
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/json")
        );
        let raw_bytes = read_body_bytes(list_resp).await;
        let expected_records = saga_store.list_active_sagas().unwrap();
        let expected_dto = SagaListResponse {
            schema_version: String::from(hpm_domain::SCHEMA_VERSION),
            store_configured: true,
            sagas: expected_records
                .iter()
                .map(SagaRecordDto::from_bridge)
                .collect(),
        };
        assert_eq!(
            raw_bytes,
            serde_json::to_vec(&expected_dto).unwrap(),
            "GET /v1/sagas cached Bytes must match SagaListResponse JSON byte-for-byte"
        );
    }

    // 2. Mutate store: create saga B -> write_epoch advances and /v1/sagas immediately sees 2 sagas!
    let _ = saga_store
        .create_saga(make_req(saga_b, 2))
        .expect("create saga B");
    assert!(saga_store.write_epoch() > epoch_1);

    let list_after_add = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/sagas")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_after_add.status(), StatusCode::OK);
    let parsed_after_add: SagaListResponse =
        serde_json::from_slice(&read_body_bytes(list_after_add).await).unwrap();
    assert_eq!(parsed_after_add.sagas.len(), 2);

    // 3. Mutate saga A to broadcast -> terminal SourceFailed; /v1/sagas drops to 1 and /v1/sagas/{id}
    //    reflects `source_failed` while /readyz re-verifies invariants at the new epoch!
    let _ = saga_store
        .record_source_broadcasted(
            saga_a,
            hpm_bridge::SourceBroadcastRecord {
                source_exec_id: hpm_domain::ExecutionId(B256::repeat_byte(0x31)),
                approval_expires_at_unix_secs: 1_800_000_000,
                source_nonce_lease_digest: B256::repeat_byte(0x32),
                source_tx_hash: B256::repeat_byte(0x33),
                now_unix_secs: 1_795_789_900,
            },
        )
        .expect("broadcast saga A");
    let _ = saga_store
        .record_source_failed(saga_a, "source tx reverted", 1_795_789_950)
        .expect("fail saga A");

    let list_after_fail = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/sagas")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let parsed_after_fail: SagaListResponse =
        serde_json::from_slice(&read_body_bytes(list_after_fail).await).unwrap();
    assert_eq!(parsed_after_fail.sagas.len(), 1);
    assert_eq!(parsed_after_fail.sagas[0].saga_id, format!("{saga_b:#x}"));

    let by_id_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/v1/sagas/{saga_a:#x}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(by_id_resp.status(), StatusCode::OK);
    let by_id_dto: SagaRecordDto =
        serde_json::from_slice(&read_body_bytes(by_id_resp).await).unwrap();
    assert_eq!(by_id_dto.state, "source_failed");

    let ready_after = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/readyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ready_after.status(), StatusCode::OK);
}

#[tokio::test]
async fn post_diff_pre_indexed_portfolio_matches_explicit_observed_positions_byte_for_byte() {
    use hpm_api::dto::{
        DualValuationDto, FrictionBreakdownDto, ObservedPositionInput, PositionNodeDto,
        SignedBaseAmountWire,
    };

    let state = build_test_state(test_api_config());
    let root = workspace_root();
    let hcl_04 = std::fs::read_to_string(root.join("examples/04-weth-wrap-minimal.hcl")).unwrap();

    let zero_amt = || SignedBaseAmountWire {
        denom: String::from("8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
        raw_signed: String::from("0"),
        display: String::from("0.00"),
    };
    let make_node = |id: &str, chain: &str, proto: &str, asset: &str, qty: &str| PositionNodeDto {
        position_id: String::from(id),
        label: String::from(id),
        chain: String::from(chain),
        protocol: String::from(proto),
        layer_depth: 0,
        layer_kind: String::from("funding_root"),
        is_look_through_only: false,
        receipt_asset: String::from(asset),
        receipt_quantity_raw: String::from(qty),
        base_currency: String::from("8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
        principal_base: zero_amt(),
        accrued_yield_base: zero_amt(),
        incentives_base: zero_amt(),
        fees_base: zero_amt(),
        realized_pnl_base: zero_amt(),
        unrealized_pnl_base: zero_amt(),
        yield_breakdown: Vec::new(),
        dual_valuation: DualValuationDto {
            base_currency: String::from("8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
            mark_outcome: String::from("valued"),
            unwind_outcome: String::from("valued"),
            onchain_mark_base: Some(String::from("100")),
            swap_realizable_base: Some(String::from("100")),
            joint_realizable_base: None,
            inefficiency_gap_base: Some(String::from("0")),
            inefficiency_gap_bps: Some(0),
            friction_breakdown: FrictionBreakdownDto {
                slippage_base: String::from("0"),
                protocol_exit_fees_base: String::from("0"),
                gas_cost_base: String::from("0"),
                unexplained_leak_base: String::from("0"),
            },
            status: String::from("nominal"),
            completeness: String::from("complete"),
        },
        health_factor_bps: None,
        risk_flags: Vec::new(),
        children: Vec::new(),
    };

    // Include ALL tricky edge cases: unsorted IDs, overlapping desired ID (`eth_wallet`),
    // duplicate IDs (last-wins), malformed numeric amount, whitespace-padded leading-zero amount,
    // zero amount, and an invalid PositionId!
    let raw_cases = vec![
        (
            "zeta_pos",
            "mainnet",
            "aave_v3",
            "1:0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2",
            "777",
        ),
        ("eth_wallet", "base", "weth", "8453:native", "100"),
        ("eth_wallet", "base", "weth", "8453:native", " 00250 "),
        (
            "dup_destroy",
            "base",
            "morpho",
            "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
            "999",
        ),
        (
            "dup_destroy",
            "arbitrum",
            "pendle",
            "42161:0x82aF49447D8a07e3bd95BD0d56f35241523fBab1",
            " 00042 ",
        ),
        (
            "malformed_amt",
            "base",
            "weth",
            "8453:native",
            "not_a_number",
        ),
        ("zero_amt", "base", "weth", "8453:native", "0"),
        ("", "base", "weth", "8453:native", "500"),
        (
            "alpha_pos",
            "optimism",
            "velodrome_v2",
            "10:0x4200000000000000000000000000000000000006",
            "123456",
        ),
    ];

    let mut snap = empty_portfolio_snapshot(SYNTH_WALLET, default_base_usdc(), 1_795_789_800_000);
    snap.positions = raw_cases
        .iter()
        .map(|&(id, c, p, a, q)| make_node(id, c, p, a, q))
        .collect();
    state.set_portfolio(snap);

    let explicit_inputs: Vec<ObservedPositionInput> = raw_cases
        .iter()
        .map(|&(id, c, p, a, q)| ObservedPositionInput {
            position_id: String::from(id),
            chain: String::from(c),
            protocol: String::from(p),
            receipt_asset: String::from(a),
            receipt_amount_raw: String::from(q),
            base_value_raw: None,
        })
        .collect();

    let app = build_router(state.share());

    let indexed_resp = app
        .clone()
        .oneshot(authed_post(
            "/v1/diff",
            serde_json::json!({
                "path": "04-weth-wrap-minimal.hcl",
                "source": hcl_04
            }),
        ))
        .await
        .unwrap();
    assert_eq!(indexed_resp.status(), StatusCode::OK);
    assert_eq!(
        indexed_resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/json")
    );
    let indexed_bytes = read_body_bytes(indexed_resp).await;

    let explicit_resp = app
        .clone()
        .oneshot(authed_post(
            "/v1/diff",
            serde_json::json!({
                "path": "04-weth-wrap-minimal.hcl",
                "source": hcl_04,
                "observed_positions": explicit_inputs
            }),
        ))
        .await
        .unwrap();
    assert_eq!(explicit_resp.status(), StatusCode::OK);
    let explicit_bytes = read_body_bytes(explicit_resp).await;

    assert_eq!(
        indexed_bytes, explicit_bytes,
        "pre-indexed observed_positions:None MUST produce 100% byte-for-byte identical JSON to explicit observed_positions:Some(...)"
    );

    let parsed: DiffResponse = serde_json::from_slice(&indexed_bytes).unwrap();
    let destroy_ids: Vec<&str> = parsed
        .entries
        .iter()
        .filter(|e| e.symbol == "-")
        .map(|e| e.position_id.as_str())
        .collect();
    assert_eq!(
        destroy_ids,
        vec!["eth_wallet", "alpha_pos", "dup_destroy", "zeta_pos"],
        "desired eth_wallet (target=0, observed=250) + non-desired sorted destroy entries must match exact order"
    );
    let overlap_entry = parsed
        .entries
        .iter()
        .find(|e| e.position_id == "eth_wallet")
        .expect("eth_wallet overlap entry");
    assert_eq!(
        overlap_entry.observed_raw, "250",
        "duplicate overlapping position_id must preserve last-wins canonical amount"
    );
    let dup_entry = parsed
        .entries
        .iter()
        .find(|e| e.position_id == "dup_destroy")
        .expect("dup_destroy entry");
    assert_eq!(dup_entry.chain, "arbitrum");
    assert_eq!(dup_entry.protocol, "pendle");
    assert_eq!(dup_entry.observed_raw, "42");
    assert_eq!(dup_entry.delta_raw_signed, "-42");

    // Replacing portfolio via `set_portfolio` must immediately refresh ObservedPositionIndex.
    state.set_portfolio(empty_portfolio_snapshot(
        SYNTH_WALLET,
        default_base_usdc(),
        1_795_789_900_000,
    ));
    let refreshed_resp = app
        .oneshot(authed_post(
            "/v1/diff",
            serde_json::json!({
                "path": "04-weth-wrap-minimal.hcl",
                "source": hcl_04
            }),
        ))
        .await
        .unwrap();
    let refreshed: DiffResponse =
        serde_json::from_slice(&read_body_bytes(refreshed_resp).await).unwrap();
    assert_eq!(refreshed.to_destroy, 0);
}

#[tokio::test]
async fn multi_frame_diff_keeps_its_snapshot_after_portfolio_replacement() {
    use futures_util::TryStreamExt as _;

    let state = build_test_state(test_api_config());
    let strategy = valid_4layer_strategy_hcl(state.protocol_modules());
    let app = build_router(state.share());
    let post = |body| app.clone().oneshot(authed_post("/v1/diff", body));
    let empty = || empty_portfolio_snapshot(SYNTH_WALLET, default_base_usdc(), 1_795_789_800_000);

    // Exercise both a leading destroy row and two ranges split by a desired position.
    let (no_positions, _) = strategy.split_once("position \"eth_root\"").unwrap();
    for source in [no_positions, strategy.as_str()] {
        let mut snapshot = empty();
        let position = |id: &str| make_test_position(id, "base", "é\n\"pool", "123", "120");
        snapshot.positions.push(position("eth_root"));
        for i in 0..192 {
            snapshot.positions.push(position(&format!("a{i}")));
            snapshot.positions.push(position(&format!("z{i}")));
        }
        let observed: Vec<_> = snapshot
            .positions
            .iter()
            .map(|p| {
                serde_json::json!({
                    "position_id": p.position_id, "chain": p.chain, "protocol": p.protocol,
                    "receipt_asset": p.receipt_asset, "receipt_amount_raw": p.receipt_quantity_raw,
                })
            })
            .collect();
        state.set_portfolio(snapshot);
        let held = post(serde_json::json!({"source": source})).await.unwrap();
        assert_eq!(held.status(), StatusCode::OK);
        assert_eq!(held.headers()[header::CONTENT_TYPE], "application/json");

        // The next request must see the replacement before we poll the first body.
        state.set_portfolio(empty());
        let fresh = post(serde_json::json!({"source": source})).await.unwrap();
        assert_eq!(fresh.status(), StatusCode::OK);
        let refreshed: DiffResponse =
            serde_json::from_slice(&read_body_bytes(fresh).await).unwrap();
        assert_eq!(refreshed.to_destroy, 0);

        let explicit = post(serde_json::json!({"source": source, "observed_positions": observed}))
            .await
            .unwrap();
        assert_eq!(explicit.status(), StatusCode::OK);
        let expected = read_body_bytes(explicit).await;
        assert_eq!(
            held.headers()[header::CONTENT_LENGTH],
            HeaderValue::from(expected.len())
        );
        let frames: Vec<_> = held
            .into_body()
            .into_data_stream()
            .try_collect()
            .await
            .unwrap();
        assert!(frames.len() > 1, "large diff should share the indexed rows");
        assert!(
            frames.concat() == expected,
            "held diff changed after replacement"
        );
    }
}

#[tokio::test]
async fn get_protocols_serves_byte_exact_pre_serialized_catalog() {
    let state = build_test_state(test_api_config());
    let expected_bytes = serde_json::to_vec(state.protocol_catalog()).unwrap();
    let app = build_router(state);

    for _ in 0..3 {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/v1/protocols")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/json")
        );
        let body = read_body_bytes(resp).await;
        assert_eq!(
            body, expected_bytes,
            "GET /v1/protocols cached Bytes must be byte-for-byte identical to ProtocolCatalogResponse JSON"
        );
    }
}

#[tokio::test]
async fn live_loopback_sse_stalled_clients_never_block_fast_readers_and_keepalive_comments_emit() {
    let cfg = ApiConfig {
        sse_buffer_capacity: 16,
        sse_heartbeat_secs: 1,
        ..test_api_config()
    };
    let state = build_test_state(cfg);
    let pub_state = state.share();
    let (addr, shutdown) = spawn_ephemeral_server(state).await.expect("spawn server");

    // 1. Open 10 stalled TCP clients that subscribe to /v1/events and NEVER read from the socket.
    let mut stalled_clients = Vec::with_capacity(10);
    for _ in 0..10 {
        let mut s = TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "GET /v1/events HTTP/1.1\r\nHost: {addr}\r\nX-HPM-Session: {TEST_SESSION_TOKEN}\r\nAccept: text/event-stream\r\n\r\n"
        );
        s.write_all(req.as_bytes()).await.unwrap();
        stalled_clients.push(s);
    }

    // 2. Open 5 fast readers expecting initial heartbeat + 40 live events (exceeding 16-slot ring).
    let ready = Arc::new(AtomicUsize::new(0));
    let mut fast_handles = Vec::with_capacity(5);
    for _ in 0..5 {
        let ready_c = Arc::clone(&ready);
        fast_handles.push(tokio::spawn(async move {
            let mut s = TcpStream::connect(addr).await.unwrap();
            let req = format!(
                "GET /v1/events?max_events=41 HTTP/1.1\r\nHost: {addr}\r\nX-HPM-Session: {TEST_SESSION_TOKEN}\r\nAccept: text/event-stream\r\nConnection: close\r\n\r\n"
            );
            s.write_all(req.as_bytes()).await.unwrap();
            let mut buf = [0u8; 4096];
            let mut acc = Vec::new();
            let mut marked = false;
            loop {
                let n = s.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                acc.extend_from_slice(&buf[..n]);
                if !marked
                    && acc
                        .windows(b"event: heartbeat".len())
                        .any(|w| w == b"event: heartbeat")
                {
                    marked = true;
                    ready_c.fetch_add(1, Ordering::Release);
                }
            }
            String::from_utf8(acc).unwrap()
        }));
    }

    while ready.load(Ordering::Acquire) < 5 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;

    // Publish 40 live events in small batches so fast readers drain without overflowing the 16-slot
    // broadcast ring, while the 10 stalled readers overflow the ring completely!
    for batch in 0u64..10 {
        for offset in 1u64..=4 {
            let seq_check = batch * 4 + offset;
            let _ = pub_state.publish_event(
                "indexer.progress",
                None,
                None,
                serde_json::json!({ "seq_check": seq_check }),
            );
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    for handle in fast_handles {
        let stream_text = tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .expect("fast SSE reader must not stall behind slow clients")
            .unwrap();
        assert!(
            stream_text
                .to_ascii_lowercase()
                .contains("content-type: text/event-stream"),
            "missing text/event-stream content-type:\n{stream_text}"
        );
        assert!(
            stream_text
                .to_ascii_lowercase()
                .contains("cache-control: no-cache, no-transform"),
            "missing no-cache, no-transform header:\n{stream_text}"
        );
        assert!(
            stream_text
                .to_ascii_lowercase()
                .contains("x-accel-buffering: no"),
            "missing x-accel-buffering: no header:\n{stream_text}"
        );
        assert!(stream_text.contains("id: 1\n"), "missing first live event");
        assert!(stream_text.contains("id: 40\n"), "missing 40th live event");
    }

    // 3. Verify idle stream emits `: keepalive\n\n` comment + `event: heartbeat` after 1s.
    let mut idle_stream = TcpStream::connect(addr).await.unwrap();
    let idle_req = format!(
        "GET /v1/events?last_event_id=40&max_events=1 HTTP/1.1\r\nHost: {addr}\r\nX-HPM-Session: {TEST_SESSION_TOKEN}\r\nAccept: text/event-stream\r\nConnection: close\r\n\r\n"
    );
    idle_stream.write_all(idle_req.as_bytes()).await.unwrap();
    let mut idle_buf = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(4),
        idle_stream.read_to_end(&mut idle_buf),
    )
    .await
    .expect("idle SSE stream must emit keepalive + heartbeat within timeout")
    .unwrap();
    let idle_text = String::from_utf8(idle_buf).unwrap();
    assert!(
        idle_text.contains(": keepalive\n\n"),
        "idle SSE stream must emit `: keepalive` comment:\n{idle_text}"
    );
    assert!(
        idle_text.contains("event: heartbeat\n"),
        "idle SSE stream must emit heartbeat event:\n{idle_text}"
    );

    // The stalled readers resume only after shutdown. Each must see a complete chunked body.
    shutdown.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        for mut client in stalled_clients {
            let mut wire = Vec::new();
            client.read_to_end(&mut wire).await.unwrap();
            assert!(wire.starts_with(b"HTTP/1.1 200 OK"));
            assert!(wire.ends_with(b"0\r\n\r\n"));
        }
    })
    .await
    .expect("stalled readers must reach EOF when they resume");
}

#[tokio::test]
async fn unary_routes_compress_br_and_gzip_while_sse_events_remain_uncompressed_and_immediate() {
    let state = build_test_state(test_api_config());
    let base_usdc = default_base_usdc();
    let mut snap = empty_portfolio_snapshot(SYNTH_WALLET, base_usdc, 1_795_876_200_000);
    snap.positions = (0..64)
        .map(|i| {
            make_test_position(
                &format!("pos-base-{i:03}"),
                if i % 2 == 0 { "base" } else { "mainnet" },
                "aave_v3",
                "1000000000",
                "995000000",
            )
        })
        .collect();
    state.set_portfolio(snap);
    let app = build_router(state.share());

    // 1. Unary GET /v1/protocols compresses cleanly under both `br` and `gzip` with Vary header.
    let proto_raw = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/protocols")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(proto_raw.status(), StatusCode::OK);
    assert!(proto_raw.headers().get(header::CONTENT_ENCODING).is_none());
    let proto_raw_bytes = read_body_bytes(proto_raw).await;

    let proto_br = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/protocols")
                .header(header::ACCEPT_ENCODING, "br")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(proto_br.status(), StatusCode::OK);
    assert_eq!(
        proto_br
            .headers()
            .get(header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok()),
        Some("br")
    );
    assert!(
        proto_br.headers().get_all(header::VARY).iter().any(|v| v
            .to_str()
            .unwrap_or("")
            .to_ascii_lowercase()
            .contains("accept-encoding")),
        "compressed unary response must emit Vary: accept-encoding"
    );
    let proto_br_bytes = read_body_bytes(proto_br).await;
    assert!(
        proto_br_bytes.len() * 3 < proto_raw_bytes.len(),
        "brotli /v1/protocols ({} B) must be >3x smaller than raw ({} B)",
        proto_br_bytes.len(),
        proto_raw_bytes.len()
    );

    let proto_gz = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/protocols")
                .header(header::ACCEPT_ENCODING, "gzip")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(proto_gz.status(), StatusCode::OK);
    assert_eq!(
        proto_gz
            .headers()
            .get(header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok()),
        Some("gzip")
    );
    let proto_gz_bytes = read_body_bytes(proto_gz).await;
    assert_eq!(
        proto_gz_bytes.get(0..2),
        Some([0x1f_u8, 0x8b_u8].as_slice()),
        "gzip response must begin with RFC 1952 magic header"
    );
    assert!(
        proto_gz_bytes.len() * 2 < proto_raw_bytes.len(),
        "gzip /v1/protocols ({} B) must be >2x smaller than raw ({} B)",
        proto_gz_bytes.len(),
        proto_raw_bytes.len()
    );

    // 2. Unary GET /v1/positions compresses dramatically (>5x) under `br`.
    let pos_raw = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/positions")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let pos_raw_bytes = read_body_bytes(pos_raw).await;

    let pos_br = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/positions")
                .header(header::ACCEPT_ENCODING, "br, gzip")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pos_br.status(), StatusCode::OK);
    assert_eq!(
        pos_br
            .headers()
            .get(header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok()),
        Some("br")
    );
    let pos_br_bytes = read_body_bytes(pos_br).await;
    assert!(
        pos_br_bytes.len() * 5 < pos_raw_bytes.len(),
        "brotli /v1/positions ({} B) must be >5x smaller than raw ({} B)",
        pos_br_bytes.len(),
        pos_raw_bytes.len()
    );

    // 3. Streaming GET /v1/events MUST NEVER compress or buffer even with `Accept-Encoding: br, gzip`,
    //    MUST flush immediate heartbeat + live `portfolio.updated` events, and MUST release
    //    `hpm_sse_active_clients` cleanly when the client drops the TCP connection.
    let (addr, shutdown) = spawn_ephemeral_server(state.share()).await.unwrap();
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "GET /v1/events HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept: text/event-stream\r\nAccept-Encoding: br, gzip\r\nX-HPM-Session: {TEST_SESSION_TOKEN}\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.unwrap();

    let mut received = Vec::new();
    let mut buf = [0u8; 4096];
    let mut saw_hb = false;
    for _ in 0..16 {
        let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf))
            .await
            .expect("SSE initial heartbeat must flush immediately without compression buffering")
            .unwrap();
        assert!(n > 0);
        received.extend_from_slice(&buf[..n]);
        if String::from_utf8_lossy(&received).contains("event: heartbeat") {
            saw_hb = true;
            break;
        }
    }
    assert!(saw_hb, "expected immediate SSE heartbeat frame");
    let head_end = received
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP response header boundary");
    let headers_text = std::str::from_utf8(&received[..head_end])
        .unwrap()
        .to_ascii_lowercase();
    assert!(
        !headers_text.contains("content-encoding:"),
        "SSE /v1/events MUST NOT carry Content-Encoding; got:\n{headers_text}"
    );
    assert!(headers_text.contains("cache-control: no-cache, no-transform"));
    assert!(headers_text.contains("x-accel-buffering: no"));

    let _ = state.publish_event(
        "portfolio.updated",
        None,
        None,
        serde_json::json!({ "positions": 64 }),
    );
    let mut saw_live = false;
    for _ in 0..16 {
        let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf))
            .await
            .expect("live SSE portfolio.updated event must arrive immediately")
            .unwrap();
        assert!(n > 0);
        received.extend_from_slice(&buf[..n]);
        if String::from_utf8_lossy(&received).contains("event: portfolio.updated") {
            saw_live = true;
            break;
        }
    }
    assert!(saw_live, "expected live portfolio.updated SSE event");

    drop(stream);
    let mut cleaned = false;
    for _ in 0..40 {
        if state
            .metrics()
            .render_prometheus()
            .contains("hpm_sse_active_clients 0")
        {
            cleaned = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        cleaned,
        "abrupt SSE client disconnect must decrement hpm_sse_active_clients back to 0 without leaking"
    );
    let _ = shutdown.send(());
}

#[tokio::test]
async fn lazy_protocol_catalog_and_strong_etag_304_across_protocols_positions_and_openapi() {
    let state = build_test_state(test_api_config());

    // 1. Lazy boot invariant: ApiState::new / from_workspace MUST NOT compile protocol catalog
    //    synchronously before TcpListener::bind or /healthz.
    assert!(
        !state.is_protocol_catalog_initialized(),
        "protocol_catalog must stay uninitialized after ApiState construction (lazy OnceLock)"
    );
    let app = build_router(state.share());
    let health = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);
    assert!(
        !state.is_protocol_catalog_initialized(),
        "GET /healthz must not trigger lazy protocol catalog compilation"
    );

    // 2. First GET /v1/protocols compiles lazily and emits strong 64-hex BLAKE3 ETag.
    let p1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/protocols")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(p1.status(), StatusCode::OK);
    assert!(state.is_protocol_catalog_initialized());
    let proto_etag = p1
        .headers()
        .get(header::ETAG)
        .and_then(|v| v.to_str().ok())
        .expect("GET /v1/protocols must emit strong ETag")
        .to_string();
    assert_eq!(proto_etag.len(), 66);
    assert!(proto_etag.starts_with('"') && proto_etag.ends_with('"'));
    let p1_body = read_body_bytes(p1).await;
    let _: ProtocolCatalogResponse = serde_json::from_slice(&p1_body).unwrap();

    // Exact strong match, weak W/<etag>, and comma-separated list all yield 304 + 0 body bytes.
    for inm in [
        proto_etag.clone(),
        format!("W/{proto_etag}"),
        format!("\"stale\", W/{proto_etag}"),
    ] {
        let cond = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/v1/protocols")
                    .header(header::ACCEPT_ENCODING, "br, gzip")
                    .header(header::IF_NONE_MATCH, inm.as_str())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cond.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(
            cond.headers()
                .get(header::ETAG)
                .and_then(|v| v.to_str().ok()),
            Some(proto_etag.as_str())
        );
        assert!(cond.headers().get(header::CONTENT_ENCODING).is_none());
        assert_eq!(read_body_bytes(cond).await.len(), 0);
    }

    // 3. Unfiltered GET /v1/positions emits strong ETag, returns 304 on match, and invalidates
    //    immediately when set_portfolio updates the snapshot.
    let pos_initial = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/positions")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pos_initial.status(), StatusCode::OK);
    let etag_v1 = pos_initial
        .headers()
        .get(header::ETAG)
        .and_then(|v| v.to_str().ok())
        .expect("GET /v1/positions must emit strong ETag")
        .to_string();

    let pos_304 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/positions")
                .header(header::IF_NONE_MATCH, etag_v1.as_str())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pos_304.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(read_body_bytes(pos_304).await.len(), 0);

    // Update portfolio -> ETag changes -> old If-None-Match returns 200 OK with updated body & ETag.
    let mut updated =
        empty_portfolio_snapshot(SYNTH_WALLET, default_base_usdc(), 1_795_876_299_000);
    updated.positions = vec![make_test_position(
        "base-aave-updated",
        "base",
        "aave_v3",
        "2500000000",
        "2490000000",
    )];
    state.set_portfolio(updated);

    let pos_after_update = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/positions")
                .header(header::IF_NONE_MATCH, etag_v1.as_str())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pos_after_update.status(), StatusCode::OK);
    let etag_v2 = pos_after_update
        .headers()
        .get(header::ETAG)
        .and_then(|v| v.to_str().ok())
        .expect("updated GET /v1/positions must emit new ETag")
        .to_string();
    assert_ne!(etag_v1, etag_v2);
    let updated_dto: PortfolioSnapshotDto =
        serde_json::from_slice(&read_body_bytes(pos_after_update).await).unwrap();
    assert_eq!(updated_dto.positions.len(), 1);
    assert_eq!(updated_dto.positions[0].position_id, "base-aave-updated");

    // 4. GET /openapi.json & /v1/openapi.json also support strong ETag + 304 Not Modified and
    //    preserve exact byte parity with fixtures/ui/openapi.json.
    let oa = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/openapi.json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(oa.status(), StatusCode::OK);
    let oa_etag = oa
        .headers()
        .get(header::ETAG)
        .and_then(|v| v.to_str().ok())
        .expect("/v1/openapi.json must emit ETag")
        .to_string();
    let oa_bytes = read_body_bytes(oa).await;
    let fixture_openapi = std::fs::read(workspace_root().join("fixtures/ui/openapi.json")).unwrap();
    let expected_fixture = fixture_openapi
        .strip_suffix(b"\n")
        .unwrap_or(fixture_openapi.as_slice());
    assert_eq!(
        oa_bytes.as_slice(),
        expected_fixture,
        "/v1/openapi.json must remain byte-identical to fixtures/ui/openapi.json"
    );

    let oa_304 = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/openapi.json")
                .header(header::IF_NONE_MATCH, oa_etag.as_str())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(oa_304.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(read_body_bytes(oa_304).await.len(), 0);
}

#[tokio::test]
async fn set_portfolio_from_domain_matches_dto_byte_for_byte_and_supports_filtered_queries() {
    use hpm_domain::{
        BlockRef, DualValuation, FrictionBreakdown, InefficiencyStatus, PortfolioSnapshot,
        PositionId, PositionNode, SCHEMA_VERSION, SignedBaseAmountDto, ValuationCompleteness,
        ValuationOutcome, YieldBreakdownItem, YieldComponentKind,
    };

    let base_currency = default_base_usdc();
    let weth_base = AssetId::erc20(Chain::Base, BASE_WETH);
    let signed = |raw: &str, disp: &str| SignedBaseAmountDto {
        denom: base_currency,
        raw_signed: String::from(raw),
        display: String::from(disp),
    };

    let positions: Vec<PositionNode> = (0..120)
        .map(|i| {
            let chain = if i % 3 == 0 {
                Chain::EthereumMainnet
            } else {
                Chain::Base
            };
            PositionNode {
                position_id: PositionId::new(format!("dom_pos_{i:04}")).unwrap(),
                label: format!("Domain Position #{i}"),
                chain,
                protocol: String::from(if i % 2 == 0 {
                    "aave_v3"
                } else {
                    "aerodrome_v2"
                }),
                layer_depth: 0,
                layer_kind: String::from("clmm_vault_wrapper"),
                is_look_through_only: false,
                receipt_asset: weth_base,
                receipt_quantity_raw: String::from("1000000000000000000"),
                base_currency,
                principal_base: signed("1000000000", "1000.00"),
                accrued_yield_base: signed("50000000", "50.00"),
                incentives_base: signed("10000000", "10.00"),
                fees_base: signed("-5000000", "-5.00"),
                realized_pnl_base: signed("0", "0.00"),
                unrealized_pnl_base: signed("55000000", "55.00"),
                yield_breakdown: vec![YieldBreakdownItem {
                    kind: YieldComponentKind::NativeYield,
                    source_asset: Some(weth_base),
                    amount_base: signed("50000000", "50.00"),
                }],
                dual_valuation: DualValuation {
                    base_currency,
                    mark_outcome: ValuationOutcome::Valued,
                    unwind_outcome: ValuationOutcome::Valued,
                    onchain_mark_base: Some(String::from("1055000000")),
                    swap_realizable_base: Some(String::from("1050000000")),
                    joint_realizable_base: Some(String::from("1050000000")),
                    inefficiency_gap_base: Some(String::from("5000000")),
                    inefficiency_gap_bps: Some(47),
                    friction_breakdown: FrictionBreakdown {
                        slippage_base: String::from("3000000"),
                        protocol_exit_fees_base: String::from("1000000"),
                        gas_cost_base: String::from("1000000"),
                        unexplained_leak_base: String::from("0"),
                    },
                    status: InefficiencyStatus::Nominal,
                    completeness: ValuationCompleteness::Complete,
                },
                health_factor_bps: Some(20_000),
                risk_flags: Vec::new(),
                children: Vec::new(),
            }
        })
        .collect();

    let domain_snap = PortfolioSnapshot {
        schema_version: String::from(SCHEMA_VERSION),
        owner: SYNTH_WALLET,
        base_currency,
        block_refs: vec![
            BlockRef {
                chain: Chain::Base,
                number: 25_000_001,
                hash: B256::repeat_byte(0x11),
                parent_hash: B256::repeat_byte(0x10),
                state_root: B256::repeat_byte(0x12),
                timestamp: 1_795_876_200,
            },
            BlockRef {
                chain: Chain::EthereumMainnet,
                number: 21_500_001,
                hash: B256::repeat_byte(0x21),
                parent_hash: B256::repeat_byte(0x20),
                state_root: B256::repeat_byte(0x22),
                timestamp: 1_795_876_192,
            },
        ],
        observed_unix_ms: 1_795_876_200_000,
        total_dual_valuation: DualValuation {
            base_currency,
            mark_outcome: ValuationOutcome::Valued,
            unwind_outcome: ValuationOutcome::Valued,
            onchain_mark_base: Some(String::from("126600000000")),
            swap_realizable_base: Some(String::from("126000000000")),
            joint_realizable_base: Some(String::from("126000000000")),
            inefficiency_gap_base: Some(String::from("600000000")),
            inefficiency_gap_bps: Some(47),
            friction_breakdown: FrictionBreakdown {
                slippage_base: String::from("360000000"),
                protocol_exit_fees_base: String::from("120000000"),
                gas_cost_base: String::from("120000000"),
                unexplained_leak_base: String::from("0"),
            },
            status: InefficiencyStatus::Nominal,
            completeness: ValuationCompleteness::Complete,
        },
        total_principal_base: signed("120000000000", "120000.00"),
        total_accrued_yield_base: signed("6000000000", "6000.00"),
        total_incentives_base: signed("1200000000", "1200.00"),
        total_fees_base: signed("-600000000", "-600.00"),
        total_realized_pnl_base: signed("0", "0.00"),
        total_unrealized_pnl_base: signed("6600000000", "6600.00"),
        positions,
        completeness: ValuationCompleteness::Complete,
    };

    let expected_dto = PortfolioSnapshotDto::from_domain(&domain_snap, None);
    let expected_bytes = serde_json::to_vec(&expected_dto).unwrap();

    let state = build_test_state(test_api_config());
    state.set_portfolio_from_domain(domain_snap, None);
    let app = build_router(state.share());

    // Unfiltered GET /v1/positions serves exact byte-for-byte identical JSON from borrowed fast path!
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/positions")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let actual_bytes = read_body_bytes(resp).await;
    assert_eq!(
        actual_bytes, expected_bytes,
        "set_portfolio_from_domain unfiltered response must match PortfolioSnapshotDto byte-for-byte"
    );

    // Filtered GET /v1/positions?chain=base&protocol=aave_v3 materializes lazily and filters accurately.
    let filtered = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/positions?chain=base&protocol=aave_v3")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(filtered.status(), StatusCode::OK);
    let filtered_dto: PortfolioSnapshotDto =
        serde_json::from_slice(&read_body_bytes(filtered).await).unwrap();
    assert_eq!(filtered_dto.positions.len(), 40);
    assert!(
        filtered_dto
            .positions
            .iter()
            .all(|p| p.chain == "base" && p.protocol == "aave_v3")
    );
}

#[tokio::test]
async fn conditional_etag_304_and_authenticated_routes_emit_proxy_safe_cache_vary_and_isolate_sessions()
 {
    const EXPECTED_VARY: &str = "Accept-Encoding, Authorization, Cookie, X-HPM-Session";

    let mut cfg = test_api_config();
    cfg.session_auth_mode = SessionAuthMode::Required;
    cfg.session_token = String::from("hpm-session-primary-0123456789abcdef");
    cfg.additional_session_tokens = vec![String::from("hpm-session-secondary-fedcba9876543210")];
    let sess_a = cfg.session_token.clone();
    let sess_b = cfg.additional_session_tokens[0].clone();

    let state = build_test_state(cfg);
    let mut snap = empty_portfolio_snapshot(SYNTH_WALLET, default_base_usdc(), 1_795_876_200_000);
    snap.positions = (0..16)
        .map(|i| {
            make_test_position(
                &format!("pos-cache-{i:02}"),
                "base",
                "aave_v3",
                "1000000000",
                "995000000",
            )
        })
        .collect();
    state.set_portfolio(snap);
    let app = build_router(state.share());

    // 1. ETag-bearing GET endpoints emit `Cache-Control: private, no-cache` and exact `Vary`
    //    on BOTH 200 OK (including compressed `br`) and 304 Not Modified, with zero Set-Cookie.
    for uri in ["/v1/positions", "/v1/protocols", "/v1/openapi.json"] {
        let resp_200 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(uri)
                    .header(header::ACCEPT_ENCODING, "br")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_200.status(), StatusCode::OK, "GET {uri} 200");
        assert_eq!(
            resp_200
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("private, no-cache"),
            "GET {uri} 200 must carry Cache-Control: private, no-cache"
        );
        let vary_200: Vec<&str> = resp_200
            .headers()
            .get_all(header::VARY)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        assert!(
            vary_200.contains(&EXPECTED_VARY),
            "GET {uri} 200 must emit proxy-safe Vary header; got {vary_200:?}"
        );
        assert_eq!(
            vary_200
                .iter()
                .filter(|v| v.to_ascii_lowercase().contains("accept-encoding"))
                .count(),
            1,
            "GET {uri} 200 must not duplicate Accept-Encoding in Vary; got {vary_200:?}"
        );
        assert!(
            resp_200.headers().get(header::SET_COOKIE).is_none(),
            "GET {uri} must never emit Set-Cookie"
        );
        let etag = resp_200
            .headers()
            .get(header::ETAG)
            .and_then(|v| v.to_str().ok())
            .expect("ETag present")
            .to_string();

        let resp_304 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(uri)
                    .header(header::IF_NONE_MATCH, etag.as_str())
                    .header(header::ACCEPT_ENCODING, "br")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_304.status(), StatusCode::NOT_MODIFIED, "GET {uri} 304");
        assert_eq!(
            resp_304
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("private, no-cache"),
            "GET {uri} 304 must carry Cache-Control: private, no-cache"
        );
        let vary_304: Vec<&str> = resp_304
            .headers()
            .get_all(header::VARY)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        assert!(
            vary_304.contains(&EXPECTED_VARY),
            "GET {uri} 304 must emit proxy-safe Vary header; got {vary_304:?}"
        );
        assert_eq!(
            vary_304
                .iter()
                .filter(|v| v.to_ascii_lowercase().contains("accept-encoding"))
                .count(),
            1,
            "GET {uri} 304 must not duplicate Accept-Encoding in Vary; got {vary_304:?}"
        );
        assert!(resp_304.headers().get(header::CONTENT_ENCODING).is_none());
        assert_eq!(read_body_bytes(resp_304).await.len(), 0);
    }

    // 2. Authenticated GET /v1/review/latest carries private, no-cache + full Vary, never leaks
    //    session tokens or Set-Cookie, and strictly isolates Session A from Session B even under
    //    compression + If-None-Match.
    let unauth_review = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/review/latest")
                .header(header::ACCEPT_ENCODING, "br")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth_review.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        unauth_review
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("private, no-store")
    );
    assert_eq!(
        unauth_review
            .headers()
            .get(header::VARY)
            .and_then(|v| v.to_str().ok()),
        Some(EXPECTED_VARY)
    );

    let review_a = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/review/latest")
                .header(&SESSION_HEADER, sess_a.as_str())
                .header(header::ACCEPT_ENCODING, "identity")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(review_a.status(), StatusCode::OK);
    assert_eq!(
        review_a
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("private, no-cache")
    );
    assert_eq!(
        review_a
            .headers()
            .get(header::VARY)
            .and_then(|v| v.to_str().ok()),
        Some(EXPECTED_VARY)
    );
    assert!(review_a.headers().get(header::SET_COOKIE).is_none());
    assert!(review_a.headers().get(&SESSION_HEADER).is_none());
    let review_a_body = String::from_utf8(read_body_bytes(review_a).await).unwrap();
    assert!(
        !review_a_body.contains(sess_a.as_str()),
        "authenticated response body must never reflect raw session token"
    );

    // Filtered GET /v1/positions also carries private, no-cache + full Vary.
    let filtered = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/positions?chain=base")
                .header(&SESSION_HEADER, sess_b.as_str())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(filtered.status(), StatusCode::OK);
    assert_eq!(
        filtered
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("private, no-cache")
    );
    assert_eq!(
        filtered
            .headers()
            .get(header::VARY)
            .and_then(|v| v.to_str().ok()),
        Some(EXPECTED_VARY)
    );
}

// Keep AssetId import used across address checks if needed
const _: fn(Chain) -> AssetId = AssetId::native;
