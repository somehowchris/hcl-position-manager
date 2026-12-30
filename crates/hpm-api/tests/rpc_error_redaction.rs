//! API clients learn that an RPC read failed, but not what the upstream said.
#![expect(
    clippy::unwrap_used,
    reason = "integration test over a local mock node"
)]

use std::path::Path;
use std::sync::Arc;

use alloy_primitives::B256;
use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use hpm_api::error::map_runtime_error;
use hpm_api::{
    ApiConfig, ApiState, SESSION_HEADER, SessionAuthMode, build_router, default_base_usdc,
};
use hpm_domain::Chain;
use hpm_indexer::{IndexerError, IndexerStore};
use hpm_protocols::ProtocolModuleRegistry;
use hpm_registry::ContractRegistry;
use hpm_rpc::{ErpcClient, ErpcConfig, RpcError};
use hpm_runtime::{HpmRuntime, RuntimeConfig, RuntimeError};
use hpm_sim::SimError;
use tower::ServiceExt as _;

const TOKEN: &str = "test-session-token-0123456789abcdef0123456789abcdef";
const UPSTREAM_TEXT: &str = "node-7.internal refused";

fn rpc_error() -> RpcError {
    RpcError::RpcCallFailed {
        chain: Chain::Base,
        method: "eth_call",
        detail: String::from(UPSTREAM_TEXT),
    }
}

#[test]
fn a_runtime_error_names_the_failed_read_but_not_the_upstream() {
    let errors = [
        (RuntimeError::Rpc(rpc_error()), "eth_call"),
        (
            RuntimeError::Indexer(IndexerError::Rpc(rpc_error())),
            "eth_call",
        ),
        (
            RuntimeError::Sim(SimError::RpcUnavailable {
                chain: Chain::Base,
                block_hash: B256::repeat_byte(7),
                reason: String::from(UPSTREAM_TEXT),
            }),
            "0x0707",
        ),
    ];
    for (error, kept) in errors {
        let error = map_runtime_error(error, String::from("/v1/x"), String::from("trace"));
        let text = error.to_string();
        assert!(text.contains(kept), "{text}");
        assert!(!text.contains("node-7"), "{text}");
    }
}

/// The API on top of a node that refuses every request.
async fn api_with_refusing_node(data: &Path) -> Router {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let refusal = serde_json::json!({
        "jsonrpc": "2.0", "id": 0, "error": { "code": -32602, "message": UPSTREAM_TEXT }
    })
    .to_string();
    let node = Router::new().fallback(move || std::future::ready(refusal.clone()));
    let _server = tokio::spawn(async move { axum::serve(listener, node).await });

    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let registry = Arc::new(ContractRegistry::load_from_dir(&root.join("contracts")).unwrap());
    let modules = ProtocolModuleRegistry::load_from_workspace(&root).unwrap();
    let endpoint =
        ErpcConfig::from_base_url(&format!("http://127.0.0.1:{port}"), &[Chain::Base]).unwrap();
    let config = RuntimeConfig::strict_defaults(default_base_usdc()).unwrap();
    let runtime = HpmRuntime::new(config, registry)
        .with_erpc(Arc::new(ErpcClient::new(endpoint).unwrap()))
        .with_indexer_store(Arc::new(IndexerStore::open(data).unwrap()));
    let api = ApiConfig {
        session_auth_mode: SessionAuthMode::Required,
        session_token: String::from(TOKEN),
        ..ApiConfig::default()
    };
    build_router(ApiState::new(api, runtime, modules))
}

#[tokio::test]
async fn readiness_and_analysis_do_not_repeat_what_the_node_said() {
    let data = tempfile::tempdir().unwrap();
    let api = api_with_refusing_node(data.path()).await;
    let ready = Request::get("/readyz").body(Body::empty()).unwrap();
    let analyze = Request::post("/v1/analyze")
        .header(header::CONTENT_TYPE, "application/json")
        .header(SESSION_HEADER, TOKEN)
        .body(Body::from(
            serde_json::json!({
                "address": "0x7a93c4e28b1f6d045e39a7c12d84f06b91e52a38",
                "chain": "base",
                "from_unix_secs": 1_795_001_200_u64,
                "to_unix_secs": 1_795_001_440_u64,
            })
            .to_string(),
        ))
        .unwrap();
    for request in [ready, analyze] {
        let reply = api.clone().oneshot(request).await.unwrap();
        let got = reply.status();
        let body = axum::body::to_bytes(reply.into_body(), 1 << 20)
            .await
            .unwrap();
        let body = String::from_utf8(body.to_vec()).unwrap();
        assert_eq!(got, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert!(body.contains("eth_getBlockByNumber"), "{body}");
        assert!(!body.contains("node-7"), "{body}");
    }
}
