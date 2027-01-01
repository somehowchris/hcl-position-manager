//! System probes, Prometheus telemetry, and `OpenAPI` 3.1 document endpoints:
//! `GET /healthz`, `GET /readyz`, `GET /metrics`, `GET /openapi.json`.

use std::sync::{Arc, LazyLock};

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use hpm_domain::{Chain, SCHEMA_VERSION};

use crate::dto::{ComponentReadiness, LivenessResponse, ReadinessResponse};
use crate::metrics::PROMETHEUS_CONTENT_TYPE;
use crate::openapi::build_openapi_json;
use crate::state::{ApiState, EncodedJsonResponse, build_conditional_json_response};
use crate::telemetry::now_unix_secs;

/// Process liveness probe (`GET /healthz`).
///
/// Strictly checks process health ONLY — never fans out to `erpc` so transient upstream RPC lag
/// cannot trigger Kubernetes liveness crash loops (`SPEC-09 §4.1`).
#[utoipa::path(
    get,
    path = "/healthz",
    tag = "system",
    responses(
        (status = 200, description = "Process is alive", body = LivenessResponse)
    )
)]
pub async fn healthz(State(state): State<ApiState>) -> Json<LivenessResponse> {
    Json(LivenessResponse {
        status: String::from("alive"),
        service: String::from("hpm-api"),
        schema_version: String::from(SCHEMA_VERSION),
        uptime_secs: state.uptime_secs(),
    })
}

/// Deep readiness probe (`GET /readyz`).
///
/// Checks verified `ContractRegistry`, SHA-256 `ProtocolModuleRegistry`, optional `ErpcClient`
/// reachability (`eth_chainId` / latest header), `IndexerStore`, and `CrossChainSagaStore`.
#[utoipa::path(
    get,
    path = "/readyz",
    tag = "system",
    responses(
        (status = 200, description = "Service is ready to accept traffic", body = ReadinessResponse),
        (status = 503, description = "Required dependency is unavailable", body = ReadinessResponse)
    )
)]
#[expect(
    clippy::too_many_lines,
    reason = "checks all five runtime subsystems (contracts, protocol modules, eRPC, indexer store, saga store) sequentially"
)]
pub async fn readyz(State(state): State<ApiState>) -> (StatusCode, Json<ReadinessResponse>) {
    let mut components = Vec::with_capacity(5);
    let mut all_required_ready = true;
    let mut any_degraded = false;

    let contract_count = state.runtime().registry().contract_count();
    if contract_count > 0 {
        components.push(ComponentReadiness {
            component: String::from("contract_registry"),
            status: String::from("ready"),
            detail: format!("{contract_count} verified contracts loaded"),
        });
    } else {
        all_required_ready = false;
        components.push(ComponentReadiness {
            component: String::from("contract_registry"),
            status: String::from("unavailable"),
            detail: String::from("0 contracts loaded in ContractRegistry"),
        });
    }

    let module_count = state.protocol_modules().len();
    if module_count > 0 {
        components.push(ComponentReadiness {
            component: String::from("protocol_modules"),
            status: String::from("ready"),
            detail: format!("{module_count} SHA-256 verified .hcl modules loaded"),
        });
    } else {
        all_required_ready = false;
        components.push(ComponentReadiness {
            component: String::from("protocol_modules"),
            status: String::from("unavailable"),
            detail: String::from("0 protocol modules loaded"),
        });
    }

    if let Some(erpc) = state.runtime().erpc() {
        let erpc_ref = erpc.as_ref();
        let (probe_chain, endpoint_url) = erpc_ref
            .config()
            .endpoints()
            .iter()
            .next()
            .map_or((Chain::EthereumMainnet, ""), |(&chain, url)| {
                (chain, url.as_str())
            });
        match probe_erpc_readiness_single_flight(probe_chain, endpoint_url, || {
            state.metrics().record_erpc_request();
            async move {
                erpc_ref
                    .fetch_snapshot_header(probe_chain, alloy_eips::BlockNumberOrTag::Latest)
                    .await
                    .map(|header| header.block_number)
                    .map_err(|err| Arc::<str>::from(format!("{err}")))
            }
        })
        .await
        {
            Ok(block_number) => {
                components.push(ComponentReadiness {
                    component: String::from("erpc"),
                    status: String::from("ready"),
                    detail: format!(
                        "reachable on {} (head block #{block_number})",
                        probe_chain.slug()
                    ),
                });
            }
            Err(err) => {
                any_degraded = true;
                components.push(ComponentReadiness {
                    component: String::from("erpc"),
                    status: String::from("degraded"),
                    detail: format!("probe failed on {}: {err}", probe_chain.slug()),
                });
            }
        }
    } else {
        components.push(ComponentReadiness {
            component: String::from("erpc"),
            status: String::from("unconfigured"),
            detail: String::from("running in offline witness / local compile mode"),
        });
    }

    if state.runtime().indexer_store().is_some() {
        components.push(ComponentReadiness {
            component: String::from("indexer_store"),
            status: String::from("ready"),
            detail: String::from("redb indexer store attached"),
        });
    } else {
        components.push(ComponentReadiness {
            component: String::from("indexer_store"),
            status: String::from("unconfigured"),
            detail: String::from("no persistent redb indexer store attached"),
        });
    }

    if let Some(saga_store) = state.runtime().saga_store() {
        let invariant_result =
            verify_saga_store_invariants_single_flight(&state, saga_store, |store| {
                store
                    .verify_store_invariants()
                    .map_err(|err| Arc::<str>::from(format!("{err}")))
            })
            .await;
        match invariant_result {
            Ok(()) => {
                components.push(ComponentReadiness {
                    component: String::from("saga_store"),
                    status: String::from("ready"),
                    detail: String::from("redb CrossChainSagaStore invariants verified"),
                });
            }
            Err(err) => {
                all_required_ready = false;
                components.push(ComponentReadiness {
                    component: String::from("saga_store"),
                    status: String::from("unavailable"),
                    detail: format!("saga store invariant check failed: {err}"),
                });
            }
        }
    } else {
        components.push(ComponentReadiness {
            component: String::from("saga_store"),
            status: String::from("unconfigured"),
            detail: String::from("no persistent redb CrossChainSagaStore attached"),
        });
    }

    let (http_status, overall) = if !all_required_ready {
        (StatusCode::SERVICE_UNAVAILABLE, "not_ready")
    } else if any_degraded {
        (StatusCode::SERVICE_UNAVAILABLE, "degraded")
    } else {
        (StatusCode::OK, "ready")
    };

    (
        http_status,
        Json(ReadinessResponse {
            schema_version: String::from(SCHEMA_VERSION),
            status: String::from(overall),
            components,
            verified_contracts: contract_count,
            protocol_modules: module_count,
            checked_at_unix_secs: now_unix_secs(),
        }),
    )
}

/// Zero-dependency atomic Prometheus metrics endpoint (`GET /metrics`).
#[utoipa::path(
    get,
    path = "/metrics",
    tag = "system",
    responses(
        (status = 200, description = "Prometheus text/plain; version=0.0.4 telemetry", content_type = "text/plain; version=0.0.4; charset=utf-8", body = String)
    )
)]
pub async fn metrics(State(state): State<ApiState>) -> Response {
    let body = state.metrics().render_prometheus();
    let mut resp = (StatusCode::OK, body).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(PROMETHEUS_CONTENT_TYPE),
    );
    resp
}

static CACHED_OPENAPI_JSON: LazyLock<EncodedJsonResponse> = LazyLock::new(|| {
    EncodedJsonResponse::from_bytes(Bytes::from(build_openapi_json().into_bytes()))
});

/// Complete machine-generated `OpenAPI` 3.1 JSON document (`GET /openapi.json`).
#[utoipa::path(
    get,
    path = "/openapi.json",
    tag = "system",
    responses(
        (status = 200, description = "OpenAPI 3.1.0 JSON specification", body = serde_json::Value)
    )
)]
pub async fn openapi_json(headers: HeaderMap) -> Response {
    build_conditional_json_response(
        &CACHED_OPENAPI_JSON,
        &headers,
        "application/json; charset=utf-8",
    )
}

/// Versioned alias serving the exact same machine-generated `OpenAPI` 3.1 JSON document
/// (`GET /v1/openapi.json`).
#[utoipa::path(
    get,
    path = "/v1/openapi.json",
    tag = "system",
    responses(
        (status = 200, description = "OpenAPI 3.1.0 JSON specification (v1 alias)", body = serde_json::Value)
    )
)]
pub async fn openapi_json_v1(headers: HeaderMap) -> Response {
    openapi_json(headers).await
}

async fn verify_saga_store_invariants_single_flight<F>(
    state: &ApiState,
    saga_store: &hpm_bridge::CrossChainSagaStore,
    verify_fn: F,
) -> Result<(), Arc<str>>
where
    F: FnOnce(&hpm_bridge::CrossChainSagaStore) -> Result<(), Arc<str>> + Send + 'static,
{
    let epoch = saga_store.write_epoch();
    if let Some(cached) = state.cached_saga_readiness(epoch) {
        return cached;
    }

    let flight = state.lock_saga_readiness_flight().await;
    let recheck_epoch = saga_store.write_epoch();
    if let Some(cached) = state.cached_saga_readiness(recheck_epoch) {
        return cached;
    }

    let worker_state = state.share();
    // Move `flight` INTO the blocking worker so cancelling/timing out the outer HTTP handler
    // future keeps the single-flight guard held until the scan finishes and populates the cache!
    match tokio::task::spawn_blocking(move || {
        let Some(store) = worker_state.runtime().saga_store() else {
            drop(flight);
            return Ok(());
        };
        let pre_epoch = store.write_epoch();
        let res = verify_fn(store);
        let post_epoch = store.write_epoch();
        if pre_epoch == post_epoch {
            let cached = res.as_ref().map(|&()| ()).map_err(Arc::clone);
            worker_state.store_saga_readiness(pre_epoch, cached);
        }
        drop(flight);
        res
    })
    .await
    {
        Ok(res) => res,
        Err(join_err) => Err(Arc::<str>::from(format!(
            "saga store invariant worker failed: {join_err}"
        ))),
    }
}

type ErpcReadinessResult = Result<u64, Arc<str>>;

struct ErpcReadinessFlight {
    id: u64,
    chain: Chain,
    endpoint_url: Box<str>,
    tx: tokio::sync::watch::Sender<Option<ErpcReadinessResult>>,
}

static ERPC_READINESS_FLIGHT_SEQ: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(1);
static ERPC_READINESS_FLIGHTS: LazyLock<parking_lot::Mutex<Vec<ErpcReadinessFlight>>> =
    LazyLock::new(|| parking_lot::Mutex::new(Vec::new()));

enum ErpcFlightRole {
    Leader(ErpcReadinessFlightGuard),
    Follower(tokio::sync::watch::Receiver<Option<ErpcReadinessResult>>),
}

/// Cancel-safe RAII guard owning an in-flight `GET /readyz` eRPC readiness probe slot.
///
/// On normal completion, [`Self::finish`] removes the flight from `ERPC_READINESS_FLIGHTS` before
/// broadcasting the live head block (or error) to subscribed waiters — guaranteeing zero stale TTL
/// caching across sequential probes. If the leader future is cancelled mid-flight, [`Drop::drop`]
/// removes the slot and drops the `watch::Sender` outside the lock, immediately waking every waiter
/// to re-elect a fresh leader.
struct ErpcReadinessFlightGuard {
    flight_id: u64,
    completed: bool,
}

impl ErpcReadinessFlightGuard {
    fn take_flight(flight_id: u64) -> Option<ErpcReadinessFlight> {
        let mut flights = ERPC_READINESS_FLIGHTS.lock();
        let pos = flights.iter().position(|f| f.id == flight_id)?;
        Some(flights.swap_remove(pos))
    }

    fn finish(mut self, result: &ErpcReadinessResult) {
        self.completed = true;
        let removed = Self::take_flight(self.flight_id);
        if let Some(flight) = removed
            && flight.tx.receiver_count() > 0
        {
            let _ = flight.tx.send(Some(share_erpc_readiness_result(result)));
        }
    }
}

impl Drop for ErpcReadinessFlightGuard {
    fn drop(&mut self) {
        if !self.completed {
            self.completed = true;
            let removed = Self::take_flight(self.flight_id);
            drop(removed);
        }
    }
}

fn share_erpc_readiness_result(res: &ErpcReadinessResult) -> ErpcReadinessResult {
    match res {
        Ok(block_number) => Ok(*block_number),
        Err(err) => Err(Arc::clone(err)),
    }
}

fn read_erpc_watch_result(
    rx: &tokio::sync::watch::Receiver<Option<ErpcReadinessResult>>,
) -> Option<ErpcReadinessResult> {
    let borrowed = rx.borrow();
    borrowed.as_ref().map(share_erpc_readiness_result)
}

fn join_or_start_erpc_readiness_flight(chain: Chain, endpoint_url: &str) -> ErpcFlightRole {
    let mut flights = ERPC_READINESS_FLIGHTS.lock();
    if let Some(existing) = flights
        .iter()
        .find(|f| f.chain == chain && f.endpoint_url.as_ref() == endpoint_url)
    {
        return ErpcFlightRole::Follower(existing.tx.subscribe());
    }
    let flight_id = ERPC_READINESS_FLIGHT_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let (tx, _rx) = tokio::sync::watch::channel(None);
    flights.push(ErpcReadinessFlight {
        id: flight_id,
        chain,
        endpoint_url: Box::from(endpoint_url),
        tx,
    });
    ErpcFlightRole::Leader(ErpcReadinessFlightGuard {
        flight_id,
        completed: false,
    })
}

/// Coalesces concurrent `GET /readyz` upstream eRPC head probes keyed by `(Chain, endpoint_url)`
/// without caching across sequential probes or holding any lock across `.await`.
async fn probe_erpc_readiness_single_flight<F, Fut>(
    probe_chain: Chain,
    endpoint_url: &str,
    mut probe_fn: F,
) -> ErpcReadinessResult
where
    F: FnMut() -> Fut,
    Fut: Future<Output = ErpcReadinessResult>,
{
    loop {
        match join_or_start_erpc_readiness_flight(probe_chain, endpoint_url) {
            ErpcFlightRole::Leader(guard) => {
                let result = probe_fn().await;
                guard.finish(&result);
                return result;
            }
            ErpcFlightRole::Follower(mut rx) => loop {
                if let Some(result) = read_erpc_watch_result(&rx) {
                    return result;
                }
                if rx.changed().await.is_err() {
                    if let Some(result) = read_erpc_watch_result(&rx) {
                        return result;
                    }
                    break;
                }
            },
        }
    }
}

#[cfg(test)]
fn erpc_readiness_flight_waiter_count(chain: Chain, endpoint_url: &str) -> Option<usize> {
    let flights = ERPC_READINESS_FLIGHTS.lock();
    flights
        .iter()
        .find(|f| f.chain == chain && f.endpoint_url.as_ref() == endpoint_url)
        .map(|f| f.tx.receiver_count())
}

#[cfg(test)]
mod single_flight_tests {
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use hpm_bridge::CrossChainSagaStore;
    use hpm_protocols::ProtocolModuleRegistry;
    use hpm_registry::ContractRegistry;
    use hpm_runtime::{HpmRuntime, RuntimeConfig};
    use tempfile::TempDir;

    use super::verify_saga_store_invariants_single_flight;
    use crate::config::ApiConfig;
    use crate::state::{ApiState, default_base_usdc};

    fn test_state_with_saga_store() -> (TempDir, ApiState) {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|p| p.parent())
            .map_or_else(|| PathBuf::from("."), PathBuf::from);
        let contracts =
            Arc::new(ContractRegistry::load_from_dir(&root.join("contracts")).expect("contracts"));
        let protocols = ProtocolModuleRegistry::load_from_workspace(&root).expect("protocols");
        let tmp = TempDir::new().expect("temp dir");
        let store = Arc::new(
            CrossChainSagaStore::open(tmp.path().join("readyz_sf.redb")).expect("open saga store"),
        );
        let runtime = HpmRuntime::new(
            RuntimeConfig::strict_defaults(default_base_usdc()).expect("runtime config"),
            contracts,
        )
        .with_saga_store(store);
        (tmp, ApiState::new(ApiConfig::default(), runtime, protocols))
    }

    #[tokio::test]
    async fn readyz_single_flight_guard_survives_handler_cancellation_and_populates_cache() {
        let (_tmp, state) = test_state_with_saga_store();
        let epoch = state
            .runtime()
            .saga_store()
            .map_or(0, CrossChainSagaStore::write_epoch);

        let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let first_runs = Arc::new(AtomicUsize::new(0));
        let first_runs_worker = Arc::clone(&first_runs);

        let first_state = state.share();
        let first_task = tokio::spawn(async move {
            let store = first_state.runtime().saga_store().expect("saga store");
            verify_saga_store_invariants_single_flight(&first_state, store, move |s| {
                let _ = first_runs_worker.fetch_add(1, Ordering::SeqCst);
                let _ = started_tx.send(());
                let _ = release_rx.recv();
                s.verify_store_invariants()
                    .map_err(|err| Arc::<str>::from(format!("{err}")))
            })
            .await
        });

        // Wait until Worker 1 is actively running inside `spawn_blocking`.
        started_rx.await.expect("worker 1 started");
        assert_eq!(
            first_runs.load(Ordering::SeqCst),
            1,
            "worker 1 must have entered blocking scan"
        );

        // Cancel & drop the outer handler future (simulating unary_timeout_middleware timeout).
        first_task.abort();
        let _ = first_task.await;

        // Single-flight guard MUST still be held by Worker 1 while the blocking scan runs!
        assert!(
            state.try_lock_saga_readiness_flight().is_err(),
            "single-flight guard must remain held inside spawn_blocking after handler cancellation"
        );

        // Launch a second readiness probe while Worker 1 is still blocked: it must wait and
        // NEVER start a duplicate scan!
        let second_runs = Arc::new(AtomicUsize::new(0));
        let second_runs_worker = Arc::clone(&second_runs);
        let second_state = state.share();
        let second_task = tokio::spawn(async move {
            let store = second_state.runtime().saga_store().expect("saga store");
            verify_saga_store_invariants_single_flight(&second_state, store, move |s| {
                let _ = second_runs_worker.fetch_add(1, Ordering::SeqCst);
                s.verify_store_invariants()
                    .map_err(|err| Arc::<str>::from(format!("{err}")))
            })
            .await
        });

        tokio::time::sleep(Duration::from_millis(25)).await;
        assert_eq!(
            second_runs.load(Ordering::SeqCst),
            0,
            "second probe must NOT start a concurrent blocking scan while worker 1 is running"
        );
        assert!(
            !second_task.is_finished(),
            "second probe must remain serialized behind worker 1's owned single-flight guard"
        );

        // Release Worker 1 -> populates cache BEFORE dropping guard -> second probe hits cache!
        release_tx.send(()).expect("release worker 1");
        let second_res = tokio::time::timeout(Duration::from_secs(5), second_task)
            .await
            .expect("second probe must complete once worker 1 finishes")
            .expect("second probe join");
        assert!(
            second_res.is_ok(),
            "second probe must receive cached Ok(()) from worker 1"
        );
        assert_eq!(
            second_runs.load(Ordering::SeqCst),
            0,
            "second probe must reuse worker 1's cached result without running a second scan"
        );
        assert!(
            state.cached_saga_readiness(epoch).is_some(),
            "worker 1 must populate saga readiness cache even after outer handler cancellation"
        );
        assert!(
            state.try_lock_saga_readiness_flight().is_ok(),
            "single-flight guard must be released once worker 1 finishes"
        );
    }

    fn test_state_with_erpc(chain: hpm_domain::Chain, endpoint_url: url::Url) -> ApiState {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|p| p.parent())
            .map_or_else(|| PathBuf::from("."), PathBuf::from);
        let contracts =
            Arc::new(ContractRegistry::load_from_dir(&root.join("contracts")).expect("contracts"));
        let protocols = ProtocolModuleRegistry::load_from_workspace(&root).expect("protocols");
        let erpc_cfg = hpm_rpc::ErpcConfig::from_endpoints(
            std::collections::BTreeMap::from([(chain, endpoint_url)]),
            hpm_rpc::ErpcEndpointPolicy::LoopbackOrClusterInternal,
            hpm_rpc::PathValidationMode::AllowLocalForkPath,
        )
        .expect("erpc config");
        let erpc = Arc::new(hpm_rpc::ErpcClient::new(erpc_cfg).expect("erpc client"));
        let runtime = HpmRuntime::new(
            RuntimeConfig::strict_defaults(default_base_usdc()).expect("runtime config"),
            contracts,
        )
        .with_erpc(erpc);
        ApiState::new(ApiConfig::default(), runtime, protocols)
    }

    fn mock_block_jsonrpc_response(id: u64, block_num: u64) -> String {
        let mut hash_b = [0u8; 32];
        hash_b[0] = 0xAB;
        hash_b[24..32].copy_from_slice(&block_num.to_be_bytes());
        let mut parent_b = [0u8; 32];
        parent_b[0] = 0xAB;
        parent_b[24..32].copy_from_slice(&block_num.saturating_sub(1).to_be_bytes());
        let zero32 = format!("0x{:064x}", 0u64);
        let zero_bloom = format!("0x{}", "00".repeat(256));
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "number": format!("0x{block_num:x}"),
                "hash": format!("0x{}", hex::encode(hash_b)),
                "parentHash": format!("0x{}", hex::encode(parent_b)),
                "nonce": "0x0000000000000000",
                "sha3Uncles": zero32,
                "logsBloom": zero_bloom,
                "transactionsRoot": zero32,
                "stateRoot": format!("0x{:064x}", 0x55u64),
                "receiptsRoot": zero32,
                "miner": "0x0000000000000000000000000000000000000000",
                "difficulty": "0x0",
                "totalDifficulty": "0x0",
                "extraData": "0x",
                "size": "0x100",
                "gasLimit": "0x1c9c380",
                "gasUsed": "0x5208",
                "timestamp": "0x67000000",
                "baseFeePerGas": "0x3b9aca00",
                "blobGasUsed": "0x0",
                "excessBlobGas": "0x0",
                "mixHash": format!("0x{:064x}", 0x42u64),
                "transactions": [],
                "uncles": []
            }
        })
        .to_string()
    }

    async fn spawn_mock_latest_block_server(
        rpc_calls: Arc<AtomicUsize>,
        block_seq: Arc<std::sync::atomic::AtomicU64>,
        gate: Option<(
            Arc<tokio::sync::watch::Sender<bool>>,
            tokio::sync::watch::Receiver<bool>,
            usize,
        )>,
    ) -> (url::Url, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback mock rpc");
        let addr = listener.local_addr().expect("mock rpc local addr");
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let rpc_calls = Arc::clone(&rpc_calls);
                let block_seq = Arc::clone(&block_seq);
                let gate = gate.as_ref().map(|(entered, release, which)| {
                    (Arc::clone(entered), release.clone(), *which)
                });
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    let raw = buf.get(..n).unwrap_or(&[]);
                    let body = raw
                        .windows(4)
                        .position(|w| w == b"\r\n\r\n")
                        .and_then(|pos| raw.get(pos.saturating_add(4)..))
                        .unwrap_or(&[]);
                    let call_idx = rpc_calls.fetch_add(1, Ordering::SeqCst);
                    let req: serde_json::Value =
                        serde_json::from_slice(body).unwrap_or(serde_json::Value::Null);
                    let id = req
                        .get("id")
                        .and_then(serde_json::Value::as_u64)
                        .unwrap_or(1);
                    if let Some((entered, mut release, gated_idx)) = gate
                        && call_idx == gated_idx
                    {
                        let _ = entered.send_replace(true);
                        let _ = release.wait_for(|&go| go).await;
                    }
                    let blk = block_seq.fetch_add(1, Ordering::SeqCst);
                    let resp_body = mock_block_jsonrpc_response(id, blk);
                    let wire = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                        resp_body.len()
                    );
                    let _ = stream.write_all(wire.as_bytes()).await;
                });
            }
        });
        let url = url::Url::parse(&format!("http://{addr}")).expect("mock rpc url");
        (url, handle)
    }

    async fn wait_for_erpc_waiters(chain: hpm_domain::Chain, endpoint_url: &str, expected: usize) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if super::erpc_readiness_flight_waiter_count(chain, endpoint_url) == Some(expected) {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for {expected} coalesced eRPC readiness waiters"
            );
            tokio::task::yield_now().await;
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    #[tokio::test]
    async fn readyz_erpc_single_flight_coalesces_32_concurrent_probes_into_one_rpc() {
        use hpm_domain::Chain;
        use http::StatusCode;

        let rpc_calls = Arc::new(AtomicUsize::new(0));
        let block_seq = Arc::new(std::sync::atomic::AtomicU64::new(4242));
        let (entered_tx, mut entered_rx) = tokio::sync::watch::channel(false);
        let (release_tx, release_rx) = tokio::sync::watch::channel(false);
        let (url, server_handle) = spawn_mock_latest_block_server(
            Arc::clone(&rpc_calls),
            Arc::clone(&block_seq),
            Some((Arc::new(entered_tx), release_rx, 0)),
        )
        .await;
        let state = test_state_with_erpc(Chain::Base, url.clone());

        let leader_state = state.share();
        let leader =
            tokio::spawn(async move { super::readyz(axum::extract::State(leader_state)).await });
        tokio::time::timeout(Duration::from_secs(5), entered_rx.wait_for(|&v| v))
            .await
            .expect("leader must reach upstream mock RPC")
            .expect("entered watch open");

        let mut followers = Vec::with_capacity(31);
        for _ in 0..31 {
            let st = state.share();
            followers.push(tokio::spawn(async move {
                super::readyz(axum::extract::State(st)).await
            }));
        }
        wait_for_erpc_waiters(Chain::Base, url.as_str(), 31).await;
        assert_eq!(
            rpc_calls.load(Ordering::SeqCst),
            1,
            "all 31 followers must coalesce onto the single in-flight upstream RPC"
        );

        let _ = release_tx.send_replace(true);

        let (leader_status, axum::Json(leader_body)) =
            tokio::time::timeout(Duration::from_secs(5), leader)
                .await
                .expect("leader readyz completed")
                .expect("leader join");
        assert_eq!(leader_status, StatusCode::OK);
        assert_eq!(leader_body.status, "ready");
        let leader_erpc = leader_body
            .components
            .iter()
            .find(|c| c.component == "erpc")
            .expect("erpc component");
        assert_eq!(leader_erpc.status, "ready");
        assert_eq!(leader_erpc.detail, "reachable on base (head block #4242)");

        for follower in followers {
            let (status, axum::Json(body)) = tokio::time::timeout(Duration::from_secs(5), follower)
                .await
                .expect("follower readyz completed")
                .expect("follower join");
            assert_eq!(status, StatusCode::OK);
            assert_eq!(body.status, "ready");
            let erpc_comp = body
                .components
                .iter()
                .find(|c| c.component == "erpc")
                .expect("erpc component");
            assert_eq!(erpc_comp.status, "ready");
            assert_eq!(erpc_comp.detail, "reachable on base (head block #4242)");
        }

        assert_eq!(
            rpc_calls.load(Ordering::SeqCst),
            1,
            "c=32 concurrent /readyz probes must issue exactly 1 upstream eth_getBlockByNumber"
        );
        assert_eq!(
            super::erpc_readiness_flight_waiter_count(Chain::Base, url.as_str()),
            None,
            "completed single-flight slot must be removed immediately"
        );
        server_handle.abort();
    }

    #[tokio::test]
    async fn readyz_erpc_single_flight_issues_live_rpc_for_each_sequential_probe() {
        use hpm_domain::Chain;
        use http::StatusCode;

        let rpc_calls = Arc::new(AtomicUsize::new(0));
        let block_seq = Arc::new(std::sync::atomic::AtomicU64::new(5001));
        let (url, server_handle) =
            spawn_mock_latest_block_server(Arc::clone(&rpc_calls), Arc::clone(&block_seq), None)
                .await;
        let state = test_state_with_erpc(Chain::Base, url.clone());

        let (status_1, axum::Json(body_1)) =
            super::readyz(axum::extract::State(state.share())).await;
        let (status_2, axum::Json(body_2)) =
            super::readyz(axum::extract::State(state.share())).await;

        assert_eq!(status_1, StatusCode::OK);
        assert_eq!(status_2, StatusCode::OK);
        let detail_1 = body_1
            .components
            .iter()
            .find(|c| c.component == "erpc")
            .map(|c| c.detail.as_str());
        let detail_2 = body_2
            .components
            .iter()
            .find(|c| c.component == "erpc")
            .map(|c| c.detail.as_str());
        assert_eq!(detail_1, Some("reachable on base (head block #5001)"));
        assert_eq!(
            detail_2,
            Some("reachable on base (head block #5002)"),
            "sequential /readyz probe must fetch fresh live head block (zero stale TTL caching)"
        );
        assert_eq!(
            rpc_calls.load(Ordering::SeqCst),
            2,
            "two sequential /readyz probes must issue exactly 2 live upstream RPCs"
        );
        assert_eq!(
            super::erpc_readiness_flight_waiter_count(Chain::Base, url.as_str()),
            None,
            "no stale slot may remain after sequential probes"
        );
        server_handle.abort();
    }

    #[tokio::test]
    async fn readyz_erpc_single_flight_leader_drop_mid_flight_reelects_waiters_cleanly() {
        use hpm_domain::Chain;

        // 1. Deterministic cancel-safety + single re-election test on the coalescer directly.
        let synthetic_url = "http://127.0.0.1:0/erpc-singleflight-cancel-reelect-unit";
        let probes_started = Arc::new(AtomicUsize::new(0));
        let (first_entered_tx, mut first_entered_rx) = tokio::sync::watch::channel(false);
        let first_entered_tx = Arc::new(first_entered_tx);
        let (_first_hold_tx, first_hold_rx) = tokio::sync::watch::channel(false);
        let (second_entered_tx, mut second_entered_rx) = tokio::sync::watch::channel(false);
        let second_entered_tx = Arc::new(second_entered_tx);
        let (second_release_tx, second_release_rx) = tokio::sync::watch::channel(false);

        let leader_probes = Arc::clone(&probes_started);
        let leader_entered = Arc::clone(&first_entered_tx);
        let leader = tokio::spawn(async move {
            super::probe_erpc_readiness_single_flight(Chain::Base, synthetic_url, || {
                let n = leader_probes.fetch_add(1, Ordering::SeqCst);
                let entered = Arc::clone(&leader_entered);
                let mut hold = first_hold_rx.clone();
                async move {
                    if n == 0 {
                        let _ = entered.send_replace(true);
                        let _ = hold.wait_for(|&go| go).await;
                    }
                    Ok(9000)
                }
            })
            .await
        });
        tokio::time::timeout(Duration::from_secs(5), first_entered_rx.wait_for(|&v| v))
            .await
            .expect("leader must start first probe")
            .expect("first_entered watch open");

        let mut waiters = Vec::with_capacity(8);
        for _ in 0..8 {
            let p = Arc::clone(&probes_started);
            let s_entered = Arc::clone(&second_entered_tx);
            let s_release = second_release_rx.clone();
            waiters.push(tokio::spawn(async move {
                super::probe_erpc_readiness_single_flight(Chain::Base, synthetic_url, || {
                    let n = p.fetch_add(1, Ordering::SeqCst);
                    let entered = Arc::clone(&s_entered);
                    let mut release = s_release.clone();
                    async move {
                        if n == 1 {
                            let _ = entered.send_replace(true);
                            let _ = release.wait_for(|&go| go).await;
                        }
                        Ok(7777)
                    }
                })
                .await
            }));
        }
        wait_for_erpc_waiters(Chain::Base, synthetic_url, 8).await;
        assert_eq!(probes_started.load(Ordering::SeqCst), 1);

        // Drop the leader future mid-flight: guard must clear the slot and wake all 8 waiters.
        leader.abort();
        let _ = leader.await;

        tokio::time::timeout(Duration::from_secs(5), second_entered_rx.wait_for(|&v| v))
            .await
            .expect("dropping leader mid-flight must wake waiters to elect a new leader")
            .expect("second_entered watch open");
        wait_for_erpc_waiters(Chain::Base, synthetic_url, 7).await;
        assert_eq!(
            probes_started.load(Ordering::SeqCst),
            2,
            "all 7 remaining waiters must coalesce onto the single re-elected leader"
        );
        let _ = second_release_tx.send_replace(true);

        for waiter in waiters {
            let res = tokio::time::timeout(Duration::from_secs(5), waiter)
                .await
                .expect("waiter must complete after re-election without hanging")
                .expect("waiter join");
            assert_eq!(
                res,
                Ok(7777),
                "every waiter must succeed with the live head block from the re-elected leader"
            );
        }
        assert_eq!(
            super::erpc_readiness_flight_waiter_count(Chain::Base, synthetic_url),
            None,
            "flight table must be clean after re-elected probe completes"
        );
    }

    #[tokio::test]
    async fn readyz_erpc_single_flight_http_leader_abort_still_succeeds_for_waiters() {
        use hpm_domain::Chain;
        use http::StatusCode;

        // End-to-end `/readyz` handler test dropping the HTTP leader mid-flight over loopback RPC.
        let rpc_calls = Arc::new(AtomicUsize::new(0));
        let block_seq = Arc::new(std::sync::atomic::AtomicU64::new(8800));
        let (http_entered_tx, mut http_entered_rx) = tokio::sync::watch::channel(false);
        let (_http_hold_tx, http_hold_rx) = tokio::sync::watch::channel(false);
        let (url, server_handle) = spawn_mock_latest_block_server(
            Arc::clone(&rpc_calls),
            Arc::clone(&block_seq),
            Some((Arc::new(http_entered_tx), http_hold_rx, 0)),
        )
        .await;
        let state = test_state_with_erpc(Chain::Base, url.clone());

        let leader_state = state.share();
        let http_leader =
            tokio::spawn(async move { super::readyz(axum::extract::State(leader_state)).await });
        tokio::time::timeout(Duration::from_secs(5), http_entered_rx.wait_for(|&v| v))
            .await
            .expect("HTTP leader must reach mock RPC")
            .expect("http_entered watch open");

        let mut http_waiters = Vec::with_capacity(8);
        for _ in 0..8 {
            let st = state.share();
            http_waiters.push(tokio::spawn(async move {
                super::readyz(axum::extract::State(st)).await
            }));
        }
        wait_for_erpc_waiters(Chain::Base, url.as_str(), 8).await;

        // Abort the HTTP leader mid-flight!
        http_leader.abort();
        let _ = http_leader.await;

        for waiter in http_waiters {
            let (status, axum::Json(body)) = tokio::time::timeout(Duration::from_secs(5), waiter)
                .await
                .expect("HTTP waiter must succeed after leader drop without hanging")
                .expect("HTTP waiter join");
            assert_eq!(status, StatusCode::OK);
            assert_eq!(body.status, "ready");
            let detail = body
                .components
                .iter()
                .find(|c| c.component == "erpc")
                .map_or("", |c| c.detail.as_str());
            assert!(
                detail.starts_with("reachable on base (head block #88"),
                "waiter must report live head block from re-elected probe, got `{detail}`"
            );
        }
        assert!(
            rpc_calls.load(Ordering::SeqCst) >= 2,
            "at least one re-elected live RPC must execute after leader cancellation"
        );
        assert_eq!(
            super::erpc_readiness_flight_waiter_count(Chain::Base, url.as_str()),
            None,
            "no flight entry may leak after HTTP leader cancellation and re-election"
        );
        server_handle.abort();
    }
}
