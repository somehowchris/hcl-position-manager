//! System probes, Prometheus telemetry, and `OpenAPI` 3.1 document endpoints:
//! `GET /healthz`, `GET /readyz`, `GET /metrics`, `GET /openapi.json`.

use std::sync::{Arc, LazyLock};

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use hpm_domain::{Chain, SCHEMA_VERSION};

use crate::dto::{ComponentReadiness, LivenessResponse, ReadinessResponse};
use crate::metrics::PROMETHEUS_CONTENT_TYPE;
use crate::openapi::build_openapi_json;
use crate::state::ApiState;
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
        let probe_chain = erpc
            .config()
            .endpoints()
            .keys()
            .next()
            .copied()
            .unwrap_or(Chain::EthereumMainnet);
        state.metrics().record_erpc_request();
        match erpc
            .fetch_snapshot_header(probe_chain, alloy_eips::BlockNumberOrTag::Latest)
            .await
        {
            Ok(header) => {
                components.push(ComponentReadiness {
                    component: String::from("erpc"),
                    status: String::from("ready"),
                    detail: format!(
                        "reachable on {} (head block #{})",
                        probe_chain.slug(),
                        header.block_number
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

static CACHED_OPENAPI_JSON: LazyLock<String> = LazyLock::new(build_openapi_json);

/// Complete machine-generated `OpenAPI` 3.1 JSON document (`GET /openapi.json`).
#[utoipa::path(
    get,
    path = "/openapi.json",
    tag = "system",
    responses(
        (status = 200, description = "OpenAPI 3.1.0 JSON specification", body = serde_json::Value)
    )
)]
pub async fn openapi_json() -> Response {
    let mut resp = (StatusCode::OK, CACHED_OPENAPI_JSON.as_str()).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    resp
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
pub async fn openapi_json_v1() -> Response {
    openapi_json().await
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
}
