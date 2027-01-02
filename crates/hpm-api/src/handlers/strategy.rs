//! Strategy lifecycle endpoints (`SPEC-09`):
//! - `POST /v1/compile` (Stage-1 HCL compile via `ProtocolModuleRegistry` + `hpm-hcl`)
//! - `POST /v1/plan` (Flow DAG 5-pass planner + optional convex router via `HpmRuntime::plan_and_route`)
//! - `POST /v1/simulate` (concrete lowering + local REVM 43 certification via `HpmRuntime::lower_and_simulate`)
//! - `POST /v1/diff` (Terraform-style live vs target position diff via `hpm_flow::reconcile_positions`)
//! - `POST /v1/execute` (**STRICTLY ZERO KEY CUSTODY `INV-CLI-06`**: validates `execution_id`,
//!   `approval_digest`, and unexpired `SimulationCertificate`; rejects ANY private key/mnemonic/
//!   passphrase fields; returns strictly **unsigned EIP-1559 transaction payloads**!).

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::sync::Arc;
use std::time::Instant;

use alloy_eips::BlockNumberOrTag;
use alloy_primitives::{
    Address, B256, Bytes as AlloyBytes, KECCAK256_EMPTY, U256, address, b256, keccak256,
};
use axum::Json;
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse as _, Response};
use bytes::Bytes;
use futures_util::stream::{self, StreamExt as _};
use hpm_domain::{
    AssetId, AssetKind, AsyncExecutionStrategy, AtomicBundle, BlockRef, BorrowAuthority, Bps,
    Chain, DiagCode, DomainError, DualValuation, ExecutionTarget, FileId, FrictionBreakdown,
    HealthBand, InefficiencyStatus, Known, MandateMode, MetamorphicPolicy, PositionId, ProtocolId,
    RawCalldataPolicy, RiskMandate, SCHEMA_VERSION, SimulationCertificate, SourceFile,
    ValuationCompleteness, ValuationOutcome,
};
use hpm_execution_ir::guard_artifact::{
    CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH, HPM_POST_CONDITION_GUARD_RUNTIME_CODE,
};
use hpm_execution_ir::{IrOp, NodeId, SealedCodePin, SealedProxyExpectation, ValueId};
use hpm_flow::{
    DesiredPositionSpec, FlowPlannerConfig, ObservedPositionState, PositionChangeKind,
    reconcile_positions,
};
use hpm_hcl::{
    CompileMode, CompiledCallArgValue, CompiledProgram, RenderTheme, compile_str, render_envelope,
};
use hpm_indexer::history::fetch_canonical_block_pricing;
use hpm_lowering::{
    ArgMutability, AtomicityRequirement, CallArg, CallArgRole, CallFailureMode, CallKind,
    CallerContextRequirement, CodehashCheck, LoweringCall, LoweringPolicy, LoweringRequest,
    PostConditionBundle, ReturnCaptureMode, SafeErc20ReturnPolicy, build_post_condition_guard_spec,
};
use hpm_registry::ContractRegistry;
use hpm_rpc::{
    ErpcClient, ErpcConfig, ErpcEndpointPolicy, PathValidationMode, PinnedGasQuote, SnapshotHeader,
};
use hpm_runtime::{
    HpmRuntime, LowerAndSimulateRequest, PlanAndRouteRequest, PlanInput, SimulationContextInput,
};
use hpm_sim::{
    AssetBasePrice, BASE_BERYL_TIMESTAMP, BASE_FEE_VAULT, BASE_L1_FEE_VAULT,
    BASE_OPERATOR_FEE_VAULT, BaseL1FeeConfig, ErpcForkDb, MAINNET_BPO2_TIMESTAMP, OfflineWitnessDb,
    OfflineWitnessSnapshot, PostConditionEnforcement, RegistryEnforcement, SimAccountInfo,
    SimBackendDb, SimBytecode, SimulationBlockMode, TrackedBalanceQuery, WitnessMissPolicy,
};
use serde::Serialize;
use url::Url;

use crate::config::RpcOverridePolicy;
use crate::dto::{
    ClaimGraphSummaryDto, CompileRequest, CompileResponse, DiagnosticEnvelopeDto, DiffRequest,
    DiffResponse, DualValuationDto, ExecuteRequest, ExecuteUnsignedResponse, GuardPinReceiptDto,
    LatestReviewResponse, ObservedPositionInput, PlanApiResponse, PlanRequest,
    PositionDiffEntryDto, SimulateRequest, SimulateResponse, SimulationCertificateDto,
    SimulationReportDto, UnsignedEip1559TxDto, parse_chain_param, parse_execution_target_label,
};
use crate::error::{
    ApiError, CustodyScanOutcome, ProblemDetailsDto, has_json_content_type, map_runtime_error,
    scan_json_bytes_for_forbidden_custody_field,
};
use crate::handlers::portfolio::is_strictly_loopback_url;
use crate::handlers::{extract_trace_id, parse_b256_hex, parse_evm_address};
use crate::metrics::SimGuardOutcome;
use crate::state::{
    ApiState, CachedCompileArtifact, CachedExecution, CachedPlan, CompileCacheKey,
    LatestReviewRecord, LoopbackForkDbError, MAX_COMPILE_CACHE_ENTRY_BYTES, MietteRenderMode,
    input_bindings_bytes, outcome_has_live_file_dependencies,
};
use crate::telemetry::{AuthenticatedSession, TraceContext, ZeroCustodyVerified, now_unix_ms};

/// Canonical Multicall3 deployment address across Ethereum Mainnet and Base.
const CANONICAL_MULTICALL3: Address = address!("0xcA11bde05977b3631167028862bE2a173976CA11");
/// Canonical WETH9 deployment on Ethereum Mainnet.
const MAINNET_WETH: Address = address!("0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2");
/// Canonical WETH9 predeploy on Base / OP Stack.
const BASE_WETH: Address = address!("0x4200000000000000000000000000000000000006");
/// Canonical WETH9 deployment on Arbitrum One.
const ARBITRUM_WETH: Address = address!("0x82aF49447D8a07e3bd95BD0d56f35241523fBab1");
/// Canonical OP Stack / Base L1 `GasPriceOracle` predeploy.
const BASE_GAS_PRICE_ORACLE: Address = address!("0x420000000000000000000000000000000000000F");

/// Returns the canonical wrapped-native WETH9 contract address for `chain`.
#[must_use]
const fn canonical_weth_for_chain(chain: Chain) -> Address {
    match chain {
        Chain::EthereumMainnet => MAINNET_WETH,
        Chain::Base | Chain::Optimism => BASE_WETH,
        Chain::ArbitrumOne => ARBITRUM_WETH,
    }
}

// Deterministic non-repeating local witness addresses used ONLY when simulating offline without a
// live eRPC fork (guaranteed disjoint from held-out addresses and manifest proxy entries).
const DEFAULT_SIM_SENDER: Address = address!("0x7a93c4e28b1f6d045e39a7c12d84f06b91e52a38");
const DEFAULT_SIM_COINBASE: Address = address!("0x4d18f7b02c95e3a618d40f2b7c6e91a38504d2f9");
const LOCAL_SIM_GUARD: Address = address!("0x5c84d2a93f17e6b084a29c51d7f30e68b421a9c7");

fn json_bytes_ok_response(bytes: Bytes) -> Response {
    let mut resp = (StatusCode::OK, bytes).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    resp
}

/// A successful compiler result already carries the complete sorted diagnostic envelope.
/// A failed compile or an entry without its program still needs the ordinary compile path.
fn render_cached_compile(
    state: &ApiState,
    key: &CompileCacheKey,
    path: &str,
    source: &str,
) -> Option<Bytes> {
    let cached = state.get_cached_compile(key)?;
    if let Some(bytes) = cached.miette_json_bytes() {
        return Some(bytes);
    }
    let program = cached.program.as_deref()?;
    let rendered = SourceFile::new(FileId(0), path, source)
        .ok()
        .map(|sf| render_envelope(&program.diagnostics, &sf, RenderTheme::UnicodeNoColor));
    let response =
        CompileResponse::from_compile_parts(Some(program), &program.diagnostics, source, rendered);
    Some(state.attach_compile_miette_json(key, CachedCompileArtifact::miette_bytes(&response)))
}

fn compile_and_cache_json(
    state: &ApiState,
    cache_key: Option<CompileCacheKey>,
    req: CompileRequest,
    mode: CompileMode,
) -> Bytes {
    let path = req.path.as_deref().unwrap_or("strategy.hcl");
    if req.render_miette
        && let Some(key) = cache_key.as_ref()
        && let Some(body) = render_cached_compile(state, key, path, &req.source)
    {
        return body;
    }
    let render_mode = if req.render_miette {
        MietteRenderMode::UnicodeNoColor
    } else {
        MietteRenderMode::Disabled
    };
    let bindings_bytes = input_bindings_bytes(&req.input_bindings);
    let outcome = if req.input_bindings.is_empty() {
        compile_str(
            path,
            req.source.as_str(),
            Some(state.runtime().registry()),
            state.base_compile_options(mode),
        )
    } else {
        let opts = state.compile_options_with_bindings(mode, req.input_bindings);
        compile_str(
            path,
            req.source.as_str(),
            Some(state.runtime().registry()),
            &opts,
        )
    };

    let contracts_dir = state.base_compile_options(mode).contracts_dir.as_deref();
    let live_file_dep =
        outcome_has_live_file_dependencies(&outcome, req.source.as_str(), contracts_dir);
    let Some(cache_key) = cache_key.filter(|_| !live_file_dep) else {
        let rendered = if render_mode == MietteRenderMode::UnicodeNoColor
            && !outcome.diagnostics.diagnostics.is_empty()
        {
            SourceFile::new(FileId(0), path, req.source.as_str())
                .ok()
                .map(|sf| render_envelope(&outcome.diagnostics, &sf, RenderTheme::UnicodeNoColor))
        } else {
            None
        };
        let resp = CompileResponse::from_outcome(&outcome, req.source.as_str(), rendered);
        return serde_json::to_vec(&resp).map_or_else(|_| Bytes::from_static(b"{}"), Bytes::from);
    };

    if let Some(existing) = state.get_cached_compile(&cache_key) {
        if render_mode == MietteRenderMode::UnicodeNoColor {
            if let Some(already) = existing.miette_json_bytes() {
                return already;
            }
            let src = req.source.as_str();
            let rendered = if outcome.diagnostics.diagnostics.is_empty() {
                None
            } else {
                SourceFile::new(FileId(0), path, src).ok().map(|sf| {
                    render_envelope(&outcome.diagnostics, &sf, RenderTheme::UnicodeNoColor)
                })
            };
            let resp_m = CompileResponse::from_outcome(&outcome, src, rendered);
            let bytes = CachedCompileArtifact::miette_bytes(&resp_m);
            return state.attach_compile_miette_json(&cache_key, bytes);
        }
        return Bytes::clone(&existing.response_no_miette_json);
    }

    if req.source.len().saturating_add(bindings_bytes) > MAX_COMPILE_CACHE_ENTRY_BYTES {
        let rendered = if render_mode == MietteRenderMode::UnicodeNoColor
            && !outcome.diagnostics.diagnostics.is_empty()
        {
            SourceFile::new(FileId(0), path, req.source.as_str())
                .ok()
                .map(|sf| render_envelope(&outcome.diagnostics, &sf, RenderTheme::UnicodeNoColor))
        } else {
            None
        };
        let resp = CompileResponse::from_outcome(&outcome, req.source.as_str(), rendered);
        return serde_json::to_vec(&resp).map_or_else(|_| Bytes::from_static(b"{}"), Bytes::from);
    }

    let artifact = Arc::new(CachedCompileArtifact::from_outcome(
        outcome,
        path,
        req.source.as_str(),
        bindings_bytes,
        render_mode,
    ));
    let out_bytes = if render_mode == MietteRenderMode::UnicodeNoColor {
        artifact
            .miette_json_bytes()
            .unwrap_or_else(|| Bytes::clone(&artifact.response_no_miette_json))
    } else {
        Bytes::clone(&artifact.response_no_miette_json)
    };
    let _ = state.insert_cached_compile(cache_key, artifact);
    out_bytes
}

/// Compiles an HCL strategy via `POST /v1/compile`,
/// returning `ProgramId`, structured `miette`-compatible diagnostics with spans, positions,
/// IR actions, and concrete `contract_calls`.
///
/// # Errors
///
/// Returns [`ApiError::BadRequest`] when `source` is empty or `mode` is invalid.
#[utoipa::path(
    post,
    path = "/v1/compile",
    tag = "strategy",
    request_body = CompileRequest,
    responses(
        (status = 200, description = "Compilation outcome with ProgramId, diagnostics, positions, actions, and contract_calls", body = CompileResponse),
        (status = 400, description = "Invalid compilation request", body = ProblemDetailsDto)
    )
)]
pub async fn post_compile(
    State(state): State<ApiState>,
    ext: Option<Extension<TraceContext>>,
    session_ext: Option<Extension<AuthenticatedSession>>,
    Json(req): Json<CompileRequest>,
) -> Result<Response, ApiError> {
    let started = Instant::now();
    let trace_id = extract_trace_id(ext.as_ref());
    let session_key =
        session_ext.map_or_else(|| String::from("unscoped"), |Extension(s)| s.session_key);
    let instance = String::from("/v1/compile");

    if req.source.trim().is_empty() {
        return Err(ApiError::BadRequest {
            diag_code: DiagCode::E0001,
            title: "Empty HCL Source",
            detail: String::from("`source` must contain non-empty HCL strategy text"),
            instance,
            trace_id,
        });
    }

    let mode = parse_compile_mode(req.mode.as_deref(), &instance, &trace_id)?;
    let path_str = req.path.as_deref().unwrap_or("strategy.hcl");
    let cache_key =
        (!state.compile_may_read_live_files(req.source.as_str(), &req.input_bindings, mode)).then(
            || {
                state.compile_cache_key(
                    session_key.as_str(),
                    path_str,
                    req.source.as_str(),
                    &req.input_bindings,
                    mode,
                )
            },
        );
    let cached_body = || {
        let cached = state.get_cached_compile(cache_key.as_ref()?)?;
        if req.render_miette {
            cached.miette_json_bytes()
        } else {
            Some(Bytes::clone(&cached.response_no_miette_json))
        }
    };
    if let Some(bytes) = cached_body() {
        let elapsed_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        state.metrics().record_hcl_compile(elapsed_us);
        return Ok(json_bytes_ok_response(bytes));
    }

    let permit = state
        .acquire_cpu_permit()
        .await
        .ok_or_else(|| ApiError::Internal {
            diag_code: DiagCode::E8001,
            detail: String::from("API CPU work queue unavailable"),
            instance: String::from(instance.as_str()),
            trace_id: String::from(trace_id.as_str()),
        })?;
    // A worker may have populated this entry while we waited for a CPU slot.
    let body_bytes = if let Some(bytes) = cached_body() {
        bytes
    } else {
        let worker_state = state.share();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            compile_and_cache_json(&worker_state, cache_key, req, mode)
        })
        .await
        .map_err(|err| ApiError::Internal {
            diag_code: DiagCode::E8001,
            detail: format!("HCL compilation worker failed: {err}"),
            instance,
            trace_id,
        })?
    };

    let elapsed_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
    state.metrics().record_hcl_compile(elapsed_us);

    Ok(json_bytes_ok_response(body_bytes))
}

fn plan_compile_error(
    diagnostics: Vec<hpm_domain::Diagnostic>,
    instance: String,
    trace_id: String,
) -> ApiError {
    ApiError::Unprocessable {
        diag_code: diagnostics.first().map_or(DiagCode::E0001, |d| d.code),
        title: "HCL Compilation Failed During Planning",
        detail: format!(
            "strategy failed compilation with {} diagnostic(s)",
            diagnostics.len()
        ),
        instance,
        trace_id,
        diagnostics,
    }
}

/// Flow DAG planning & convex routing endpoint (`POST /v1/plan`).
///
/// Compiles strategy HCL + runs 5-pass `FlowPlanner` + optional `ConvexRouter` via
/// `HpmRuntime::plan_and_route`, returning waves, atomic bundles, cross-chain async boundaries,
/// optimization savings, and a dual-valuation preview (`can_approve: false` until REVM simulation!).
///
/// # Errors
///
/// Returns [`ApiError::BadRequest`] on invalid inputs or [`ApiError::Unprocessable`] when HCL
/// compilation or Flow DAG planning fails.
#[utoipa::path(
    post,
    path = "/v1/plan",
    tag = "strategy",
    request_body = PlanRequest,
    responses(
        (status = 200, description = "Planned execution Flow DAG with waves, atomic bundles, and async boundaries", body = PlanApiResponse),
        (status = 400, description = "Invalid planning request", body = ProblemDetailsDto),
        (status = 422, description = "HCL compilation or Flow DAG planning failed", body = ProblemDetailsDto)
    )
)]
#[expect(
    clippy::too_many_lines,
    reason = "orchestrates HCL compilation, FlowPlanner 5-pass DAG optimization, dual-valuation preview, plan caching, and SSE emission"
)]
pub async fn post_plan(
    State(state): State<ApiState>,
    ext: Option<Extension<TraceContext>>,
    session_ext: Option<Extension<AuthenticatedSession>>,
    Json(req): Json<PlanRequest>,
) -> Result<Json<Arc<PlanApiResponse>>, ApiError> {
    let started = Instant::now();
    let trace_id = extract_trace_id(ext.as_ref());
    let session_key =
        session_ext.map_or_else(|| String::from("unscoped"), |Extension(s)| s.session_key);
    let instance = String::from("/v1/plan");

    if req.source.trim().is_empty() {
        return Err(ApiError::BadRequest {
            diag_code: DiagCode::E0001,
            title: "Empty HCL Source",
            detail: String::from("`source` must contain non-empty HCL strategy text"),
            instance,
            trace_id,
        });
    }

    let permit = state
        .acquire_cpu_permit()
        .await
        .ok_or_else(|| ApiError::Internal {
            diag_code: DiagCode::E8001,
            detail: String::from("API CPU work queue unavailable"),
            instance: String::from(instance.as_str()),
            trace_id: String::from(trace_id.as_str()),
        })?;
    let worker_state = state.share();
    let err_instance = String::from(instance.as_str());
    let err_trace_id = String::from(trace_id.as_str());
    let response =
        tokio::task::spawn_blocking(move || -> Result<Arc<PlanApiResponse>, ApiError> {
            let _permit = permit;
            let state = worker_state;
            let path = req.path.as_deref().unwrap_or("strategy.hcl");
            let bindings_bytes = input_bindings_bytes(&req.input_bindings);
            let cache_key = (!state.compile_may_read_live_files(
                req.source.as_str(),
                &req.input_bindings,
                CompileMode::Check,
            ))
            .then(|| {
                state.compile_cache_key(
                    session_key.as_str(),
                    path,
                    req.source.as_str(),
                    &req.input_bindings,
                    CompileMode::Check,
                )
            });
            let cached = cache_key
                .as_ref()
                .and_then(|key| state.get_cached_compile(key));
            if let Some(diagnostics) = cached
                .as_deref()
                .and_then(CachedCompileArtifact::failure_diagnostics)
            {
                return Err(plan_compile_error(diagnostics, instance, trace_id));
            }
            let vacant_key = cache_key.filter(|_| cached.is_none());
            let (program, input_bindings, initial_diagnostics) = if let Some(cached) = &cached
                && let Some(prog) = cached.plan_program()
            {
                // Successful compilation stores the same canonical warnings and notes in
                // the program and the outcome. Give each plan its own copy for the planner.
                let diagnostics = Vec::from(prog.diagnostics.diagnostics.as_slice());
                (prog, req.input_bindings, diagnostics)
            } else {
                let (outcome, input_bindings) = if req.input_bindings.is_empty() {
                    let outcome = compile_str(
                        path,
                        req.source.as_str(),
                        Some(state.runtime().registry()),
                        state.base_compile_options(CompileMode::Check),
                    );
                    (outcome, req.input_bindings)
                } else {
                    let opts =
                        state.compile_options_with_bindings(CompileMode::Check, req.input_bindings);
                    let outcome = compile_str(
                        path,
                        req.source.as_str(),
                        Some(state.runtime().registry()),
                        &opts,
                    );
                    (outcome, opts.input_bindings)
                };
                if outcome.diagnostics.has_errors() {
                    return Err(plan_compile_error(
                        outcome.diagnostics.diagnostics,
                        instance,
                        trace_id,
                    ));
                }
                let contracts_dir = state
                    .base_compile_options(CompileMode::Check)
                    .contracts_dir
                    .as_deref();
                let reusable = cache_key.is_some()
                    && outcome.diagnostics.diagnostics.is_empty()
                    && !outcome_has_live_file_dependencies(
                        &outcome,
                        req.source.as_str(),
                        contracts_dir,
                    )
                    && req.source.len().saturating_add(bindings_bytes)
                        <= MAX_COMPILE_CACHE_ENTRY_BYTES;
                if reusable && let Some(key) = vacant_key {
                    let (artifact, program) = CachedCompileArtifact::with_program(
                        outcome,
                        path,
                        req.source.as_str(),
                        bindings_bytes,
                        MietteRenderMode::Disabled,
                    );
                    let Some(prog) = program else {
                        return Err(ApiError::Unprocessable {
                            diag_code: DiagCode::E0001,
                            title: "HCL Compilation Produced No Program",
                            detail: String::from("compiler returned no CompiledProgram"),
                            instance,
                            trace_id,
                            diagnostics: Vec::new(),
                        });
                    };
                    let _ = state.insert_cached_compile(key, Arc::new(artifact));
                    (prog, input_bindings, Vec::new())
                } else {
                    let Some(prog) = outcome.program.map(Arc::new) else {
                        return Err(ApiError::Unprocessable {
                            diag_code: DiagCode::E0001,
                            title: "HCL Compilation Produced No Program",
                            detail: String::from("compiler returned no CompiledProgram"),
                            instance,
                            trace_id,
                            diagnostics: outcome.diagnostics.diagnostics,
                        });
                    };
                    if reusable && let Some(cached) = &cached {
                        cached.remember_plan_program(&prog);
                    }
                    (prog, input_bindings, outcome.diagnostics.diagnostics)
                }
            };

            let target = if let Some(raw_backend) = req.backend.as_deref() {
                let Some(parsed) = parse_execution_target_label(raw_backend) else {
                    return Err(ApiError::BadRequest {
                        diag_code: DiagCode::E1003,
                        title: "Unsupported Execution Backend",
                        detail: format!("unrecognized backend `{raw_backend}`"),
                        instance,
                        trace_id,
                    });
                };
                parsed
            } else {
                program.workspace.default_backend
            };

            let async_strategy = if let Some(raw_async) = req.async_strategy.as_deref() {
                parse_async_strategy(raw_async, &instance, &trace_id)?
            } else {
                program.workspace.async_strategy
            };

            let sender = if let Some(raw_sender) = req.sender.as_deref() {
                parse_evm_address(raw_sender, "sender", &instance, &trace_id)?
            } else {
                program
                    .workspace
                    .default_owner
                    .unwrap_or(DEFAULT_SIM_SENDER)
            };
            let executor = if target == ExecutionTarget::RawCalldata {
                sender
            } else if let Some(raw_exec) = req.executor.as_deref() {
                parse_evm_address(raw_exec, "executor", &instance, &trace_id)?
            } else if target == ExecutionTarget::Multicall3
                && program
                    .ir
                    .graph
                    .nodes()
                    .iter()
                    .any(|node| matches!(node.op, IrOp::Swap { .. }))
            {
                sender
            } else {
                CANONICAL_MULTICALL3
            };

            let base_currency = program
                .workspace
                .base_currency
                .unwrap_or_else(|| state.runtime().config().base_currency);
            let mut planner_cfg = FlowPlannerConfig::new(base_currency);
            planner_cfg.async_strategy = async_strategy;
            // Provide non-zero balance reservations for declared positions/chains so offline planning
            // produces a full Flow DAG preview without spuriously tripping E6005 before RPC hydration.
            for chain in Chain::ALL {
                let _ = planner_cfg
                    .observed_balances
                    .insert((chain, sender, AssetId::native(chain)), u128::MAX / 4);
                let _ = planner_cfg
                    .observed_balances
                    .insert((chain, sender, base_currency), u128::MAX / 4);
            }
            for asset_def in program.assets.values() {
                let _ = planner_cfg.observed_balances.insert(
                    (asset_def.asset_id.chain, sender, asset_def.asset_id),
                    u128::MAX / 4,
                );
            }

            // Both branches above use untouched compile_str output, either fresh or
            // shared by the private compile cache. Reuse its ID only here. The public
            // plan cache used by simulation can contain caller-supplied programs.
            let plan_error = |err| {
                map_runtime_error(
                    err,
                    String::from(instance.as_str()),
                    String::from(trace_id.as_str()),
                )
            };
            let mut arena = hpm_flow::FlowDagArena::from_action_graph(
                &program.ir.graph,
                target,
                sender,
                executor,
            )
            .map_err(|err| plan_error(err.into()))?;
            // Match PlanInput::for_backend even for nodes with an explicit IR target.
            for vertex in arena.vertices_mut() {
                vertex.target = target;
            }

            let has_compile_diagnostics = !initial_diagnostics.is_empty();
            let planned = state
                .runtime()
                .plan_and_route(PlanAndRouteRequest {
                    input: PlanInput::Arena(arena.with_program_id(program.program_id)),
                    planner_config: Some(planner_cfg),
                    initial_diagnostics,
                    route_request: None,
                    pool_snapshot: None,
                })
                .map_err(plan_error)?;

            #[cfg(test)]
            tests::assert_plan_program_id(&program, planned.plan.program_id);

            let preview_dv = DualValuationDto::from_domain(&DualValuation {
                base_currency,
                mark_outcome: ValuationOutcome::Unpriced,
                unwind_outcome: ValuationOutcome::Unpriced,
                onchain_mark_base: None,
                swap_realizable_base: None,
                joint_realizable_base: None,
                inefficiency_gap_base: None,
                inefficiency_gap_bps: None,
                friction_breakdown: FrictionBreakdown {
                    slippage_base: String::from("0"),
                    protocol_exit_fees_base: String::from("0"),
                    gas_cost_base: String::from("0"),
                    unexplained_leak_base: String::from("0"),
                },
                status: InefficiencyStatus::Incomplete,
                completeness: ValuationCompleteness::Partial,
            });

            let response = Arc::new(PlanApiResponse::from_domain(
                &planned.plan.response,
                program.program_id,
                preview_dv,
                Some(req.source.as_str()),
            ));

            let plan_id_str = String::from(response.plan_id.as_str());
            let wave_count = response.wave_count;
            let bundle_count = response.dag.atomic_bundles.len();
            let boundary_count = response.dag.async_boundaries.len();

            state.cache_plan(
                session_key.as_str(),
                plan_id_str.as_str(),
                CachedPlan {
                    path: String::from(path),
                    source: req.source,
                    input_bindings,
                    sender,
                    executor,
                    backend: target,
                    async_strategy,
                    base_currency,
                    program_id: program.program_id,
                    program: if has_compile_diagnostics {
                        None
                    } else {
                        Some(program)
                    },
                },
            );

            let elapsed_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
            state.metrics().record_plan(elapsed_us);
            let _ = state.publish_session_event(
                session_key.as_str(),
                "plan.created",
                Some(plan_id_str),
                None,
                serde_json::json!({
                    "wave_count": wave_count,
                    "atomic_bundle_count": bundle_count,
                    "async_boundary_count": boundary_count
                }),
            );

            Ok(response)
        })
        .await
        .map_err(|err| ApiError::Internal {
            diag_code: DiagCode::E8001,
            detail: format!("strategy planning worker failed: {err}"),
            instance: err_instance,
            trace_id: err_trace_id,
        })??;

    Ok(Json(response))
}

/// Synchronous Stage-1 compile + mandate + Flow DAG planning artifacts prepared off Tokio's
/// async reactor workers before live RPC reads and local REVM execution.
#[expect(
    clippy::struct_excessive_bools,
    reason = "captures independent backend, guard, and routing flags produced by compile/plan stage"
)]
struct PreparedSimPlan {
    raw_source: Option<String>,
    cached_plan: Option<Arc<CachedPlan>>,
    custom_rpc: Option<(Url, Arc<ErpcClient>)>,
    nonce: Option<u64>,
    validity_secs: Option<u64>,
    program: Arc<CompiledProgram>,
    planned: hpm_runtime::PlanAndRouteOutput,
    bundle_id: u32,
    bundle_wave: u16,
    required_boundaries: Vec<hpm_domain::BoundaryId>,
    lowering_calls: Vec<LoweringCall>,
    target_selectors: BTreeMap<Address, Vec<[u8; 4]>>,
    total_native_value: U256,
    routed: bool,
    plan_id: hpm_domain::PlanId,
    effective_target: ExecutionTarget,
    raw: bool,
    needs_guard: bool,
    sim_chain: Chain,
    mandate: RiskMandate,
    sender: Address,
    executor: Address,
    target_address: Address,
    makina: Option<hpm_lowering::MakinaContext>,
    delta_math: Option<Address>,
    base_currency: AssetId,
    base_decimals: u8,
    explicit_guard_addr: Option<Address>,
    guard_address: Address,
    bytecodes: LocalSimBytecodes,
}

fn unknown_plan_error(plan_id: &str, instance: String, trace_id: String) -> ApiError {
    ApiError::NotFound {
        detail: format!("plan `{plan_id}` not found in server plan cache"),
        instance,
        trace_id,
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "synchronous CPU-bound compile, mandate resolution, FlowPlanner 5-pass DAG planning, and bundle translation executed on blocking pool"
)]
fn prepare_simulation_plan_blocking(
    state: &ApiState,
    session_key: &str,
    req: SimulateRequest,
    cached_plan: Option<Arc<CachedPlan>>,
    instance: String,
    trace_id: String,
) -> Result<PreparedSimPlan, ApiError> {
    let SimulateRequest {
        source: raw_source,
        path: req_path,
        input_bindings,
        plan_id: req_plan_id,
        chain: req_chain,
        backend: req_backend,
        sender: req_sender,
        executor: req_executor,
        makina_context,
        delta_math: req_delta_math,
        nonce,
        validity_secs,
        rpc_url,
        guard_address: req_guard_address,
        max_slippage_bps,
        max_drain_bps,
    } = req;

    let (path_ref, source_ref, cached_bindings) = if let Some(src) = raw_source.as_deref() {
        (req_path.as_deref().unwrap_or("strategy.hcl"), src, None)
    } else if let Some(cached) = cached_plan.as_deref() {
        (
            cached.path.as_str(),
            cached.source.as_str(),
            Some(&cached.input_bindings),
        )
    } else {
        return Err(ApiError::BadRequest {
            diag_code: DiagCode::E1003,
            title: "Missing Simulation Input",
            detail: String::from("provide either `source` (HCL) or `plan_id` from POST /v1/plan"),
            instance,
            trace_id,
        });
    };

    let (program, initial_diagnostics): (Arc<CompiledProgram>, Vec<hpm_domain::Diagnostic>) =
        if raw_source.is_none()
            && let Some(cached) = cached_plan.as_deref()
            && let Some(cached_program) = cached.program.as_ref()
        {
            (Arc::clone(cached_program), Vec::new())
        } else if let Some(bindings) = cached_bindings
            && !state.compile_may_read_live_files(source_ref, bindings, CompileMode::Check)
            && let Some(artifact) = state.get_cached_compile(&state.compile_cache_key(
                session_key,
                path_ref,
                source_ref,
                bindings,
                CompileMode::Check,
            ))
            && artifact.has_diagnostics
            && let Some(program) = &artifact.program
        {
            // Plans with compiler warnings omit their program. Only a successful, matching
            // private compile can supply the original warnings for this fresh simulation.
            let diagnostics = Vec::from(program.diagnostics.diagnostics.as_slice());
            (Arc::clone(program), diagnostics)
        } else {
            let outcome = if !input_bindings.is_empty() {
                let opts = state.compile_options_with_bindings(CompileMode::Check, input_bindings);
                compile_str(
                    path_ref,
                    source_ref,
                    Some(state.runtime().registry()),
                    &opts,
                )
            } else if let Some(bindings_ref) = cached_bindings.filter(|b| !b.is_empty()) {
                let mut restored = BTreeMap::new();
                for (k, v) in bindings_ref {
                    let _ = restored.insert(String::from(k.as_str()), String::from(v.as_str()));
                }
                let opts = state.compile_options_with_bindings(CompileMode::Check, restored);
                compile_str(
                    path_ref,
                    source_ref,
                    Some(state.runtime().registry()),
                    &opts,
                )
            } else {
                compile_str(
                    path_ref,
                    source_ref,
                    Some(state.runtime().registry()),
                    state.base_compile_options(CompileMode::Check),
                )
            };
            if outcome.diagnostics.has_errors() {
                return Err(ApiError::Unprocessable {
                    diag_code: outcome
                        .diagnostics
                        .diagnostics
                        .first()
                        .map_or(DiagCode::E0001, |d| d.code),
                    title: "HCL Compilation Failed Before Simulation",
                    detail: format!(
                        "strategy failed compilation with {} diagnostic(s)",
                        outcome.diagnostics.diagnostics.len()
                    ),
                    instance,
                    trace_id,
                    diagnostics: outcome.diagnostics.diagnostics,
                });
            }
            let Some(compiled_program) = outcome.program else {
                return Err(ApiError::Unprocessable {
                    diag_code: DiagCode::E0001,
                    title: "HCL Compilation Produced No Program",
                    detail: String::from("compiler returned no CompiledProgram"),
                    instance,
                    trace_id,
                    diagnostics: outcome.diagnostics.diagnostics,
                });
            };
            // A file read by the source can have changed since. That is another plan.
            if raw_source.is_none()
                && let Some(cached) = cached_plan.as_deref()
                && let Some(plan_id) = req_plan_id.as_deref()
                && cached.program_id != compiled_program.program_id
            {
                return Err(unknown_plan_error(plan_id, instance, trace_id));
            }
            (Arc::new(compiled_program), outcome.diagnostics.diagnostics)
        };

    // 2. Honor explicit backend override, cached plan backend, or workspace `default_backend`
    //    strictly (never silently substitute Multicall3!).
    let requested_target = if let Some(raw_backend) = req_backend.as_deref() {
        let Some(parsed) = parse_execution_target_label(raw_backend) else {
            return Err(ApiError::BadRequest {
                diag_code: DiagCode::E1003,
                title: "Unrecognized Execution Backend",
                detail: format!("unrecognized backend `{raw_backend}`"),
                instance,
                trace_id,
            });
        };
        if let Some(ref cached) = cached_plan
            && cached.backend != parsed
        {
            return Err(ApiError::BadRequest {
                diag_code: DiagCode::E1003,
                title: "Conflicting Simulation Backend",
                detail: format!(
                    "requested backend `{parsed:?}` conflicts with cached plan backend `{:?}`",
                    cached.backend
                ),
                instance,
                trace_id,
            });
        }
        parsed
    } else if let Some(ref cached) = cached_plan {
        cached.backend
    } else {
        program.workspace.default_backend
    };
    let effective_target = requested_target;
    let raw = effective_target == ExecutionTarget::RawCalldata;
    let vm = matches!(
        effective_target,
        ExecutionTarget::Weiroll | ExecutionTarget::Makina { .. }
    );
    let has_swaps = program
        .ir
        .graph
        .nodes()
        .iter()
        .any(|node| matches!(node.op, IrOp::Swap { .. }));

    let target_chain = if let Some(raw_chain) = req_chain.as_deref() {
        let Some(parsed) = parse_chain_param(raw_chain) else {
            return Err(ApiError::BadRequest {
                diag_code: DiagCode::E1003,
                title: "Unsupported Chain",
                detail: format!("unrecognized chain `{raw_chain}`"),
                instance,
                trace_id,
            });
        };
        parsed
    } else {
        program
            .contract_calls
            .first()
            .map(|c| c.chain)
            .or_else(|| {
                program
                    .ir
                    .graph
                    .nodes()
                    .iter()
                    .find(|node| matches!(node.op, IrOp::Swap { .. }))
                    .map(|node| node.chain)
            })
            .or_else(|| program.positions.first().map(|p| p.chain))
            .unwrap_or(Chain::EthereumMainnet)
    };
    let sim_chain = target_chain;

    // Resolve and validate governing risk mandate (runtime config intersected with compiled HCL
    // `risk_mandate` blocks plus optional tighter request caps) fail-closed before planning or RPC.
    let mandate = resolve_simulation_mandate(
        &state.runtime().config().mandate,
        &program,
        sim_chain,
        MandateCapOverrides {
            max_slippage_bps,
            max_drain_bps,
        },
        instance.as_str(),
        trace_id.as_str(),
    )?;

    let sender = if let Some(raw_sender) = req_sender.as_deref() {
        let parsed = parse_evm_address(raw_sender, "sender", &instance, &trace_id)?;
        if let Some(ref cached) = cached_plan
            && cached.sender != parsed
        {
            return Err(ApiError::BadRequest {
                diag_code: DiagCode::E1003,
                title: "Conflicting Simulation Sender",
                detail: format!(
                    "requested sender `{parsed:#x}` conflicts with cached plan sender `{:#x}`",
                    cached.sender
                ),
                instance,
                trace_id,
            });
        }
        parsed
    } else if let Some(ref cached) = cached_plan {
        cached.sender
    } else {
        program
            .workspace
            .default_owner
            .unwrap_or(DEFAULT_SIM_SENDER)
    };
    let explicit_executor = req_executor
        .as_deref()
        .map(|addr| parse_evm_address(addr, "executor", &instance, &trace_id))
        .transpose()?;
    if let Some(executor) = explicit_executor
        && cached_plan
            .as_ref()
            .is_some_and(|cached| cached.executor != executor)
    {
        return Err(ApiError::BadRequest {
            diag_code: DiagCode::E1003,
            title: "Conflicting Simulation Executor",
            detail: String::from("executor conflicts with the cached plan"),
            instance,
            trace_id,
        });
    }
    let executor = if raw {
        sender
    } else {
        explicit_executor
            .or_else(|| cached_plan.as_ref().map(|cached| cached.executor))
            .unwrap_or(if has_swaps && !vm {
                sender
            } else {
                CANONICAL_MULTICALL3
            })
    };
    if vm && (executor == CANONICAL_MULTICALL3 || req_guard_address.is_none()) {
        return Err(ApiError::BadRequest {
            diag_code: DiagCode::E1003,
            title: "Missing VM Deployment",
            detail: String::from("VM simulation requires a deployed executor and guard_address"),
            instance,
            trace_id,
        });
    }
    let needs_guard = !(raw || has_swaps && !vm && executor == sender);
    let makina: Option<hpm_lowering::MakinaContext> = makina_context
        .map(serde_json::from_value)
        .transpose()
        .map_err(|err| ApiError::BadRequest {
            diag_code: DiagCode::E1003,
            title: "Invalid Makina Context",
            detail: err.to_string(),
            instance: String::from(instance.as_str()),
            trace_id: String::from(trace_id.as_str()),
        })?;
    let target_address = match makina.as_ref().map(|context| &context.metadata) {
        Some(hpm_lowering::MakinaInstructionMetadata::MakinaX { module_address, .. }) => {
            *module_address
        }
        _ => executor,
    };
    let delta_math = req_delta_math
        .as_deref()
        .map(|address| parse_evm_address(address, "delta_math", &instance, &trace_id))
        .transpose()?;
    let async_strategy = cached_plan
        .as_ref()
        .map_or(program.workspace.async_strategy, |cached| {
            cached.async_strategy
        });
    let plan_base_currency = cached_plan
        .as_ref()
        .map(|cached| cached.base_currency)
        .or(program.workspace.base_currency)
        .unwrap_or_else(|| state.runtime().config().base_currency);
    let base_currency = if plan_base_currency.chain == sim_chain {
        plan_base_currency
    } else {
        AssetId::native(sim_chain)
    };
    let base_decimals = program
        .assets
        .values()
        .find(|a| a.asset_id == base_currency)
        .map(|a| a.decimals)
        .or_else(|| crate::handlers::portfolio::canonical_token_decimals(sim_chain, base_currency))
        .unwrap_or(18);

    if program.contract_calls.is_empty() && !has_swaps {
        return Err(ApiError::Unprocessable {
            diag_code: DiagCode::E1003,
            title: "Strategy Contains Zero Lowerable Calls",
            detail: String::from(
                "strategy declares zero concrete `call` blocks; refusing to fabricate synthetic value-moving transactions",
            ),
            instance,
            trace_id,
            diagnostics: Vec::new(),
        });
    }

    // Plan via HpmRuntime::plan_and_route preserving identical cached parameters so `plan_id`
    // reproduces deterministically when invoked by `plan_id`.
    let mut planner_cfg = FlowPlannerConfig::new(plan_base_currency);
    planner_cfg.async_strategy = async_strategy;
    for c in Chain::ALL {
        let _ = planner_cfg
            .observed_balances
            .insert((c, sender, AssetId::native(c)), u128::MAX / 4);
        let _ = planner_cfg
            .observed_balances
            .insert((c, sender, plan_base_currency), u128::MAX / 4);
    }
    for asset_def in program.assets.values() {
        let _ = planner_cfg.observed_balances.insert(
            (asset_def.asset_id.chain, sender, asset_def.asset_id),
            u128::MAX / 4,
        );
    }
    let planned = state
        .runtime()
        .plan_and_route(PlanAndRouteRequest {
            input: PlanInput::for_backend(&program, effective_target, sender, executor).map_err(
                |e| {
                    map_runtime_error(
                        e,
                        String::from(instance.as_str()),
                        String::from(trace_id.as_str()),
                    )
                },
            )?,
            planner_config: Some(planner_cfg),
            initial_diagnostics,
            route_request: None,
            pool_snapshot: None,
        })
        .map_err(|e| {
            map_runtime_error(
                e,
                String::from(instance.as_str()),
                String::from(trace_id.as_str()),
            )
        })?;

    // Require a single unambiguous Wave 0 bundle on `sim_chain` and reject multi-bundle Wave 0,
    // multi-chain, or Wave 1+ plans fail-closed so extra calls can NEVER be collapsed into Wave 0
    // bundle 0 (`FC-07`).
    let selected_bundle = select_single_wave0_bundle(
        &planned.plan.response.dag.atomic_bundles,
        sim_chain,
        &instance,
        &trace_id,
    )?;
    let bundle_id = selected_bundle.bundle_id;
    let bundle_wave = selected_bundle.wave;
    let mut required_boundaries = Vec::with_capacity(selected_bundle.required_boundaries.len());
    for &bid in &selected_bundle.required_boundaries {
        required_boundaries.push(bid);
    }

    // Translate ONLY the selected Wave 0 bundle's member calls (in exact bundle node order),
    // failing closed on empty call lists, cross-chain calls, missing selectors, or dynamic SSA args!
    let translated = translate_bundle_compiled_calls(
        &program,
        selected_bundle,
        sim_chain,
        &instance,
        &trace_id,
    )?;
    let lowering_calls = translated.calls;
    let mut target_selectors = translated.target_selectors;
    if needs_guard && executor != CANONICAL_MULTICALL3 {
        target_selectors.entry(executor).or_default();
        target_selectors.entry(target_address).or_default();
    }
    let total_native_value = translated.total_native_value;
    let routed = hpm_runtime::compiled_bundle_swaps(&program, selected_bundle)
        .next()
        .is_some();
    let plan_id = planned.plan.response.plan_id;

    let explicit_guard_addr = if let Some(raw_guard) = req_guard_address.as_deref() {
        Some(parse_evm_address(
            raw_guard,
            "guard_address",
            &instance,
            &trace_id,
        )?)
    } else {
        None
    };
    let guard_address = explicit_guard_addr.unwrap_or(LOCAL_SIM_GUARD);
    let bytecodes = decode_embedded_local_sim_bytecodes(&instance, &trace_id)?;
    let custom_rpc = if let Some(raw_rpc) = rpc_url.as_deref() {
        let parsed = parse_and_validate_loopback_sim_rpc(state, raw_rpc, &instance, &trace_id)?;
        let client = build_sim_erpc_for_url(state, &parsed, sim_chain, &instance, &trace_id)?;
        Some((parsed, client))
    } else {
        None
    };

    Ok(PreparedSimPlan {
        raw_source,
        cached_plan,
        custom_rpc,
        nonce,
        validity_secs,
        program,
        planned,
        bundle_id,
        bundle_wave,
        required_boundaries,
        lowering_calls,
        target_selectors,
        total_native_value,
        routed,
        plan_id,
        effective_target,
        raw,
        needs_guard,
        sim_chain,
        mandate,
        sender,
        executor,
        target_address,
        makina,
        delta_math,
        base_currency,
        base_decimals,
        explicit_guard_addr,
        guard_address,
        bytecodes,
    })
}

/// Concrete lowering & local REVM 43 certification endpoint (`POST /v1/simulate`).
///
/// Lowers a strategy into concrete executable bytes with a mandatory terminal
/// `HpmPostConditionGuard` (`FC-10`), executes 100% local REVM 43 via
/// `HpmRuntime::lower_and_simulate`, computes `ClaimGraph` deduplicated NAV and `DualValuation`,
/// and caches the sealed unsigned EIP-1559 payloads for `POST /v1/execute`.
///
/// # Errors
///
/// Returns [`ApiError::BadRequest`] on invalid parameters, [`ApiError::NotFound`] if `plan_id`
/// is unknown, or [`ApiError::Unprocessable`] when compilation, lowering, or simulation fails.
#[utoipa::path(
    post,
    path = "/v1/simulate",
    tag = "strategy",
    request_body = SimulateRequest,
    responses(
        (status = 200, description = "Local REVM 43 SimulationReport, SimulationCertificate, ClaimGraph, DualValuation, and guard pin receipts", body = SimulateResponse),
        (status = 400, description = "Invalid simulation request", body = ProblemDetailsDto),
        (status = 404, description = "Referenced plan_id not found", body = ProblemDetailsDto),
        (status = 422, description = "Compilation, lowering, or simulation failure", body = ProblemDetailsDto)
    )
)]
#[expect(
    clippy::too_many_lines,
    reason = "orchestrates full compile -> plan -> lower with HpmPostConditionGuard -> local REVM 43 -> ClaimGraph -> cache unsigned EIP-1559 payload"
)]
pub async fn post_simulate(
    State(state): State<ApiState>,
    ext: Option<Extension<TraceContext>>,
    session_ext: Option<Extension<AuthenticatedSession>>,
    Json(req): Json<SimulateRequest>,
) -> Result<Json<Arc<SimulateResponse>>, ApiError> {
    let started = Instant::now();
    let trace_id = extract_trace_id(ext.as_ref());
    let session_key =
        session_ext.map_or_else(|| String::from("unscoped"), |Extension(s)| s.session_key);
    let instance = String::from("/v1/simulate");

    // 1. Resolve source/plan inputs first so cached plan parameters (backend, sender, executor,
    //    async_strategy, base_currency) are preserved verbatim when simulating by `plan_id`.
    //    Borrow `path`, `source`, and `input_bindings` directly without copying cached strings.
    let cached_plan = if let Some(src) = req.source.as_deref() {
        if src.trim().is_empty() {
            return Err(ApiError::BadRequest {
                diag_code: DiagCode::E0001,
                title: "Empty HCL Source",
                detail: String::from("`source` must not be empty"),
                instance,
                trace_id,
            });
        }
        None
    } else if let Some(plan_id) = req.plan_id.as_deref() {
        let Some(cached) = state.get_plan(session_key.as_str(), plan_id) else {
            return Err(unknown_plan_error(plan_id, instance, trace_id));
        };
        if !req.input_bindings.is_empty() && req.input_bindings != cached.input_bindings {
            return Err(ApiError::BadRequest {
                diag_code: DiagCode::E1003,
                title: "Conflicting Simulation Input Bindings",
                detail: format!(
                    "`input_bindings` supplied with `plan_id` `{plan_id}` conflict with the bindings cached by POST /v1/plan; omit `input_bindings` to reuse the planned bindings or pass `source` directly"
                ),
                instance,
                trace_id,
            });
        }
        Some(cached)
    } else {
        return Err(ApiError::BadRequest {
            diag_code: DiagCode::E1003,
            title: "Missing Simulation Input",
            detail: String::from("provide either `source` (HCL) or `plan_id` from POST /v1/plan"),
            instance,
            trace_id,
        });
    };

    // Offload synchronous HCL compilation, mandate tightening, and 5-pass Flow DAG planning to
    // Tokio's blocking pool behind the bounded CPU work queue so async reactor workers stay free
    // for `/healthz`, SSE heartbeats, and concurrent RPC I/O.
    let plan_permit = state
        .acquire_cpu_permit()
        .await
        .ok_or_else(|| ApiError::Internal {
            diag_code: DiagCode::E8001,
            detail: String::from("API CPU work queue unavailable"),
            instance: String::from(instance.as_str()),
            trace_id: String::from(trace_id.as_str()),
        })?;
    let plan_state = state.share();
    let plan_instance = String::from(instance.as_str());
    let plan_trace_id = String::from(trace_id.as_str());
    let (prep, session_key) = tokio::task::spawn_blocking(move || {
        let _permit = plan_permit;
        prepare_simulation_plan_blocking(
            &plan_state,
            &session_key,
            req,
            cached_plan,
            plan_instance,
            plan_trace_id,
        )
        .map(|prep| (prep, session_key))
    })
    .await
    .map_err(|err| ApiError::Internal {
        diag_code: DiagCode::E8001,
        detail: format!("simulation planning worker failed: {err}"),
        instance: String::from(instance.as_str()),
        trace_id: String::from(trace_id.as_str()),
    })??;

    let now_secs = state.current_unix_secs();
    let validity_secs = prep.validity_secs.unwrap_or(120).clamp(15, 600);
    // The guard's runtime is the one guard artifact; its codehash is pinned beside it (§11.5).
    let guard_bytes: &'static [u8] = HPM_POST_CONDITION_GUARD_RUNTIME_CODE;
    let guard_hash = CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH;

    let server_erpc = state
        .runtime()
        .erpc()
        .filter(|e| e.config().endpoints().contains_key(&prep.sim_chain));

    // Pure async pinned RPC fan-out (1 RTT header + 1 concurrent RTT for all accounts, oracle
    // pricing, OP Stack oracle check, and gas quote). Holds NO CPU permit while waiting on I/O.
    let fetched_live = if let Some((_, ref custom_erpc)) = prep.custom_rpc {
        Some(
            fetch_live_sim_rpc_data(
                custom_erpc.as_ref(),
                &LiveRpcFetchParams {
                    chain: prep.sim_chain,
                    sender: prep.sender,
                    base_currency: prep.base_currency,
                    base_decimals: prep.base_decimals,
                    registry: state.runtime().registry(),
                    nonce_override: prep.nonce,
                    guard_address: prep.guard_address,
                    explicit_guard: prep.explicit_guard_addr.is_some(),
                    guard_hash,
                    fetch_gas_quote: !prep.routed,
                    target_selectors: &prep.target_selectors,
                    instance: &instance,
                    trace_id: &trace_id,
                },
            )
            .await?,
        )
    } else if let Some(ref erpc_arc) = server_erpc {
        Some(
            fetch_live_sim_rpc_data(
                erpc_arc.as_ref(),
                &LiveRpcFetchParams {
                    chain: prep.sim_chain,
                    sender: prep.sender,
                    base_currency: prep.base_currency,
                    base_decimals: prep.base_decimals,
                    registry: state.runtime().registry(),
                    nonce_override: prep.nonce,
                    guard_address: prep.guard_address,
                    explicit_guard: prep.explicit_guard_addr.is_some(),
                    guard_hash,
                    fetch_gas_quote: !prep.routed,
                    target_selectors: &prep.target_selectors,
                    instance: &instance,
                    trace_id: &trace_id,
                },
            )
            .await?,
        )
    } else {
        None
    };

    // Offload fork DB construction + pre-seeding (or offline witness assembly), concrete lowering,
    // local REVM 43 execution, and response assembly to Tokio's blocking pool behind the bounded
    // CPU work queue so Tokio async worker threads NEVER block on TLS initialization, OS thread
    // spawning, bytecode hashing, or EVM execution.
    let sim_permit = state
        .acquire_cpu_permit()
        .await
        .ok_or_else(|| ApiError::Internal {
            diag_code: DiagCode::E8001,
            detail: String::from("API CPU work queue unavailable"),
            instance: String::from(instance.as_str()),
            trace_id: String::from(trace_id.as_str()),
        })?;
    let worker_state = state.share();
    let err_instance = String::from(instance.as_str());
    let err_trace_id = String::from(trace_id.as_str());
    let sim_response = tokio::task::spawn_blocking(move || -> Result<Arc<SimulateResponse>, ApiError> {
        let _permit = sim_permit;
        let state = worker_state;
        let env_params = SimEnvParams {
            chain: prep.sim_chain,
            sender: prep.sender,
            nonce_override: prep.nonce,
            guard_address: prep.guard_address,
            needs_guard: prep.needs_guard,
            use_multicall: prep.executor == CANONICAL_MULTICALL3,
            guard_bytes,
            guard_hash,
            multicall3_bytes: &prep.bytecodes.multicall3,
            weth9_bytes: &prep.bytecodes.weth9,
            target_selectors: &prep.target_selectors,
            now_secs,
            instance: &instance,
            trace_id: &trace_id,
        };
        let sim_env = if let Some(live_data) = fetched_live {
            let fork_builder = if let Some((ref parsed_url, _)) = prep.custom_rpc {
                LiveForkBuilder::CustomLoopbackUrl {
                    state: &state,
                    url: parsed_url,
                }
            } else {
                LiveForkBuilder::ServerRuntime(state.runtime())
            };
            finalize_live_or_offline_sim_env(fork_builder, &env_params, live_data)?
        } else {
            prepare_offline_witness_env(&env_params)?
        };

        let header = sim_env.header;
        let expires_at = header.timestamp.max(now_secs).saturating_add(validity_secs);
        let simulation_mode = sim_env.simulation_mode;
        let guard_verified_onchain = sim_env.guard_verified_onchain;

        // Emit BalanceFloorChecks ONLY from explicit HCL post-conditions or swap min-outs — NEVER
        // inject a blanket `WETH >= total_native_value` floor on >=2-call bundles, which reverts any
        // wrap-and-supply/swap bundle that forwards its WETH (`#588` P0 #4).
        let guard_bundle = PostConditionBundle {
            deadline: U256::from(expires_at),
            codeChecks: sim_env.guard_code_checks,
            balanceFloors: Vec::new(),
            ..PostConditionBundle::default()
        };

        let routing_rpc = prep
            .custom_rpc
            .as_ref()
            .map(|(_, erpc)| erpc)
            .or(server_erpc.as_ref());
        let gas_quote = sim_env.gas_quote;
        let max_priority = gas_quote.map_or(0, |quote| quote.priority_fee_wei);
        let max_fee = header
            .base_fee_per_gas
            .saturating_mul(2)
            .saturating_add(max_priority);

        // B1: Insert ONLY the base-currency identity price (`1:1`), exact mathematical 1:1 ETH/WETH
        // identity when `base_currency` is canonical WETH on `sim_chain`, plus verified onchain
        // AaveV3Oracle quotes fetched at the pinned block (`sim_env.canonical_prices`). NEVER assign
        // arbitrary tracked ERC-20 targets a fabricated `1:1` price in base currency!
        let weth_for_chain = canonical_weth_for_chain(prep.sim_chain);
        let mut asset_prices = sim_env.canonical_prices;
        let _ = asset_prices.insert(prep.base_currency, AssetBasePrice::one());
        if prep.base_currency == AssetId::erc20(prep.sim_chain, weth_for_chain) {
            let _ = asset_prices
                .entry(AssetId::native(prep.sim_chain))
                .or_insert_with(AssetBasePrice::one);
        }
        let mut allowed_recipients = BTreeSet::new();
        let _ = allowed_recipients.insert(prep.sender);
        let _ = allowed_recipients.insert(prep.executor);
        let _ = allowed_recipients.insert(prep.guard_address);
        let mut tracked_balances = Vec::new();
        for &addr in sim_env.verified_codehashes.keys() {
            let _ = allowed_recipients.insert(addr);
            if addr != CANONICAL_MULTICALL3
                && addr != prep.guard_address
                && addr != prep.executor
                && addr != prep.target_address
            {
                tracked_balances.push(TrackedBalanceQuery {
                    account: prep.sender,
                    token: addr,
                });
                tracked_balances.push(TrackedBalanceQuery {
                    account: prep.executor,
                    token: addr,
                });
            }
        }

        let gas_limit = if prep.routed {
            2_000_000
        } else {
            estimate_bundle_gas_limit(&prep.lowering_calls)
        };
        let lowering_req = LoweringRequest {
            bundle_id: prep.bundle_id,
            program_id: prep.planned.plan.program_id,
            wave: prep.bundle_wave,
            required_boundaries: prep.required_boundaries,
            chain: prep.sim_chain,
            target: prep.effective_target,
            sender: prep.sender,
            executor: prep.executor,
            target_address: prep.target_address,
            native_value: prep.total_native_value,
            nonce: sim_env.nonce,
            max_fee_per_gas: max_fee,
            max_priority_fee_per_gas: max_priority,
            gas_limit,
            block_ref: header.to_block_ref(),
            verified_codehashes: sim_env.verified_codehashes,
            verified_impl_codehashes: BTreeMap::new(),
            sealed_code_pins: sim_env.sealed_code_pins,
            mandate_hash: prep.mandate.canonical_hash(),
            expires_at_unix_secs: expires_at,
            atomicity: if prep.raw {
                AtomicityRequirement::SequentialAllowed
            } else {
                AtomicityRequirement::AtomicSingleTx
            },
            calls: prep.lowering_calls,
            post_condition_guard: (prep.needs_guard && !prep.routed)
                .then(|| build_post_condition_guard_spec(prep.guard_address, &guard_bundle)),
            makina: prep.makina,
        };

        let lowering_policy = LoweringPolicy {
            erc20_return_policy: SafeErc20ReturnPolicy::RecordManifestForPostVerification,
            post_condition_guard_policy: if prep.raw {
                hpm_lowering::PostConditionGuardPolicy::AllowUnguardedSequential
            } else {
                hpm_lowering::PostConditionGuardPolicy::MandatoryForStateChanges
            },
            ..LoweringPolicy::default()
        };

        let sim_context = SimulationContextInput {
            plan_id: prep.plan_id,
            header,
            block_mode: SimulationBlockMode::HistoricalReplay,
            beneficiary: DEFAULT_SIM_COINBASE,
            prevrandao: header.prevrandao.unwrap_or(b256!(
                "0x5e1a9d74b2c8f6039a5e1d74c2b8f3067d4a9e15b2c8603f5e9d4a1b2c7086f3"
            )),
            base_l1_fee_config: sim_env.base_l1_fee_config,
            mandate: prep.mandate,
            base_currency: Some(prep.base_currency),
            postcondition_enforcement: Some(if prep.needs_guard {
                PostConditionEnforcement::MandatoryForStateChanging
            } else {
                PostConditionEnforcement::AllowUnguardedDryRun
            }),
            registry_enforcement: Some(RegistryEnforcement::RequireManifestForCertification),
            contract_checks: Vec::new(),
            tracked_balances,
            tracked_allowances: Vec::new(),
            allowed_spenders: BTreeSet::new(),
            allowed_recipients,
            managed_accounts: BTreeSet::new(),
            void_return_erc20_allowlist: hpm_sim::default_void_return_erc20_allowlist(
                prep.sim_chain,
            ),
            expected_safe_module: None,
            asset_prices,
            realizable_unwind_override_base: None,
            health_readings: Vec::new(),
            health_probes: Vec::new(),
            expected_outputs: Vec::new(),
            max_call_frames: None,
        };

        let runtime_error = |error| {
            map_runtime_error(
                error,
                String::from(instance.as_str()),
                String::from(trace_id.as_str()),
            )
        };
        let plan_id = prep.plan_id;
        let base_currency = prep.base_currency;
        let bundle_id = prep.bundle_id;
        let sender = prep.sender;
        let guard_address = prep.guard_address;
        let delta_math = prep.delta_math;
        let routed = prep.routed;
        let program = prep.program;
        let mut planned = prep.planned;

        let sim_out = if routed {
            let rpc = routing_rpc
                .filter(|_| simulation_mode == "live_fork")
                .map(Arc::clone)
                .ok_or_else(|| ApiError::Unprocessable {
                    diag_code: DiagCode::E7002,
                    title: "Routed Simulation Requires Live State",
                    detail: String::from("routed swaps require a live pinned REVM witness"),
                    instance: String::from(instance.as_str()),
                    trace_id: String::from(trace_id.as_str()),
                    diagnostics: Vec::new(),
                })?;
            let io = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|err| {
                    runtime_error(hpm_runtime::RuntimeError::InvalidRequest(
                        std::borrow::Cow::Owned(format!("cannot start pinned route worker: {err}")),
                    ))
                })?;
            let bundle = planned
                .plan
                .response
                .dag
                .atomic_bundles
                .iter()
                .find(|bundle| bundle.bundle_id == bundle_id);
            let validated = io
                .block_on(state.runtime().validate_live_routes(
                    hpm_runtime::LiveRouteRequest {
                        program: &program,
                        bundle,
                        route: None,
                        snapshot: None,
                        rpc: &rpc,
                        backend: sim_env.backend,
                        lowering: &lowering_req,
                        holder: sender,
                        vm: Some(hpm_lowering::SwapVmConfig {
                            guard: guard_address,
                            delta_math,
                        }),
                        simulation: &sim_context,
                        limit: hpm_routing::FinalistLimit::DEFAULT,
                    },
                ))
                .map_err(runtime_error)?;
            validated
                .into_winner(&mut planned.plan, now_secs)
                .map_err(runtime_error)?
        } else {
            // `ErpcForkDb` bridges cache misses through its own dedicated OS thread
            // (`mpsc::sync_channel`), so running inside `spawn_blocking` never invokes nested
            // `Handle::current().block_on(...)` on any Tokio runtime worker.
            state
                .runtime()
                .lower_and_simulate_with_gas_quote(
                    LowerAndSimulateRequest {
                        lowering_request: &lowering_req,
                        lowering_policy: Some(&lowering_policy),
                        backend: sim_env.backend,
                        sim_context,
                        accounting: None,
                        plan_output: Some(&mut planned.plan),
                        expected_approval_digest: None,
                        now_unix_secs: now_secs,
                    },
                    gas_quote,
                )
                .map_err(runtime_error)?
        };
        let source_ref = if let Some(src) = prep.raw_source.as_deref() {
            src
        } else if let Some(cached) = prep.cached_plan.as_deref() {
            cached.source.as_str()
        } else {
            ""
        };

        let execution_id_hex = format!("{:#x}", sim_out.sealed.execution_id.0);
        let approval_digest_hex = format!("{:#x}", sim_out.simulation.report.approval_digest);
        let suffix_start = approval_digest_hex.len().saturating_sub(6);
        let approval_digest_suffix =
            String::from(approval_digest_hex.get(suffix_start..).unwrap_or("000000"));

        let has_blocking_alert = sim_out
            .simulation
            .report
            .risk_alerts
            .iter()
            .any(|a| a.blocks_approval);
        let has_warning_alert = sim_out
            .simulation
            .report
            .risk_alerts
            .iter()
            .any(|a| a.severity == hpm_domain::AlertSeverity::Warning);
        let dual_val_dto = DualValuationDto::from_domain(sim_out.dual_valuation());
        let spread_bps = dual_val_dto.inefficiency_gap_bps;

        let blocked = !sim_out.simulation.report.success
            || has_blocking_alert
            || sim_out.simulation.report.certificate.is_none();
        let confirmation_tier = if blocked {
            "blocked_hazard"
        } else if has_warning_alert || spread_bps.is_some_and(|bps| bps > 100) {
            "tier_2_caution_digest"
        } else {
            "tier_1_clean"
        };

        let guard_pin_receipts = sim_out
            .sealed
            .bundle
            .postcondition_commitment
            .as_ref()
            .map_or_else(Vec::new, |pc| {
                vec![GuardPinReceiptDto {
                    guard_address: pc.guard_address.to_checksum(None),
                    mandatory_guard_call_index: pc.mandatory_guard_call_index,
                    checks_digest: format!("{:#x}", pc.checks_digest),
                    min_output_check_count: pc.min_output_check_count,
                    health_check_count: pc.health_check_count,
                    codehash_pin_count: pc.codehash_pin_count,
                    status: String::from(if sim_out.simulation.report.success {
                        "enforced_verified"
                    } else {
                        "failed_revert"
                    }),
                }]
            });

        let unsigned_txs: Vec<UnsignedEip1559TxDto> = sim_out
            .sealed
            .bundle
            .transactions
            .iter()
            .enumerate()
            .map(|(idx, tx)| {
                let data_slice = tx.data.as_ref();
                let calldata_blake3 = B256::from_slice(blake3::hash(data_slice).as_bytes());
                UnsignedEip1559TxDto {
                    tx_index: u32::try_from(idx).unwrap_or(u32::MAX),
                    chain_id: sim_out.sealed.bundle.chain.chain_id().0,
                    chain: String::from(sim_out.sealed.bundle.chain.slug()),
                    from: sim_out.sealed.bundle.sender.to_checksum(None),
                    to: tx.to.to_checksum(None),
                    nonce: tx.nonce,
                    value_wei: format!("{}", tx.value),
                    max_fee_per_gas_wei: format!("{}", sim_out.sealed.bundle.max_fee_per_gas),
                    max_priority_fee_per_gas_wei: format!(
                        "{}",
                        sim_out.sealed.bundle.max_priority_fee_per_gas
                    ),
                    gas_limit: sim_out.sealed.bundle.gas_limit,
                    data_hex: format!("0x{}", hex::encode(data_slice)),
                    calldata_blake3: format!("{calldata_blake3:#x}"),
                }
            })
            .collect();
        let unsigned_tx_count = unsigned_txs.len();

        let cert_dto = sim_out
            .simulation
            .report
            .certificate
            .as_ref()
            .map(SimulationCertificateDto::from_domain);
        let report_dto = SimulationReportDto::from_domain(&sim_out.simulation.report);
        let claim_graph_dto = sim_out.nav_summary.as_ref().map_or_else(
            || {
                let observed_mark = dual_val_dto.onchain_mark_base.as_deref().unwrap_or("0");
                let observed_realizable =
                    dual_val_dto.swap_realizable_base.as_deref().unwrap_or("0");
                let held_root_count = if sim_out.simulation.report.success {
                    sim_out
                        .simulation
                        .report
                        .token_deltas
                        .len()
                        .max(usize::from(dual_val_dto.onchain_mark_base.is_some()))
                } else {
                    0
                };
                ClaimGraphSummaryDto {
                    base_currency: format!("{base_currency}"),
                    held_root_count,
                    excluded_look_through_count: 0,
                    gross_mark_base: String::from(observed_mark),
                    gross_realizable_base: String::from(observed_realizable),
                    total_liabilities_base: String::from("0"),
                    net_mark_base: String::from(observed_mark),
                    net_realizable_base: String::from(observed_realizable),
                    capacity_haircut_base: String::from("0"),
                }
            },
            |nav| ClaimGraphSummaryDto::from_accounting(base_currency, nav),
        );

        let plan_preview_dv = DualValuationDto::from_domain(sim_out.dual_valuation());

        // STRICTLY FAIL-CLOSED EXECUTION GATE (`Blocker 1` / `FC-01` / `FC-10`):
        // ONLY live-fork simulations with an onchain-verified canonical HpmPostConditionGuard AND
        // zero blocking alerts are signable and cached as executable! Offline witness previews are
        // NEVER signable and NEVER cached in `executions`!
        let signable = !blocked && simulation_mode == "live_fork" && guard_verified_onchain;

        if signable && let Some(cert) = sim_out.simulation.report.certificate {
            state.cache_execution(
                session_key.as_str(),
                execution_id_hex.as_str(),
                CachedExecution {
                    execution_id: String::from(execution_id_hex.as_str()),
                    approval_digest: String::from(approval_digest_hex.as_str()),
                    approval_digest_suffix: String::from(approval_digest_suffix.as_str()),
                    confirmation_tier: String::from(confirmation_tier),
                    simulation_mode: String::from(simulation_mode),
                    guard_verified_onchain,
                    session_key: String::from(session_key.as_str()),
                    certificate: cert,
                    can_approve: true,
                    unsigned_txs,
                },
            );
        } else if !blocked {
            state.record_unverified_execution(
                session_key.as_str(),
                execution_id_hex.as_str(),
                format!(
                    "simulation ran in `{simulation_mode}` mode with guard_verified_onchain={guard_verified_onchain}; live RPC fork with onchain-verified HpmPostConditionGuard is mandatory before execution"
                ),
            );
        }

        let elapsed_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        let guard_outcome = if blocked {
            SimGuardOutcome::Blocked
        } else {
            SimGuardOutcome::Passed
        };
        state
            .metrics()
            .record_revm_sim(elapsed_us, spread_bps, guard_outcome);

        let plan_arc = Arc::new(PlanApiResponse::from_domain(
            &planned.plan.response,
            program.program_id,
            plan_preview_dv,
            Some(source_ref),
        ));

        let sim_response = Arc::new(SimulateResponse {
            schema_version: String::from(SCHEMA_VERSION),
            plan_id: format!("{:#x}", plan_id.0),
            execution_id: execution_id_hex,
            approval_digest: approval_digest_hex,
            approval_digest_suffix,
            confirmation_tier: String::from(confirmation_tier),
            simulation_mode: String::from(simulation_mode),
            guard_verified_onchain,
            can_approve: !blocked,
            signable,
            report: report_dto,
            certificate: cert_dto,
            dual_valuation: dual_val_dto,
            claim_graph: claim_graph_dto,
            guard_pin_receipts,
            unsigned_tx_count,
        });

        // Atomically record the latest session-scoped review snapshot for `GET /v1/review/latest`.
        state.set_latest_review(
            String::from(session_key.as_str()),
            LatestReviewRecord {
                plan: Arc::clone(&plan_arc),
                simulation: Arc::clone(&sim_response),
                simulation_mode: String::from(simulation_mode),
                guard_verified_onchain,
                passed: !blocked,
                recorded_at_unix_ms: now_unix_ms(),
            },
        );

        // Only now: a client that refetches the review on this event must not get the previous one.
        let _ = state.publish_session_event(
            session_key.as_str(),
            "simulation.completed",
            Some(String::from(sim_response.plan_id.as_str())),
            Some(String::from(sim_response.execution_id.as_str())),
            serde_json::json!({
                "execution_id": sim_response.execution_id,
                "approval_digest": sim_response.approval_digest,
                "confirmation_tier": confirmation_tier,
                "simulation_mode": simulation_mode,
                "guard_verified_onchain": guard_verified_onchain,
                "can_approve": !blocked,
                "signable": signable,
                "inefficiency_gap_bps": spread_bps
            }),
        );

        Ok(sim_response)
    })
    .await
    .map_err(|err| ApiError::Internal {
        diag_code: DiagCode::E7002,
        detail: format!("REVM simulation worker failed: {err}"),
        instance: err_instance,
        trace_id: err_trace_id,
    })??;

    Ok(Json(sim_response))
}

/// Read-only live review snapshot endpoint (`GET /v1/review/latest`).
///
/// Scoped strictly to the authenticated `X-HPM-Session` slot (`Major 1`). Returns
/// `{ "status": "empty", "passed": false, "signable": false, "plan": null, "simulation": null, ... }`
/// with HTTP `200` when no plan has been simulated yet in this session. Strictly fail-closed:
/// offline witness simulations ALWAYS report `signable = false` (`status = "preview_offline"`),
/// blocked simulations report `status = "blocked", passed = false, signable = false`, and expired
/// certificates report `status = "expired", signable = false` against `server_unix_secs`.
#[utoipa::path(
    get,
    path = "/v1/review/latest",
    tag = "strategy",
    responses(
        (status = 200, description = "Latest session-scoped simulated plan, certificate, and dual-valuation review snapshot (or empty state)", body = LatestReviewResponse)
    )
)]
pub async fn get_latest_review(
    State(state): State<ApiState>,
    session_ext: Option<Extension<AuthenticatedSession>>,
) -> Json<LatestReviewResponse> {
    let server_unix_secs = state.current_unix_secs();
    let session_key = session_ext
        .as_ref()
        .map_or("unscoped", |Extension(s)| s.session_key.as_str());
    let Some(latest) = state.latest_review(session_key) else {
        return Json(LatestReviewResponse {
            schema_version: String::from(SCHEMA_VERSION),
            status: String::from("empty"),
            passed: false,
            signable: false,
            simulation_mode: None,
            guard_verified_onchain: false,
            server_unix_secs,
            plan: None,
            simulation: None,
            recorded_at_unix_ms: None,
        });
    };

    let cert_unexpired = latest
        .simulation
        .certificate
        .as_ref()
        .is_some_and(|cert| server_unix_secs < cert.expires_at_unix_secs);
    let passed = latest.passed && latest.simulation.can_approve && latest.simulation.report.success;
    let verified_live = latest.simulation_mode == "live_fork" && latest.guard_verified_onchain;
    let signable = passed && verified_live && cert_unexpired;
    let status = if !passed {
        "blocked"
    } else if !cert_unexpired {
        "expired"
    } else if !verified_live {
        "preview_offline"
    } else {
        "ready"
    };

    Json(LatestReviewResponse {
        schema_version: String::from(SCHEMA_VERSION),
        status: String::from(status),
        passed,
        signable,
        simulation_mode: Some(String::from(latest.simulation_mode.as_str())),
        guard_verified_onchain: latest.guard_verified_onchain,
        server_unix_secs,
        plan: Some(Arc::clone(&latest.plan)),
        simulation: Some(Arc::clone(&latest.simulation)),
        recorded_at_unix_ms: Some(latest.recorded_at_unix_ms),
    })
}

#[derive(Serialize)]
struct DiffResponseView<'a> {
    schema_version: &'static str,
    program_id: &'a str,
    to_create: usize,
    to_update: usize,
    to_destroy: usize,
    unchanged: usize,
    entries: &'a [PositionDiffEntryDto],
    diagnostics: &'a DiagnosticEnvelopeDto,
}

fn diff_compile_error(
    diagnostics: Vec<hpm_domain::Diagnostic>,
    instance: String,
    trace_id: String,
) -> ApiError {
    ApiError::Unprocessable {
        diag_code: diagnostics.first().map_or(DiagCode::E0001, |d| d.code),
        title: "HCL Compilation Failed During Diff",
        detail: format!(
            "target strategy failed compilation with {} diagnostic(s)",
            diagnostics.len()
        ),
        instance,
        trace_id,
        diagnostics,
    }
}

/// Terraform-style live vs target state diff (`POST /v1/diff`).
///
/// # Errors
///
/// Returns [`ApiError::BadRequest`] when `source` is empty or [`ApiError::Unprocessable`] when HCL
/// compilation fails.
#[utoipa::path(
    post,
    path = "/v1/diff",
    tag = "strategy",
    request_body = DiffRequest,
    responses(
        (status = 200, description = "Terraform-style position diff against live or observed state", body = DiffResponse),
        (status = 400, description = "Invalid diff request", body = ProblemDetailsDto),
        (status = 422, description = "HCL compilation failed", body = ProblemDetailsDto)
    )
)]
#[expect(
    clippy::too_many_lines,
    reason = "compiles desired HCL positions, resolves pre-indexed or explicit observed state, runs hpm_flow::reconcile_positions, and serializes Terraform-style deltas"
)]
pub async fn post_diff(
    State(state): State<ApiState>,
    ext: Option<Extension<TraceContext>>,
    session_ext: Option<Extension<AuthenticatedSession>>,
    Json(req): Json<DiffRequest>,
) -> Result<Response, ApiError> {
    let trace_id = extract_trace_id(ext.as_ref());
    let session_key =
        session_ext.map_or_else(|| String::from("unscoped"), |Extension(s)| s.session_key);
    let instance = String::from("/v1/diff");

    if req.source.trim().is_empty() {
        return Err(ApiError::BadRequest {
            diag_code: DiagCode::E0001,
            title: "Empty HCL Source",
            detail: String::from("`source` must contain non-empty HCL strategy text"),
            instance,
            trace_id,
        });
    }

    let permit = state
        .acquire_cpu_permit()
        .await
        .ok_or_else(|| ApiError::Internal {
            diag_code: DiagCode::E8001,
            detail: String::from("API CPU work queue unavailable"),
            instance: String::from(instance.as_str()),
            trace_id: String::from(trace_id.as_str()),
        })?;
    let worker_state = state.share();
    let err_instance = String::from(instance.as_str());
    let err_trace_id = String::from(trace_id.as_str());
    tokio::task::spawn_blocking(move || -> Result<Response, ApiError> {
        let _permit = permit;
        let path = req.path.as_deref().unwrap_or("strategy.hcl");
        let bindings_bytes = input_bindings_bytes(&req.input_bindings);
        let cache_key = (!worker_state.compile_may_read_live_files(
            req.source.as_str(),
            &req.input_bindings,
            CompileMode::Check,
        ))
        .then(|| {
            worker_state.compile_cache_key(
                session_key.as_str(),
                path,
                req.source.as_str(),
                &req.input_bindings,
                CompileMode::Check,
            )
        });
        let cached = cache_key
            .as_ref()
            .and_then(|key| worker_state.get_cached_compile(key));
        if let Some(diagnostics) = cached
            .as_deref()
            .and_then(CachedCompileArtifact::failure_diagnostics)
        {
            return Err(diff_compile_error(diagnostics, instance, trace_id));
        }
        // Preserve existing entries and their lazily rendered diagnostics.
        let vacant_key = cache_key.filter(|_| cached.is_none());
        let (program, response) = if let Some(cached) = cached
            && let Some(response) = &cached.diff_response
        {
            (
                cached.program.as_ref().map(Arc::clone),
                Arc::clone(response),
            )
        } else {
            let outcome = if req.input_bindings.is_empty() {
                compile_str(
                    path,
                    req.source.as_str(),
                    Some(worker_state.runtime().registry()),
                    worker_state.base_compile_options(CompileMode::Check),
                )
            } else {
                let opts = worker_state
                    .compile_options_with_bindings(CompileMode::Check, req.input_bindings);
                compile_str(
                    path,
                    req.source.as_str(),
                    Some(worker_state.runtime().registry()),
                    &opts,
                )
            };
            if outcome.diagnostics.has_errors() {
                return Err(diff_compile_error(
                    outcome.diagnostics.diagnostics,
                    instance,
                    trace_id,
                ));
            }
            let contracts_dir = worker_state
                .base_compile_options(CompileMode::Check)
                .contracts_dir
                .as_deref();
            if let Some(key) = vacant_key
                && !outcome_has_live_file_dependencies(&outcome, req.source.as_str(), contracts_dir)
                && req.source.len().saturating_add(bindings_bytes) <= MAX_COMPILE_CACHE_ENTRY_BYTES
            {
                let artifact = Arc::new(CachedCompileArtifact::from_outcome(
                    outcome,
                    path,
                    req.source.as_str(),
                    bindings_bytes,
                    MietteRenderMode::Disabled,
                ));
                let Some(response) = artifact.diff_response.as_ref().map(Arc::clone) else {
                    return Err(ApiError::Unprocessable {
                        diag_code: DiagCode::E0001,
                        title: "HCL Compilation Produced No Program",
                        detail: String::from("compiler returned no CompiledProgram"),
                        instance,
                        trace_id,
                        diagnostics: Vec::new(),
                    });
                };
                let program = artifact.program.as_ref().map(Arc::clone);
                let _ = worker_state.insert_cached_compile(key, artifact);
                (program, response)
            } else {
                let Some(prog) = outcome.program.map(Arc::new) else {
                    return Err(ApiError::Unprocessable {
                        diag_code: DiagCode::E0001,
                        title: "HCL Compilation Produced No Program",
                        detail: String::from("compiler returned no CompiledProgram"),
                        instance,
                        trace_id,
                        diagnostics: outcome.diagnostics.diagnostics,
                    });
                };
                let diag_dto = DiagnosticEnvelopeDto::from_domain(
                    &outcome.diagnostics,
                    Some(req.source.as_str()),
                );
                let response = crate::state::CompileDiff {
                    program_id: prog.program_id,
                    diagnostics: diag_dto,
                    compact: None,
                };
                (Some(prog), Arc::new(response))
            }
        };

        let owned;
        let desired = if let Some(compact) = &response.compact {
            &compact.desired
        } else if let Some(program) = program.as_deref() {
            owned = DesiredPositions::build(program);
            &owned
        } else {
            return Err(ApiError::Internal {
                diag_code: DiagCode::E8001,
                detail: String::from("missing typed diff inputs"),
                instance,
                trace_id,
            });
        };
        let desired_specs = &desired.specs;
        let desired_meta: std::collections::HashMap<_, _> = desired_specs
            .iter()
            .zip(&desired.labels)
            .map(|(spec, meta)| (spec.position_id.as_str(), meta))
            .collect();
        let program_id = format!("{:#x}", response.program_id.0);
        let diagnostics = &response.diagnostics;
        if let Some(explicit) = req.observed_positions.as_deref() {
            let mut explicit_dedup: BTreeMap<&str, (&ObservedPositionInput, U256)> =
                BTreeMap::new();
            for item in explicit {
                if PositionId::new(item.position_id.as_str()).is_err() {
                    continue;
                }
                let amount =
                    U256::from_str_radix(item.receipt_amount_raw.trim(), 10).unwrap_or(U256::ZERO);
                let _ = explicit_dedup.insert(item.position_id.as_str(), (item, amount));
            }
            let mut matched_observed = Vec::with_capacity(desired_specs.len());
            for spec in desired_specs {
                if let Some(&(_, amount)) = explicit_dedup.get(spec.position_id.as_str())
                    && let Ok(pos_id) = PositionId::new(spec.position_id.as_str())
                {
                    matched_observed.push(ObservedPositionState {
                        position_id: pos_id,
                        observed_amount: Known::Known(amount),
                        params_hash: B256::ZERO,
                    });
                }
            }
            let report = reconcile_positions(desired_specs, &matched_observed, 0);
            let mut entries =
                Vec::with_capacity(report.diffs.len().saturating_add(explicit_dedup.len()));
            let mut counts = DiffSummaryCounts::default();
            append_reconciled_diff_entries(&report.diffs, &desired_meta, &mut entries, &mut counts);
            for (obs_id, (item, obs_val)) in &explicit_dedup {
                if !desired_meta.contains_key(obs_id) && !obs_val.is_zero() {
                    counts.to_destroy = counts.to_destroy.saturating_add(1);
                    entries.push(PositionDiffEntryDto {
                        position_id: String::from(*obs_id),
                        symbol: String::from("-"),
                        change_kind: String::from("destroy"),
                        chain: String::from(item.chain.as_str()),
                        protocol: String::from(item.protocol.as_str()),
                        receipt_asset: String::from(item.receipt_asset.as_str()),
                        observed_raw: format!("{obs_val}"),
                        desired_raw: String::from("0"),
                        delta_raw_signed: format!("-{obs_val}"),
                    });
                }
            }
            serde_json::to_vec(&DiffResponseView {
                schema_version: SCHEMA_VERSION,
                program_id: program_id.as_str(),
                to_create: counts.to_create,
                to_update: counts.to_update,
                to_destroy: counts.to_destroy,
                unchanged: counts.unchanged,
                entries: entries.as_slice(),
                diagnostics,
            })
            .map(Bytes::from)
            .map(json_bytes_ok_response)
            .map_err(|err| ApiError::Internal {
                diag_code: DiagCode::E8001,
                detail: format!("failed serializing diff response: {err}"),
                instance,
                trace_id,
            })
        } else {
            let observed_index = worker_state.observed_position_index();
            let mut matched_observed = Vec::with_capacity(desired_specs.len());
            let mut excluded_non_zero_slots = Vec::with_capacity(desired_specs.len());
            for spec in desired_specs {
                if let Some(&idx) = observed_index.by_id.get(spec.position_id.as_str())
                    && let Some(obs) = observed_index.sorted_entries.get(idx)
                    && let Ok(pos_id) = PositionId::new(obs.position_id.as_ref())
                {
                    if let Some(slot) = obs.non_zero_slot {
                        excluded_non_zero_slots.push(slot);
                    }
                    matched_observed.push(ObservedPositionState {
                        position_id: pos_id,
                        observed_amount: Known::Known(obs.amount),
                        params_hash: B256::ZERO,
                    });
                }
            }
            let report = reconcile_positions(desired_specs, &matched_observed, 0);
            let mut desired_entries = Vec::with_capacity(report.diffs.len());
            let mut counts = DiffSummaryCounts::default();
            append_reconciled_diff_entries(
                &report.diffs,
                &desired_meta,
                &mut desired_entries,
                &mut counts,
            );

            // Collect contiguous non-zero destroy JSON ranges in O(D log D) instead of scanning
            // all N observed positions (`<= D + 1` bulk `memcpy` chunks!).
            excluded_non_zero_slots.sort_unstable();
            excluded_non_zero_slots.dedup();
            let total_non_zero = observed_index.non_zero_len();
            let mut destroyed_ranges: Vec<Bytes> =
                Vec::with_capacity(excluded_non_zero_slots.len().saturating_add(1));
            let mut destroyed_bytes = 0usize;
            let mut cursor = 0usize;
            for &skip_slot in &excluded_non_zero_slots {
                if skip_slot > cursor
                    && let Some(chunk) = observed_index.destroy_json_range(cursor, skip_slot)
                {
                    counts.to_destroy = counts
                        .to_destroy
                        .saturating_add(skip_slot.saturating_sub(cursor));
                    destroyed_bytes = destroyed_bytes.saturating_add(chunk.len());
                    destroyed_ranges.push(chunk);
                }
                cursor = skip_slot.saturating_add(1);
            }
            if total_non_zero > cursor
                && let Some(chunk) = observed_index.destroy_json_range(cursor, total_non_zero)
            {
                counts.to_destroy = counts
                    .to_destroy
                    .saturating_add(total_non_zero.saturating_sub(cursor));
                destroyed_bytes = destroyed_bytes.saturating_add(chunk.len());
                destroyed_ranges.push(chunk);
            }

            encode_diff_response_json(
                program_id.as_str(),
                counts,
                &desired_entries,
                destroyed_ranges,
                destroyed_bytes,
                observed_index.destroy_json_capacity,
                diagnostics,
            )
            .map_err(|err| ApiError::Internal {
                diag_code: DiagCode::E8001,
                detail: format!("failed serializing diff response: {err}"),
                instance,
                trace_id,
            })
        }
    })
    .await
    .map_err(|err| ApiError::Internal {
        diag_code: DiagCode::E8001,
        detail: format!("strategy diff worker failed: {err}"),
        instance: err_instance,
        trace_id: err_trace_id,
    })?
}

#[derive(Debug)]
pub(crate) struct DesiredPositions {
    specs: Vec<DesiredPositionSpec>,
    labels: Vec<(String, String)>,
}

impl DesiredPositions {
    pub(crate) fn build(program: &CompiledProgram) -> Self {
        let desired_targets = derive_desired_position_targets(program);
        let mut desired_specs: Vec<DesiredPositionSpec> =
            Vec::with_capacity(program.positions.len());
        let mut labels = Vec::with_capacity(program.positions.len());

        for pos in &program.positions {
            let proto = pos.protocol.unwrap_or(ProtocolId::Weth);
            let proto_label = pos
                .protocol_slug
                .as_deref()
                .map_or_else(|| format!("{proto}"), String::from);
            let Ok(pid) = PositionId::new(pos.id.as_str()) else {
                continue;
            };
            let target_amount = desired_targets
                .get(pos.id.as_str())
                .copied()
                .unwrap_or(U256::ZERO);
            labels.push((proto_label, format!("{}", pos.receipt_asset)));
            desired_specs.push(DesiredPositionSpec {
                position_id: pid,
                chain: pos.chain,
                protocol: proto,
                asset: pos.receipt_asset,
                target_amount,
                hysteresis_amount: U256::ZERO,
                params_hash: B256::ZERO,
            });
        }

        Self {
            specs: desired_specs,
            labels,
        }
    }

    pub(crate) fn heap_bytes(&self) -> usize {
        let bytes = self
            .specs
            .capacity()
            .saturating_mul(size_of::<DesiredPositionSpec>())
            .saturating_add(
                self.labels
                    .capacity()
                    .saturating_mul(size_of::<(String, String)>()),
            );
        self.specs
            .iter()
            .zip(&self.labels)
            .fold(bytes, |total, (spec, (protocol, asset))| {
                total
                    .saturating_add(spec.position_id.as_str().len())
                    .saturating_add(protocol.capacity())
                    .saturating_add(asset.capacity())
            })
    }
}

#[derive(Clone, Copy, Default)]
struct DiffSummaryCounts {
    to_create: usize,
    to_update: usize,
    to_destroy: usize,
    unchanged: usize,
}

fn append_reconciled_diff_entries(
    diffs: &[hpm_flow::PositionDiff],
    desired_meta: &std::collections::HashMap<&str, &(String, String)>,
    entries: &mut Vec<PositionDiffEntryDto>,
    counts: &mut DiffSummaryCounts,
) {
    for diff in diffs {
        let obs_val = diff.observed_amount.unwrap_or(U256::ZERO);
        let des_val = diff.target_amount;
        let delta_raw_signed = if des_val >= obs_val {
            format!("+{}", des_val.saturating_sub(obs_val))
        } else {
            format!("-{}", obs_val.saturating_sub(des_val))
        };
        let (symbol, kind) = match diff.change {
            PositionChangeKind::Create => {
                counts.to_create = counts.to_create.saturating_add(1);
                ("+", "create")
            }
            PositionChangeKind::Increase => {
                counts.to_update = counts.to_update.saturating_add(1);
                ("~", "increase")
            }
            PositionChangeKind::Decrease => {
                counts.to_update = counts.to_update.saturating_add(1);
                ("~", "decrease")
            }
            PositionChangeKind::UpdateInPlace => {
                counts.to_update = counts.to_update.saturating_add(1);
                ("~", "update_in_place")
            }
            PositionChangeKind::Destroy => {
                counts.to_destroy = counts.to_destroy.saturating_add(1);
                ("-", "destroy")
            }
            PositionChangeKind::NoOp => {
                counts.unchanged = counts.unchanged.saturating_add(1);
                ("=", "unchanged")
            }
        };
        let (proto_label, asset_label) = desired_meta.get(diff.position_id.as_str()).map_or_else(
            || (format!("{}", diff.protocol), String::from("unknown")),
            |(p, a)| (String::from(p.as_str()), String::from(a.as_str())),
        );
        entries.push(PositionDiffEntryDto {
            position_id: String::from(diff.position_id.as_str()),
            symbol: String::from(symbol),
            change_kind: String::from(kind),
            chain: String::from(diff.chain.slug()),
            protocol: proto_label,
            receipt_asset: asset_label,
            observed_raw: format!("{obs_val}"),
            desired_raw: format!("{des_val}"),
            delta_raw_signed,
        });
    }
}

fn encode_diff_response_json(
    program_id: &str,
    counts: DiffSummaryCounts,
    desired_entries: &[PositionDiffEntryDto],
    destroyed_ranges: Vec<Bytes>,
    destroyed_bytes: usize,
    arena_capacity: usize,
    diagnostics: &DiagnosticEnvelopeDto,
) -> Result<Response, std::io::Error> {
    // Avoid pinning large allocations for small or sparse replies, and
    // avoid turning a fragmented response into many small socket writes.
    let share = destroyed_bytes >= 64 * 1024
        && destroyed_bytes.saturating_mul(2) >= arena_capacity
        && destroyed_ranges.len() <= 128;
    let cap = 256usize
        .saturating_add(desired_entries.len().saturating_mul(256))
        .saturating_add(if share { 0 } else { destroyed_bytes });
    let mut out = Vec::with_capacity(cap);
    out.extend_from_slice(br#"{"schema_version":"#);
    serde_json::to_writer(&mut out, SCHEMA_VERSION).map_err(std::io::Error::other)?;
    out.extend_from_slice(br#","program_id":"#);
    serde_json::to_writer(&mut out, program_id).map_err(std::io::Error::other)?;
    write!(
        &mut out,
        r#","to_create":{},"to_update":{},"to_destroy":{},"unchanged":{},"entries":["#,
        counts.to_create, counts.to_update, counts.to_destroy, counts.unchanged
    )?;
    let mut wrote_any = false;
    for entry in desired_entries {
        if wrote_any {
            out.push(b',');
        }
        serde_json::to_writer(&mut out, entry).map_err(std::io::Error::other)?;
        wrote_any = true;
    }
    let mut parts = Vec::new();
    if share {
        parts.reserve(destroyed_ranges.len().saturating_add(2));
        parts.push(Bytes::from(core::mem::take(&mut out)));
    }
    for mut chunk in destroyed_ranges {
        // Every chunk starts with a leading comma, except at the very start of the list.
        if !wrote_any && chunk.first() == Some(&b',') {
            chunk = chunk.slice(1..);
        }
        if share {
            parts.push(chunk);
        } else {
            out.extend_from_slice(&chunk);
        }
        wrote_any = true;
    }
    out.extend_from_slice(br#"],"diagnostics":"#);
    serde_json::to_writer(&mut out, diagnostics).map_err(std::io::Error::other)?;
    out.push(b'}');
    if !share {
        return Ok(json_bytes_ok_response(Bytes::from(out)));
    }
    parts.push(Bytes::from(out));
    let len = parts.iter().map(Bytes::len).sum::<usize>();
    let stream = stream::iter(parts.into_iter().map(Ok::<_, std::convert::Infallible>));
    let mut resp = axum::body::Body::from_stream(stream).into_response();
    resp.headers_mut()
        .insert(header::CONTENT_LENGTH, HeaderValue::from(len));
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    Ok(resp)
}

/// Canonical client-side unsigned-only signing guidance echoed by `POST /v1/execute`.
const UNSIGNED_SIGNING_INSTRUCTIONS: &str = "Sign each unsigned EIP-1559 transaction offline, with a hardware wallet (WalletConnect / EIP-1193 / EIP-712 QR), or via isolated CLI `hpm execute --approve-digest <approval_digest>`. Never transmit private keys over HTTP.";

/// Zero-copy borrowed serialization mirror of [`crate::dto::ApprovalVerificationMetadataDto`].
#[derive(Serialize)]
struct ApprovalVerificationMetadataView<'a> {
    verified_binding: bool,
    custody_mode: &'static str,
    execution_id: &'a str,
    approval_digest: &'a str,
    certificate_expires_at_unix_secs: u64,
    remaining_validity_secs: u64,
    pinned_block_number: u64,
    pinned_block_hash: &'a str,
}

/// Zero-copy borrowed serialization mirror of [`ExecuteUnsignedResponse`] borrowing cached
/// `UnsignedEip1559TxDto` payloads directly without deep-copying `data_hex` strings.
#[derive(Serialize)]
struct ExecuteUnsignedResponseView<'a> {
    schema_version: &'static str,
    verification: ApprovalVerificationMetadataView<'a>,
    unsigned_transactions: &'a [UnsignedEip1559TxDto],
    signing_instructions: &'static str,
}

/// Strictly zero-custody unsigned EIP-1559 transaction assembly endpoint (`POST /v1/execute`).
///
/// **INV-CLI-06 HARD ENFORCEMENT:**
/// - Inspects the raw JSON payload BEFORE deserialization via the zero-allocation streaming
///   [`scan_json_bytes_for_forbidden_custody_field`] scanner (reusing the middleware's
///   [`ZeroCustodyVerified`] marker when routed through `build_router`, or scanning directly when
///   invoked standalone) and rejects ANY private key, mnemonic, seed phrase, keystore, or
///   passphrase field with HTTP `400` (`HPM-CUSTODY-REJECTED`).
/// - Cryptographically verifies `SimulationCertificate::verify_authenticated_binding(execution_id,
///   approval_digest)` (`FC-01`) and ensures the certificate is NOT expired (`HPM-E7003`).
/// - Verifies byte-identity against the server-cached lowered bundle and returns strictly
///   **unsigned EIP-1559 transaction payloads** for offline, hardware wallet, EIP-1193, or CLI
///   `hpm execute` signing!
///
/// # Errors
///
/// Returns [`ApiError::ZeroCustodyViolation`] (`400`, `HPM-CUSTODY-REJECTED`) if any
/// secret-material key is present, [`ApiError::BadRequest`] on malformed JSON,
/// [`ApiError::NotFound`] if `execution_id` is unknown, [`ApiError::ApprovalRejected`] (`422`,
/// `HPM-E7003`/`HPM-E8010`) on expired or tampered certificates, or [`ApiError::Internal`] on
/// serialization failure.
#[utoipa::path(
    post,
    path = "/v1/execute",
    tag = "strategy",
    request_body = ExecuteRequest,
    responses(
        (status = 200, description = "Verified strictly unsigned EIP-1559 transaction payloads (ZERO server-side signing)", body = ExecuteUnsignedResponse),
        (status = 400, description = "Zero-custody secret violation (HPM-E5005) or malformed payload", body = ProblemDetailsDto),
        (status = 404, description = "ExecutionId not found in verified simulation cache", body = ProblemDetailsDto),
        (status = 422, description = "Invalid approval_digest binding or expired SimulationCertificate (HPM-E7003/E8010)", body = ProblemDetailsDto)
    )
)]
#[expect(
    clippy::too_many_lines,
    reason = "enforces zero-custody JSON secret rejection, FC-01 certificate BLAKE3 binding, expiry check, cache byte-identity, and unsigned EIP-1559 assembly"
)]
pub async fn post_execute(
    State(state): State<ApiState>,
    headers: HeaderMap,
    ext: Option<Extension<TraceContext>>,
    session_ext: Option<Extension<AuthenticatedSession>>,
    custody_verified: Option<Extension<ZeroCustodyVerified>>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let trace_id = extract_trace_id(ext.as_ref());
    let session_key = session_ext
        .as_ref()
        .map_or("unscoped", |Extension(s)| s.session_key.as_str());
    let instance = String::from("/v1/execute");

    // 1. HARD ZERO-CUSTODY GATE (`INV-CLI-06`): defense-in-depth alongside global POST middleware!
    //    When routed through `build_router`, `zero_custody_post_guard_middleware` has already run
    //    the streaming `ZeroCustodyScanner` and inserted `ZeroCustodyVerified` ONLY on `Clean`;
    //    when invoked directly without middleware (e.g. unit tests), scan raw bytes directly and
    //    fail closed unless the scanner explicitly returns `CustodyScanOutcome::Clean`.
    //    Strictly log ONLY fixed code `HPM-CUSTODY-REJECTED` — NEVER raw rejected key names!
    if custody_verified.is_none() {
        match scan_json_bytes_for_forbidden_custody_field(&body) {
            Ok(CustodyScanOutcome::Clean) => {}
            Ok(CustodyScanOutcome::ForbiddenFieldDetected) => {
                state.metrics().record_zero_custody_rejection();
                tracing::warn!(
                    error_code = "HPM-CUSTODY-REJECTED",
                    route = "/v1/execute",
                    trace_id = %trace_id,
                    "zero_custody_guard_rejected_secret_field"
                );
                return Err(ApiError::ZeroCustodyViolation { instance, trace_id });
            }
            Err(scan_err) => {
                if !has_json_content_type(&headers) {
                    return Err(ApiError::UnsupportedMediaType {
                        detail: String::from(
                            "expected request with `Content-Type: application/json`",
                        ),
                        instance,
                        trace_id,
                    });
                }
                return Err(ApiError::BadRequest {
                    diag_code: DiagCode::E1003,
                    title: "Malformed ExecuteRequest Payload",
                    detail: format!(
                        "request body could not be verified by zero-custody JSON scanner: {scan_err}"
                    ),
                    instance,
                    trace_id,
                });
            }
        }
    }

    if !has_json_content_type(&headers) {
        return Err(ApiError::UnsupportedMediaType {
            detail: String::from("expected request with `Content-Type: application/json`"),
            instance,
            trace_id,
        });
    }

    let req: ExecuteRequest =
        serde_json::from_slice(&body).map_err(|err| ApiError::BadRequest {
            diag_code: DiagCode::E1003,
            title: "Malformed ExecuteRequest Payload",
            detail: format!("failed parsing ExecuteRequest: {err}"),
            instance: String::from(instance.as_str()),
            trace_id: String::from(trace_id.as_str()),
        })?;

    let execution_id = parse_b256_hex(
        req.execution_id.as_str(),
        "execution_id",
        &instance,
        &trace_id,
    )?;
    let approval_digest = parse_b256_hex(
        req.approval_digest.as_str(),
        "approval_digest",
        &instance,
        &trace_id,
    )?;

    // 2. Reconstruct domain SimulationCertificate and cryptographically verify BLAKE3 binding!
    let cert = reconstruct_domain_certificate(&req.certificate, &instance, &trace_id)?;
    if !cert.verify_authenticated_binding(execution_id, approval_digest) {
        state.metrics().record_risk_guard_block();
        return Err(ApiError::ApprovalRejected {
            diag_code: DiagCode::E8010,
            title: "SimulationCertificate Cryptographic Binding Mismatch (FC-01)",
            detail: String::from(
                "SimulationCertificate approval_digest does not cryptographically commit to the supplied execution_id, block_ref, mandate_hash, expiration, and simulation_outcome_digest",
            ),
            instance,
            trace_id,
        });
    }

    // 3. Enforce certificate expiration strictly against the authoritative server clock (NEVER a
    //    caller-supplied timestamp, `FC-01`!).
    let now_secs = state.current_unix_secs();
    if now_secs >= cert.expires_at_unix_secs {
        state.metrics().record_risk_guard_block();
        return Err(ApiError::ApprovalRejected {
            diag_code: DiagCode::E7003,
            title: "SimulationCertificate Expired",
            detail: format!(
                "simulation certificate expired at unix timestamp {} (current time {}); run POST /v1/simulate to mint a fresh certificate",
                cert.expires_at_unix_secs, now_secs
            ),
            instance,
            trace_id,
        });
    }

    // 4. Verify against server-cached LIVE-FORK, ONCHAIN-GUARD-VERIFIED lowered bundle scoped
    //    strictly to `(session_key, execution_id)` (`Blocker 1` / `New Major 1`).
    let exec_key = format!("{execution_id:#x}");
    if let Some(unverified_reason) =
        state.unverified_execution_reason(session_key, exec_key.as_str())
    {
        state.metrics().record_risk_guard_block();
        return Err(ApiError::SimulationUnverified {
            detail: String::from(unverified_reason.as_str()),
            instance,
            trace_id,
        });
    }
    let Some(cached) = state.get_execution(session_key, exec_key.as_str()) else {
        return Err(ApiError::NotFound {
            detail: format!(
                "execution_id `{exec_key}` not found in server verified simulation cache; run POST /v1/simulate on a live RPC fork with an onchain-verified HpmPostConditionGuard first"
            ),
            instance,
            trace_id,
        });
    };

    if cached.session_key != session_key {
        state.metrics().record_risk_guard_block();
        return Err(ApiError::Forbidden {
            diag_code: DiagCode::E5005,
            title: "Execution Session Ownership Mismatch",
            detail: String::from(
                "supplied execution_id belongs to a different X-HPM-Session scope",
            ),
            instance,
            trace_id,
        });
    }

    if cached.simulation_mode != "live_fork" || !cached.guard_verified_onchain {
        state.metrics().record_risk_guard_block();
        return Err(ApiError::SimulationUnverified {
            detail: String::from(
                "only live_fork simulations with an onchain-verified canonical HpmPostConditionGuard are eligible for unsigned execution payload export",
            ),
            instance,
            trace_id,
        });
    }

    if !cached.can_approve {
        state.metrics().record_risk_guard_block();
        return Err(ApiError::ApprovalRejected {
            diag_code: DiagCode::E8010,
            title: "Blocked Simulation Cannot Be Executed (FC-01)",
            detail: String::from(
                "this simulation was flagged as blocked_hazard and is ineligible for execution",
            ),
            instance,
            trace_id,
        });
    }

    // 5. Enforce Tier-2 caution 6-hex digest confirmation suffix (`N-B1` / `SPEC-09 §3.3`)!
    if cached.confirmation_tier == "tier_2_caution_digest" {
        let provided = req
            .digest_confirmation_suffix
            .as_deref()
            .map_or("", str::trim);
        if provided.len() != 6
            || !provided.eq_ignore_ascii_case(cached.approval_digest_suffix.as_str())
        {
            state.metrics().record_risk_guard_block();
            return Err(ApiError::BadRequest {
                diag_code: DiagCode::E8010,
                title: "Tier-2 Approval Digest Suffix Confirmation Required (N-B1)",
                detail: String::from(
                    "tier_2_caution_digest executions require `digest_confirmation_suffix` matching the last 6 hex characters of `approval_digest`",
                ),
                instance,
                trace_id,
            });
        }
    }

    let approval_digest_hex = format!("{approval_digest:#x}");
    if cached.certificate != cert || cached.approval_digest != approval_digest_hex {
        state.metrics().record_risk_guard_block();
        return Err(ApiError::ApprovalRejected {
            diag_code: DiagCode::E8010,
            title: "Lowered Bundle Certificate Mismatch (FC-01)",
            detail: String::from(
                "supplied SimulationCertificate disagrees with the server-verified local REVM simulation record for this execution_id",
            ),
            instance,
            trace_id,
        });
    }

    let remaining_validity_secs = cert.expires_at_unix_secs.saturating_sub(now_secs);
    let unsigned_tx_count = cached.unsigned_txs.len();

    let _ = state.publish_session_event(
        session_key,
        "execution.unsigned_ready",
        None,
        Some(String::from(exec_key.as_str())),
        serde_json::json!({
            "execution_id": exec_key.as_str(),
            "approval_digest": approval_digest_hex.as_str(),
            "unsigned_tx_count": unsigned_tx_count,
            "custody_mode": "unsigned_client_side_only"
        }),
    );

    let pinned_block_hash = format!("{:#x}", cert.block_ref.hash);
    let view = ExecuteUnsignedResponseView {
        schema_version: SCHEMA_VERSION,
        verification: ApprovalVerificationMetadataView {
            verified_binding: true,
            custody_mode: "unsigned_client_side_only",
            execution_id: exec_key.as_str(),
            approval_digest: approval_digest_hex.as_str(),
            certificate_expires_at_unix_secs: cert.expires_at_unix_secs,
            remaining_validity_secs,
            pinned_block_number: cert.block_ref.number,
            pinned_block_hash: pinned_block_hash.as_str(),
        },
        unsigned_transactions: cached.unsigned_txs.as_slice(),
        signing_instructions: UNSIGNED_SIGNING_INSTRUCTIONS,
    };
    let encoded = serde_json::to_vec(&view).map_err(|err| ApiError::Internal {
        diag_code: DiagCode::E8001,
        detail: format!("failed serializing unsigned execution response: {err}"),
        instance,
        trace_id,
    })?;
    let mut resp = (StatusCode::OK, encoded).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    Ok(resp)
}

fn reconstruct_domain_certificate(
    dto: &SimulationCertificateDto,
    instance: &str,
    trace_id: &str,
) -> Result<SimulationCertificate, ApiError> {
    let execution_id = parse_b256_hex(
        dto.execution_id.as_str(),
        "certificate.execution_id",
        instance,
        trace_id,
    )?;
    let approval_digest = parse_b256_hex(
        dto.approval_digest.as_str(),
        "certificate.approval_digest",
        instance,
        trace_id,
    )?;
    let mandate_hash = parse_b256_hex(
        dto.mandate_hash.as_str(),
        "certificate.mandate_hash",
        instance,
        trace_id,
    )?;
    let outcome_digest = parse_b256_hex(
        dto.simulation_outcome_digest.as_str(),
        "certificate.simulation_outcome_digest",
        instance,
        trace_id,
    )?;
    let Some(chain) = parse_chain_param(dto.block_ref.chain.as_str()) else {
        return Err(ApiError::BadRequest {
            diag_code: DiagCode::E1003,
            title: "Invalid Certificate Chain",
            detail: format!("unrecognized chain `{}`", dto.block_ref.chain),
            instance: String::from(instance),
            trace_id: String::from(trace_id),
        });
    };
    let hash = parse_b256_hex(
        dto.block_ref.hash.as_str(),
        "certificate.block_ref.hash",
        instance,
        trace_id,
    )?;
    let parent_hash = parse_b256_hex(
        dto.block_ref.parent_hash.as_str(),
        "certificate.block_ref.parent_hash",
        instance,
        trace_id,
    )?;
    let state_root = parse_b256_hex(
        dto.block_ref.state_root.as_str(),
        "certificate.block_ref.state_root",
        instance,
        trace_id,
    )?;
    Ok(SimulationCertificate {
        execution_id,
        approval_digest,
        block_ref: BlockRef {
            chain,
            number: dto.block_ref.number,
            hash,
            parent_hash,
            state_root,
            timestamp: dto.block_ref.timestamp,
        },
        mandate_hash,
        expires_at_unix_secs: dto.expires_at_unix_secs,
        simulation_outcome_digest: outcome_digest,
    })
}

fn parse_compile_mode(
    raw: Option<&str>,
    instance: &str,
    trace_id: &str,
) -> Result<CompileMode, ApiError> {
    let Some(mode_str) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(CompileMode::Check);
    };
    match mode_str.to_ascii_lowercase().as_str() {
        "check" => Ok(CompileMode::Check),
        "plan" => Ok(CompileMode::Plan),
        _ => Err(ApiError::BadRequest {
            diag_code: DiagCode::E1003,
            title: "Invalid Compile Mode",
            detail: format!("unsupported compile mode `{mode_str}`; expected `check` or `plan`"),
            instance: String::from(instance),
            trace_id: String::from(trace_id),
        }),
    }
}

fn parse_async_strategy(
    raw: &str,
    instance: &str,
    trace_id: &str,
) -> Result<AsyncExecutionStrategy, ApiError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "parallel_pre_async" | "parallel" => Ok(AsyncExecutionStrategy::ParallelPreAsync),
        "sequential_source_first" | "sequential" => {
            Ok(AsyncExecutionStrategy::SequentialSourceFirst)
        }
        _ => Err(ApiError::BadRequest {
            diag_code: DiagCode::E1003,
            title: "Invalid Async Execution Strategy",
            detail: format!(
                "unsupported async_strategy `{raw}`; expected `parallel_pre_async` or `sequential_source_first`"
            ),
            instance: String::from(instance),
            trace_id: String::from(trace_id),
        }),
    }
}

const fn build_local_revm_header(chain: Chain, now_secs: u64) -> SnapshotHeader {
    match chain {
        Chain::Base => {
            let floor = BASE_BERYL_TIMESTAMP.saturating_add(3_600);
            let ts = if now_secs > floor { now_secs } else { floor };
            SnapshotHeader {
                chain: Chain::Base,
                block_number: 24_891_104,
                block_hash: b256!(
                    "0x8f4c2a91e3b7d5064c8a1f9e2b7d40536a8e1c94f2b5703d6e1a84c9b2f057e3"
                ),
                parent_hash: b256!(
                    "0x3d9a7c14f8b2e6059a4d7c1e3f8b52061c9e4a73b8d2605f4a1c9e7b3d8025f6"
                ),
                state_root: b256!(
                    "0x6e2b9d47a1f5c8302e7b9d4a6f1c58034b9e2d76a1f8305c7d4b9e1a6f2083c5"
                ),
                timestamp: ts,
                base_fee_per_gas: 1_000_000,
                excess_blob_gas: Some(0),
                prevrandao: Some(b256!(
                    "0x9c5e1b83d4a7f2068e3c5b91a4d7f6025b8e3c94a1d7602f8c4e9b1a5d3076f2"
                )),
            }
        }
        Chain::EthereumMainnet | Chain::Optimism | Chain::ArbitrumOne => {
            let floor = MAINNET_BPO2_TIMESTAMP.saturating_add(3_600);
            let ts = if now_secs > floor { now_secs } else { floor };
            SnapshotHeader {
                chain: Chain::EthereumMainnet,
                block_number: 25_000_000,
                block_hash: b256!(
                    "0x4a7e9c21b5d8f3062e9a4c71d8b5f6037c1e9a42b8d5306f4e9a1c7b2d5803f6"
                ),
                parent_hash: b256!(
                    "0x7b3d8e52c9a1f4065d8b3e72a9c1f6048e2d7b53c9a4106f5b8e2d7a3c9104f6"
                ),
                state_root: b256!(
                    "0x2c8f4a63e1b9d5074f8c2a63b1e9d7056a3f8c24e1b9507d4c8a3f2e1b6095d7"
                ),
                timestamp: ts,
                base_fee_per_gas: 1_000_000_000,
                excess_blob_gas: Some(0),
                prevrandao: Some(b256!(
                    "0x5e1a9d74b2c8f6039a5e1d74c2b8f3067d4a9e15b2c8603f5e9d4a1b2c7086f3"
                )),
            }
        }
    }
}

struct TranslatedCalls {
    calls: Vec<LoweringCall>,
    target_selectors: BTreeMap<Address, Vec<[u8; 4]>>,
    total_native_value: U256,
}

fn map_compiled_call_arg(
    call_label: &str,
    arg: &CompiledCallArgValue,
    instance: &str,
    trace_id: &str,
) -> Result<CallArg, ApiError> {
    match arg {
        CompiledCallArgValue::Address(addr) => {
            Ok(CallArg::pinned_address(*addr, CallArgRole::Recipient))
        }
        CompiledCallArgValue::Uint256(val) => Ok(CallArg::u256(
            *val,
            CallArgRole::BoundedAmount,
            ArgMutability::Pinned,
        )),
        CompiledCallArgValue::Int256(val) => Ok(CallArg::StaticWord {
            word: B256::from(val.to_be_bytes::<32>()),
            role: CallArgRole::TickOrParam,
            mutability: ArgMutability::Pinned,
        }),
        CompiledCallArgValue::Bool(b) => {
            let word_val = if *b { U256::from(1u64) } else { U256::ZERO };
            Ok(CallArg::u256(
                word_val,
                CallArgRole::GenericStaticWord,
                ArgMutability::Pinned,
            ))
        }
        CompiledCallArgValue::Bytes32(b32) => Ok(CallArg::StaticWord {
            word: *b32,
            role: CallArgRole::GenericStaticWord,
            mutability: ArgMutability::Pinned,
        }),
        CompiledCallArgValue::Bytes(raw) => Ok(CallArg::DynamicBytes {
            data: Bytes::copy_from_slice(raw),
            role: CallArgRole::RawBytesPayload,
            mutability: ArgMutability::Pinned,
        }),
        CompiledCallArgValue::Dynamic(_) => Err(ApiError::Unprocessable {
            diag_code: DiagCode::E1003,
            title: "Dynamic SSA Call Argument Unsupported",
            detail: format!(
                "call '{call_label}' contains a dynamic runtime SSA argument; specify a static argument or lower via Weiroll"
            ),
            instance: String::from(instance),
            trace_id: String::from(trace_id),
            diagnostics: Vec::new(),
        }),
    }
}

fn select_single_wave0_bundle<'a>(
    atomic_bundles: &'a [AtomicBundle],
    sim_chain: Chain,
    instance: &str,
    trace_id: &str,
) -> Result<&'a AtomicBundle, ApiError> {
    if atomic_bundles.iter().any(|b| b.wave > 0) {
        return Err(ApiError::Unprocessable {
            diag_code: DiagCode::E5002,
            title: "Multi-Wave Plan Requires Post-Async Saga Re-Simulation",
            detail: String::from(
                "planned DAG contains Wave 1+ bundles; `/v1/simulate` certifies only a single unambiguous Wave 0 bundle and refuses to collapse multi-wave calls into Wave 0 (FC-07)",
            ),
            instance: String::from(instance),
            trace_id: String::from(trace_id),
            diagnostics: Vec::new(),
        });
    }
    if let Some(other) = atomic_bundles.iter().find(|b| b.chain != sim_chain) {
        return Err(ApiError::Unprocessable {
            diag_code: DiagCode::E1003,
            title: "Cross-Chain Call Mixing Rejected",
            detail: format!(
                "planned bundle #{} targets chain `{}` which disagrees with simulation chain `{}`; cross-chain bundles cannot be collapsed into a single-chain atomic bundle",
                other.bundle_id,
                other.chain.slug(),
                sim_chain.slug()
            ),
            instance: String::from(instance),
            trace_id: String::from(trace_id),
            diagnostics: Vec::new(),
        });
    }

    let wave0_bundles: Vec<&AtomicBundle> = atomic_bundles
        .iter()
        .filter(|b| b.chain == sim_chain && b.wave == 0)
        .collect();
    match wave0_bundles.as_slice() {
        [] => Err(ApiError::Unprocessable {
            diag_code: DiagCode::E5002,
            title: "No Simulatable Wave 0 Bundle on Target Chain",
            detail: format!(
                "planned DAG produced zero Wave 0 atomic bundles on chain `{}`",
                sim_chain.slug()
            ),
            instance: String::from(instance),
            trace_id: String::from(trace_id),
            diagnostics: Vec::new(),
        }),
        [only] => Ok(*only),
        many => Err(ApiError::Unprocessable {
            diag_code: DiagCode::E5002,
            title: "Ambiguous Multi-Bundle Wave 0 Plan",
            detail: format!(
                "planned DAG produced {} distinct Wave 0 atomic bundles on chain `{}`; `/v1/simulate` requires a single unambiguous Wave 0 bundle and refuses to collapse multiple bundles into bundle #{}",
                many.len(),
                sim_chain.slug(),
                many.first().map_or(0, |b| b.bundle_id)
            ),
            instance: String::from(instance),
            trace_id: String::from(trace_id),
            diagnostics: Vec::new(),
        }),
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "translates and validates every member of the flow bundle"
)]
fn translate_bundle_compiled_calls(
    program: &CompiledProgram,
    selected_bundle: &AtomicBundle,
    chain: Chain,
    instance: &str,
    trace_id: &str,
) -> Result<TranslatedCalls, ApiError> {
    let mut calls = Vec::with_capacity(selected_bundle.node_indices.len());
    let mut target_selectors: BTreeMap<Address, Vec<[u8; 4]>> = BTreeMap::new();
    let mut total_value = U256::ZERO;

    let routed = hpm_runtime::compiled_bundle_swaps(program, selected_bundle).count();
    for &g_idx in &selected_bundle.node_indices {
        let Some(cc) = program.contract_call_for_node(NodeId(g_idx.0)) else {
            if program
                .ir
                .graph
                .get_node(NodeId(g_idx.0))
                .is_some_and(|node| matches!(node.op, IrOp::Swap { .. }))
            {
                continue;
            }
            return Err(ApiError::Unprocessable {
                diag_code: DiagCode::E1003,
                title: "Unsupported Bundle Member",
                detail: format!("bundle member {} has no concrete lowering", g_idx.0),
                instance: String::from(instance),
                trace_id: String::from(trace_id),
                diagnostics: Vec::new(),
            });
        };
        if cc.chain != chain {
            return Err(ApiError::Unprocessable {
                diag_code: DiagCode::E1003,
                title: "Cross-Chain Call Mixing Rejected",
                detail: format!(
                    "call '{}' targets chain `{}` which disagrees with simulation chain `{}`; cross-chain calls cannot be mixed into a single-chain atomic bundle",
                    cc.label,
                    cc.chain.slug(),
                    chain.slug()
                ),
                instance: String::from(instance),
                trace_id: String::from(trace_id),
                diagnostics: Vec::new(),
            });
        }
        let Some(sel) = cc.selector else {
            return Err(ApiError::Unprocessable {
                diag_code: DiagCode::E1003,
                title: "Missing Verified 4-Byte ABI Selector",
                detail: format!(
                    "call '{}' lacks a verified 4-byte ABI selector; raw unchecked calldata is disallowed",
                    cc.label
                ),
                instance: String::from(instance),
                trace_id: String::from(trace_id),
                diagnostics: Vec::new(),
            });
        };
        let entry = target_selectors.entry(cc.target).or_default();
        if !entry.contains(&sel) {
            entry.push(sel);
        }
        let Some(next_total) = total_value.checked_add(cc.native_value) else {
            return Err(ApiError::BadRequest {
                diag_code: DiagCode::E1003,
                title: "Payable Native Value Overflow",
                detail: String::from(
                    "overflow summing payable `native_value` across compiled calls",
                ),
                instance: String::from(instance),
                trace_id: String::from(trace_id),
            });
        };
        total_value = next_total;

        let mut mapped_args = Vec::with_capacity(cc.args.len());
        for arg in &cc.args {
            mapped_args.push(map_compiled_call_arg(
                cc.label.as_str(),
                &arg.value,
                instance,
                trace_id,
            )?);
        }

        calls.push(LoweringCall {
            target: cc.target,
            selector: Some(sel),
            raw_calldata_override: None,
            call_kind: if cc.native_value > U256::ZERO {
                CallKind::CallWithValue
            } else {
                CallKind::Call
            },
            native_value: cc.native_value,
            args: mapped_args,
            return_mode: ReturnCaptureMode::Discard,
            caller_context: CallerContextRequirement::ContextAgnostic,
            failure_mode: CallFailureMode::MustSucceed,
        });
    }

    if calls.is_empty() && routed == 0 {
        return Err(ApiError::Unprocessable {
            diag_code: DiagCode::E1003,
            title: "Selected Wave 0 Bundle Contains Zero Lowerable Calls",
            detail: format!(
                "selected Wave 0 bundle #{} contains zero concrete `call` nodes; refusing to lower unrelated calls",
                selected_bundle.bundle_id
            ),
            instance: String::from(instance),
            trace_id: String::from(trace_id),
            diagnostics: Vec::new(),
        });
    }

    Ok(TranslatedCalls {
        calls,
        target_selectors,
        total_native_value: total_value,
    })
}

fn parse_and_validate_loopback_sim_rpc(
    state: &ApiState,
    raw_rpc: &str,
    instance: &str,
    trace_id: &str,
) -> Result<Url, ApiError> {
    if state.config().rpc_override_policy != RpcOverridePolicy::AllowLoopbackOverride {
        return Err(ApiError::BadRequest {
            diag_code: DiagCode::E1003,
            title: "Per-Request rpc_url Override Disabled",
            detail: String::from(
                "per-request `rpc_url` overrides are disabled by server SSRF policy; configure server-side eRPC endpoints instead",
            ),
            instance: String::from(instance),
            trace_id: String::from(trace_id),
        });
    }
    let parsed = Url::parse(raw_rpc).map_err(|err| ApiError::BadRequest {
        diag_code: DiagCode::E1003,
        title: "Invalid rpc_url",
        detail: format!("failed parsing `rpc_url`: {err}"),
        instance: String::from(instance),
        trace_id: String::from(trace_id),
    })?;
    if !is_strictly_loopback_url(&parsed) {
        return Err(ApiError::BadRequest {
            diag_code: DiagCode::E1003,
            title: "Disallowed Non-Loopback rpc_url (SSRF Protection)",
            detail: String::from(
                "per-request `rpc_url` overrides must target strict http(s) loopback endpoints (`127.0.0.1`, `[::1]`, or `localhost`) with no credentials",
            ),
            instance: String::from(instance),
            trace_id: String::from(trace_id),
        });
    }
    Ok(parsed)
}

fn build_loopback_sim_erpc_config(
    url: &Url,
    chain: Chain,
    instance: &str,
    trace_id: &str,
) -> Result<ErpcConfig, ApiError> {
    let parsed_copy = Url::parse(url.as_str()).map_err(|err| ApiError::BadRequest {
        diag_code: DiagCode::E1003,
        title: "Invalid rpc_url",
        detail: format!("failed parsing `rpc_url`: {err}"),
        instance: String::from(instance),
        trace_id: String::from(trace_id),
    })?;
    let mut endpoints = BTreeMap::new();
    let _ = endpoints.insert(chain, parsed_copy);
    ErpcConfig::from_endpoints(
        endpoints,
        ErpcEndpointPolicy::LoopbackOrClusterInternal,
        PathValidationMode::AllowLocalForkPath,
    )
    .map_err(|err| ApiError::BadRequest {
        diag_code: DiagCode::E1003,
        title: "Disallowed rpc_url Policy",
        detail: format!("{err}"),
        instance: String::from(instance),
        trace_id: String::from(trace_id),
    })
}

fn build_sim_erpc_for_url(
    state: &ApiState,
    url: &Url,
    chain: Chain,
    instance: &str,
    trace_id: &str,
) -> Result<Arc<ErpcClient>, ApiError> {
    let cfg = build_loopback_sim_erpc_config(url, chain, instance, trace_id)?;
    state
        .get_or_insert_loopback_erpc_client(cfg)
        .map_err(|err| ApiError::ServiceUnavailable {
            diag_code: DiagCode::E7002,
            title: "RPC Client Initialization Failed",
            detail: format!("{err}"),
            instance: String::from(instance),
            trace_id: String::from(trace_id),
        })
}

struct LiveRpcFetchParams<'a> {
    chain: Chain,
    sender: Address,
    base_currency: AssetId,
    base_decimals: u8,
    registry: &'a ContractRegistry,
    nonce_override: Option<u64>,
    guard_address: Address,
    explicit_guard: bool,
    guard_hash: B256,
    fetch_gas_quote: bool,
    target_selectors: &'a BTreeMap<Address, Vec<[u8; 4]>>,
    instance: &'a str,
    trace_id: &'a str,
}

struct SimEnvParams<'a> {
    chain: Chain,
    sender: Address,
    nonce_override: Option<u64>,
    guard_address: Address,
    needs_guard: bool,
    use_multicall: bool,
    guard_bytes: &'a [u8],
    guard_hash: B256,
    multicall3_bytes: &'a [u8],
    weth9_bytes: &'a [u8],
    target_selectors: &'a BTreeMap<Address, Vec<[u8; 4]>>,
    now_secs: u64,
    instance: &'a str,
    trace_id: &'a str,
}

#[derive(Clone, Copy)]
enum LiveForkBuilder<'a> {
    CustomLoopbackUrl { state: &'a ApiState, url: &'a Url },
    ServerRuntime(&'a HpmRuntime),
}

struct FetchedAccountState {
    balance: U256,
    code: Bytes,
    nonce: u64,
}

struct FetchedLiveRpcData {
    live_header: SnapshotHeader,
    live_nonce: u64,
    core_accounts: BTreeMap<Address, FetchedAccountState>,
    prefetch_accounts: BTreeMap<Address, FetchedAccountState>,
    fee_settlement_addrs: BTreeSet<Address>,
    has_base_oracle: bool,
    guard_matches_onchain: bool,
    canonical_prices: BTreeMap<AssetId, AssetBasePrice>,
    gas_quote_res: Option<Result<PinnedGasQuote, hpm_rpc::RpcError>>,
}

struct PreparedSimEnv {
    header: SnapshotHeader,
    backend: SimBackendDb,
    nonce: u64,
    verified_codehashes: BTreeMap<Address, B256>,
    sealed_code_pins: Vec<SealedCodePin>,
    guard_code_checks: Vec<CodehashCheck>,
    base_l1_fee_config: BaseL1FeeConfig,
    canonical_prices: BTreeMap<AssetId, AssetBasePrice>,
    gas_quote: Option<PinnedGasQuote>,
    simulation_mode: &'static str,
    guard_verified_onchain: bool,
}

fn map_core_account_fetch_error(
    addr: Address,
    params: &LiveRpcFetchParams<'_>,
    err: &hpm_rpc::RpcError,
) -> ApiError {
    let (title, detail) = if addr == CANONICAL_MULTICALL3 {
        (
            "Live RPC Multicall3 Code Fetch Failed",
            format!("failed fetching Multicall3 bytecode: {err}"),
        )
    } else if addr == params.guard_address {
        (
            "Live RPC Guard Code Fetch Failed",
            format!("failed fetching HpmPostConditionGuard bytecode: {err}"),
        )
    } else if params.target_selectors.contains_key(&addr) {
        (
            "Live RPC Target Contract Code Fetch Failed",
            format!("failed fetching bytecode for {addr:#x}: {err}"),
        )
    } else {
        (
            "Live RPC Sender Nonce Fetch Failed",
            format!("failed fetching pinned sender nonce: {err}"),
        )
    };
    ApiError::ServiceUnavailable {
        diag_code: DiagCode::E7002,
        title,
        detail,
        instance: String::from(params.instance),
        trace_id: String::from(params.trace_id),
    }
}

async fn fetch_core_accounts_concurrent(
    erpc: &ErpcClient,
    live_header: &SnapshotHeader,
    addresses: Vec<Address>,
    params: &LiveRpcFetchParams<'_>,
) -> Result<BTreeMap<Address, FetchedAccountState>, ApiError> {
    let mut results = BTreeMap::new();
    let mut fetches = stream::iter(addresses)
        .map(|addr| async move {
            let (balance, code, nonce) = erpc
                .get_account_state_pinned(live_header, addr)
                .await
                .map_err(|err| map_core_account_fetch_error(addr, params, &err))?;
            Ok::<(Address, FetchedAccountState), ApiError>((
                addr,
                FetchedAccountState {
                    balance,
                    code,
                    nonce,
                },
            ))
        })
        .buffer_unordered(16);

    while let Some(item) = fetches.next().await {
        match item {
            Ok((addr, account)) => {
                let _ = results.insert(addr, account);
            }
            Err(err) => {
                drop(fetches);
                return Err(err);
            }
        }
    }
    Ok(results)
}

async fn fetch_prefetch_accounts_best_effort(
    erpc: &ErpcClient,
    live_header: &SnapshotHeader,
    addresses: Vec<Address>,
) -> BTreeMap<Address, FetchedAccountState> {
    let mut results = BTreeMap::new();
    let mut fetches = stream::iter(addresses)
        .map(|addr| async move {
            erpc.get_account_state_pinned(live_header, addr)
                .await
                .ok()
                .map(|(balance, code, nonce)| {
                    (
                        addr,
                        FetchedAccountState {
                            balance,
                            code,
                            nonce,
                        },
                    )
                })
        })
        .buffer_unordered(8);

    while let Some(item) = fetches.next().await {
        if let Some((addr, account)) = item {
            let _ = results.insert(addr, account);
        }
    }
    results
}

fn seed_fork_db_accounts(
    fork_db: &ErpcForkDb,
    accounts: BTreeMap<Address, FetchedAccountState>,
    seed_if_empty: &BTreeSet<Address>,
    instance: &str,
    trace_id: &str,
) -> Result<(), ApiError> {
    for (addr, account) in accounts {
        let is_empty_account =
            account.code.is_empty() && account.balance.is_zero() && account.nonce == 0;
        if is_empty_account && !seed_if_empty.contains(&addr) {
            continue;
        }
        let info = if account.code.is_empty() {
            SimAccountInfo::new(account.balance, account.nonce, KECCAK256_EMPTY, None)
        } else {
            let code_hash = keccak256(account.code.as_ref());
            let bytecode = SimBytecode::from_stored(AlloyBytes::from(account.code));
            SimAccountInfo::new(account.balance, account.nonce, code_hash, Some(bytecode))
        };
        fork_db
            .try_seed_account(addr, info)
            .map_err(|err| ApiError::Internal {
                diag_code: DiagCode::E3031,
                detail: format!(
                    "failed pre-seeding pinned account {addr:#x} into ErpcForkDb: {err}"
                ),
                instance: String::from(instance),
                trace_id: String::from(trace_id),
            })?;
    }
    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "fetches pinned live RPC header, then concurrently loads all pinned accounts, oracle prices, OP Stack oracle code, and gas quote with zero blocking CPU work"
)]
async fn fetch_live_sim_rpc_data(
    erpc: &ErpcClient,
    params: &LiveRpcFetchParams<'_>,
) -> Result<FetchedLiveRpcData, ApiError> {
    let live_header = erpc
        .fetch_snapshot_header(params.chain, BlockNumberOrTag::Latest)
        .await
        .map_err(|err| ApiError::ServiceUnavailable {
            diag_code: DiagCode::E7002,
            title: "Live RPC Snapshot Header Fetch Failed",
            detail: format!("failed fetching pinned snapshot header: {err}"),
            instance: String::from(params.instance),
            trace_id: String::from(params.trace_id),
        })?;

    // Deduplicate all required core accounts (Multicall3, guard, strategy targets, and sender when
    // nonce is not overridden) and best-effort fee-settlement accounts so every pinned state read
    // executes concurrently in a single roundtrip and pre-seeds `ErpcForkDb`.
    let mut core_set = BTreeSet::new();
    let _ = core_set.insert(CANONICAL_MULTICALL3);
    let _ = core_set.insert(params.guard_address);
    for &target_addr in params.target_selectors.keys() {
        let _ = core_set.insert(target_addr);
    }
    if params.nonce_override.is_none() {
        let _ = core_set.insert(params.sender);
    }

    let mut fee_settlement_addrs = BTreeSet::new();
    let _ = fee_settlement_addrs.insert(DEFAULT_SIM_COINBASE);
    if matches!(params.chain, Chain::Base | Chain::Optimism) {
        let _ = fee_settlement_addrs.insert(BASE_FEE_VAULT);
        let _ = fee_settlement_addrs.insert(BASE_L1_FEE_VAULT);
        let _ = fee_settlement_addrs.insert(BASE_OPERATOR_FEE_VAULT);
    }
    let _ = fee_settlement_addrs.remove(&params.sender);
    for &target_addr in params.target_selectors.keys() {
        let _ = fee_settlement_addrs.remove(&target_addr);
    }

    let mut prefetch_set = BTreeSet::new();
    if !core_set.contains(&params.sender) {
        let _ = prefetch_set.insert(params.sender);
    }
    for &addr in &fee_settlement_addrs {
        if !core_set.contains(&addr) {
            let _ = prefetch_set.insert(addr);
        }
    }

    let core_addrs: Vec<Address> = core_set.into_iter().collect();
    let prefetch_addrs: Vec<Address> = prefetch_set.into_iter().collect();
    let header_ref = &live_header;

    let (core_accounts, prefetch_accounts, has_base_oracle, canonical_prices, gas_quote_res) = tokio::try_join!(
        fetch_core_accounts_concurrent(erpc, header_ref, core_addrs, params),
        async {
            Ok::<BTreeMap<Address, FetchedAccountState>, ApiError>(
                fetch_prefetch_accounts_best_effort(erpc, header_ref, prefetch_addrs).await,
            )
        },
        async {
            let present = if matches!(params.chain, Chain::Base | Chain::Optimism) {
                erpc.get_code_pinned(header_ref, BASE_GAS_PRICE_ORACLE)
                    .await
                    .is_ok_and(|c| !c.is_empty())
            } else {
                false
            };
            Ok::<bool, ApiError>(present)
        },
        async {
            // Fetch verified canonical-block onchain AaveV3Oracle prices at `live_header` (`B1`).
            // Unpriced tokens are strictly omitted so REVM leaves them honestly `Known::Unknown`.
            Ok::<BTreeMap<AssetId, AssetBasePrice>, ApiError>(
                fetch_pinned_block_asset_prices(
                    erpc,
                    params.registry,
                    live_header,
                    params.base_currency,
                    params.base_decimals,
                )
                .await,
            )
        },
        async {
            let res = if params.fetch_gas_quote {
                Some(erpc.fetch_pinned_gas_quote(header_ref).await)
            } else {
                None
            };
            Ok::<Option<Result<PinnedGasQuote, hpm_rpc::RpcError>>, ApiError>(res)
        },
    )?;

    let live_nonce = match params.nonce_override {
        Some(n) => n,
        None => {
            core_accounts
                .get(&params.sender)
                .ok_or_else(|| ApiError::ServiceUnavailable {
                    diag_code: DiagCode::E7002,
                    title: "Live RPC Sender Nonce Fetch Failed",
                    detail: format!(
                        "missing pinned sender account state for {:#x} at block #{}",
                        params.sender, live_header.block_number
                    ),
                    instance: String::from(params.instance),
                    trace_id: String::from(params.trace_id),
                })?
                .nonce
        }
    };

    let guard_matches_onchain = core_accounts
        .get(&params.guard_address)
        .is_some_and(|acct| {
            !acct.code.is_empty() && keccak256(acct.code.as_ref()) == params.guard_hash
        });

    if params.explicit_guard && !guard_matches_onchain {
        return Err(ApiError::Unprocessable {
            diag_code: DiagCode::E3031,
            title: "Onchain HpmPostConditionGuard Verification Failed (FC-10)",
            detail: format!(
                "explicit guard_address {:#x} at block #{} does not match CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH ({:#x})",
                params.guard_address, live_header.block_number, params.guard_hash
            ),
            instance: String::from(params.instance),
            trace_id: String::from(params.trace_id),
            diagnostics: Vec::new(),
        });
    }

    Ok(FetchedLiveRpcData {
        live_header,
        live_nonce,
        core_accounts,
        prefetch_accounts,
        fee_settlement_addrs,
        has_base_oracle,
        guard_matches_onchain,
        canonical_prices,
        gas_quote_res,
    })
}

fn finalize_live_or_offline_sim_env(
    fork_builder: LiveForkBuilder<'_>,
    params: &SimEnvParams<'_>,
    live: FetchedLiveRpcData,
) -> Result<PreparedSimEnv, ApiError> {
    let mc3_code_empty = live
        .core_accounts
        .get(&CANONICAL_MULTICALL3)
        .is_none_or(|acct| acct.code.is_empty());
    let all_targets_have_live_code = params.target_selectors.keys().all(|addr| {
        live.core_accounts
            .get(addr)
            .is_some_and(|acct| !acct.code.is_empty())
    });

    if (!params.needs_guard || live.guard_matches_onchain)
        && (!params.use_multicall || !mc3_code_empty)
        && all_targets_have_live_code
    {
        let gas_quote = match live.gas_quote_res {
            Some(Ok(quote)) => Some(quote),
            Some(Err(err)) => {
                return Err(map_runtime_error(
                    err.into(),
                    String::from(params.instance),
                    String::from(params.trace_id),
                ));
            }
            None => None,
        };
        let base_l1_fee_config =
            if matches!(params.chain, Chain::Base | Chain::Optimism) && live.has_base_oracle {
                BaseL1FeeConfig::LoadFromPredeploy
            } else {
                BaseL1FeeConfig::realistic_offline_post_jovian(live.live_header.block_number)
            };
        assemble_live_fork_env(
            fork_builder,
            params,
            live.live_header,
            live.live_nonce,
            live.core_accounts,
            live.prefetch_accounts,
            &live.fee_settlement_addrs,
            base_l1_fee_config,
            live.canonical_prices,
            gas_quote,
        )
    } else {
        let mc3_bytes = live
            .core_accounts
            .get(&CANONICAL_MULTICALL3)
            .map_or(&[][..], |acct| acct.code.as_ref());
        let mut fetched_targets: BTreeMap<Address, Vec<u8>> = BTreeMap::new();
        for &target_addr in params.target_selectors.keys() {
            let code_slice = live
                .core_accounts
                .get(&target_addr)
                .map_or(&[][..], |acct| acct.code.as_ref());
            let _ = fetched_targets.insert(target_addr, Vec::from(code_slice));
        }
        assemble_live_fallback_offline_env(
            params,
            live.live_header,
            live.live_nonce,
            mc3_bytes,
            &mut fetched_targets,
            live.canonical_prices,
        )
    }
}

/// Estimates a conservative EIP-1559 bundle gas limit scaling with call count and calldata bytes,
/// clamped within `[500_000, 15_000_000]` so multi-call strategies never OOG on a fixed 500k cap.
fn estimate_bundle_gas_limit(calls: &[LoweringCall]) -> u64 {
    let call_overhead = u64::try_from(calls.len())
        .unwrap_or(u64::MAX)
        .saturating_mul(250_000);
    let mut calldata_bytes: u64 = 0;
    for call in calls {
        if let Some(ref raw) = call.raw_calldata_override {
            calldata_bytes =
                calldata_bytes.saturating_add(u64::try_from(raw.len()).unwrap_or(u64::MAX));
        } else {
            let arg_bytes = u64::try_from(call.args.len())
                .unwrap_or(u64::MAX)
                .saturating_mul(32);
            calldata_bytes = calldata_bytes.saturating_add(4u64.saturating_add(arg_bytes));
        }
    }
    let intrinsic_and_guard = 250_000u64.saturating_add(calldata_bytes.saturating_mul(16));
    intrinsic_and_guard
        .saturating_add(call_overhead)
        .clamp(500_000, 15_000_000)
}

/// Decodes a canonical `U256` constant literal from `IrOp::ConstLiteral::canonical_bytes`.
fn decode_const_literal_u256(canonical_bytes: &[u8]) -> Option<U256> {
    if canonical_bytes.first() == Some(&2)
        && canonical_bytes.len() == 33
        && let Some(slice) = canonical_bytes.get(1..33)
    {
        return Some(U256::from_be_slice(slice));
    }
    if canonical_bytes.first() == Some(&11)
        && canonical_bytes.len() >= 34
        && let Some(colon_idx) = canonical_bytes.len().checked_sub(33)
        && canonical_bytes.get(colon_idx) == Some(&b':')
        && let Some(slice) = canonical_bytes.get(colon_idx.saturating_add(1)..)
        && slice.len() == 32
    {
        return Some(U256::from_be_slice(slice));
    }
    if !canonical_bytes.is_empty() && canonical_bytes.iter().all(u8::is_ascii_digit) {
        return core::str::from_utf8(canonical_bytes)
            .ok()
            .and_then(|s| U256::from_str_radix(s, 10).ok());
    }
    None
}

/// Single IR action entry indexed in ascending IR node order for exact k-merge replay when
/// non-commutative `Withdraw` clamping or `U256::MAX` addition saturation occurs.
#[derive(Clone, Copy)]
struct IndexedIrAction {
    act_idx: usize,
    is_withdraw: bool,
    amount: U256,
}

const fn checked_add_flag(slot: &mut U256, amt: U256, overflowed: &mut bool) {
    if let Some(sum) = slot.checked_add(amt) {
        *slot = sum;
    } else {
        *slot = U256::MAX;
        *overflowed = true;
    }
}

/// Pre-indexed IR action sums (`O(1)` inclusion-exclusion path) and ordered action lists
/// (exact 4-way k-merge fallback when `has_withdraw || deposit_overflowed`).
struct DesiredIrActionIndex {
    use_kmerge: bool,
    replay_totals: Option<std::collections::HashMap<[Option<usize>; 4], U256>>,
    deposit_by_target: std::collections::HashMap<(Chain, Address), U256>,
    deposit_by_proto: std::collections::HashMap<(Chain, ProtocolId), U256>,
    deposit_by_proto_target: std::collections::HashMap<(Chain, ProtocolId, Address), U256>,
    swap_by_out_asset: std::collections::HashMap<(Chain, AssetId), U256>,
    actions_by_target: std::collections::HashMap<(Chain, Address), Vec<IndexedIrAction>>,
    actions_by_proto: std::collections::HashMap<(Chain, ProtocolId), Vec<IndexedIrAction>>,
    actions_by_swap: std::collections::HashMap<(Chain, AssetId), Vec<IndexedIrAction>>,
}

impl DesiredIrActionIndex {
    // Hashing four list identities only pays off for substantial replays. Bound the
    // extra storage even if every position selects a different combination.
    const MIN_REPLAY_LIST_LEN: usize = 32;
    const MAX_REPLAY_TOTALS: usize = 128;

    fn build(
        program: &CompiledProgram,
        const_u256: &std::collections::HashMap<ValueId, U256>,
    ) -> Self {
        use std::collections::HashMap;

        let nodes = program.ir.graph.nodes();
        let mut has_withdraw = false;
        let mut deposit_overflowed = false;
        let mut deposit_by_target: HashMap<(Chain, Address), U256> = HashMap::new();
        let mut deposit_by_proto: HashMap<(Chain, ProtocolId), U256> = HashMap::new();
        let mut deposit_by_proto_target: HashMap<(Chain, ProtocolId, Address), U256> =
            HashMap::new();
        let mut swap_by_out_asset: HashMap<(Chain, AssetId), U256> = HashMap::new();

        for ir_node in nodes {
            let Some(amt) = ir_node
                .inputs
                .iter()
                .find_map(|vid| const_u256.get(vid).copied())
            else {
                continue;
            };
            match &ir_node.op {
                IrOp::Deposit {
                    protocol, target, ..
                } => {
                    checked_add_flag(
                        deposit_by_target
                            .entry((ir_node.chain, *target))
                            .or_insert(U256::ZERO),
                        amt,
                        &mut deposit_overflowed,
                    );
                    checked_add_flag(
                        deposit_by_proto
                            .entry((ir_node.chain, *protocol))
                            .or_insert(U256::ZERO),
                        amt,
                        &mut deposit_overflowed,
                    );
                    checked_add_flag(
                        deposit_by_proto_target
                            .entry((ir_node.chain, *protocol, *target))
                            .or_insert(U256::ZERO),
                        amt,
                        &mut deposit_overflowed,
                    );
                }
                IrOp::Withdraw { .. } => {
                    has_withdraw = true;
                }
                IrOp::Swap { asset_out, .. } => {
                    let s_entry = swap_by_out_asset
                        .entry((ir_node.chain, *asset_out))
                        .or_insert(U256::ZERO);
                    *s_entry = s_entry.saturating_add(amt);
                }
                _ => {}
            }
        }

        let use_kmerge = has_withdraw || deposit_overflowed;
        let (actions_by_target, actions_by_proto, actions_by_swap) = if use_kmerge {
            Self::build_ordered_action_lists(nodes, const_u256)
        } else {
            (HashMap::new(), HashMap::new(), HashMap::new())
        };

        Self {
            use_kmerge,
            replay_totals: (use_kmerge
                && program.positions.len() > 1
                && nodes.len() >= Self::MIN_REPLAY_LIST_LEN)
                .then(HashMap::new),
            deposit_by_target,
            deposit_by_proto,
            deposit_by_proto_target,
            swap_by_out_asset,
            actions_by_target,
            actions_by_proto,
            actions_by_swap,
        }
    }

    #[expect(
        clippy::type_complexity,
        reason = "internal tuple of three per-key ordered action maps built once for k-merge replay"
    )]
    fn build_ordered_action_lists(
        nodes: &[hpm_execution_ir::IrNode],
        const_u256: &std::collections::HashMap<ValueId, U256>,
    ) -> (
        std::collections::HashMap<(Chain, Address), Vec<IndexedIrAction>>,
        std::collections::HashMap<(Chain, ProtocolId), Vec<IndexedIrAction>>,
        std::collections::HashMap<(Chain, AssetId), Vec<IndexedIrAction>>,
    ) {
        use std::collections::HashMap;

        let mut actions_by_target: HashMap<(Chain, Address), Vec<IndexedIrAction>> = HashMap::new();
        let mut actions_by_proto: HashMap<(Chain, ProtocolId), Vec<IndexedIrAction>> =
            HashMap::new();
        let mut actions_by_swap: HashMap<(Chain, AssetId), Vec<IndexedIrAction>> = HashMap::new();

        for (act_idx, ir_node) in nodes.iter().enumerate() {
            let Some(amount) = ir_node
                .inputs
                .iter()
                .find_map(|vid| const_u256.get(vid).copied())
            else {
                continue;
            };
            match &ir_node.op {
                IrOp::Deposit {
                    protocol, target, ..
                } => {
                    let entry = IndexedIrAction {
                        act_idx,
                        is_withdraw: false,
                        amount,
                    };
                    actions_by_target
                        .entry((ir_node.chain, *target))
                        .or_default()
                        .push(entry);
                    actions_by_proto
                        .entry((ir_node.chain, *protocol))
                        .or_default()
                        .push(entry);
                }
                IrOp::Withdraw { protocol, target } => {
                    let entry = IndexedIrAction {
                        act_idx,
                        is_withdraw: true,
                        amount,
                    };
                    actions_by_target
                        .entry((ir_node.chain, *target))
                        .or_default()
                        .push(entry);
                    actions_by_proto
                        .entry((ir_node.chain, *protocol))
                        .or_default()
                        .push(entry);
                }
                IrOp::Swap { asset_out, .. } => {
                    actions_by_swap
                        .entry((ir_node.chain, *asset_out))
                        .or_default()
                        .push(IndexedIrAction {
                            act_idx,
                            is_withdraw: false,
                            amount,
                        });
                }
                _ => {}
            }
        }
        (actions_by_target, actions_by_proto, actions_by_swap)
    }

    fn resolve_position(
        &mut self,
        chain: Chain,
        addr0: Option<Address>,
        addr1: Option<Address>,
        protocol: Option<ProtocolId>,
        receipt_asset: AssetId,
    ) -> U256 {
        if self.use_kmerge {
            let lists: [&[IndexedIrAction]; 4] = [
                addr0
                    .and_then(|a| self.actions_by_target.get(&(chain, a)))
                    .map_or(&[], Vec::as_slice),
                addr1
                    .and_then(|a| self.actions_by_target.get(&(chain, a)))
                    .map_or(&[], Vec::as_slice),
                protocol
                    .and_then(|p| self.actions_by_proto.get(&(chain, p)))
                    .map_or(&[], Vec::as_slice),
                self.actions_by_swap
                    .get(&(chain, receipt_asset))
                    .map_or(&[], Vec::as_slice),
            ];
            if let Some(totals) = &mut self.replay_totals
                && lists
                    .iter()
                    .any(|list| list.len() >= Self::MIN_REPLAY_LIST_LEN)
            {
                // An IR node belongs to at most one bucket per map, across all chains.
                // Its ordinal therefore identifies a nonempty list within that map.
                // Keep each role separate and cache even zero before per-position fallback.
                let key = lists.map(|list| list.first().map(|action| action.act_idx));
                if let Some(&total) = totals.get(&key) {
                    return total;
                }
                let total = kmerge_indexed_ir_actions(&lists);
                if totals.len() < Self::MAX_REPLAY_TOTALS {
                    let _ = totals.insert(key, total);
                }
                return total;
            }
            return kmerge_indexed_ir_actions(&lists);
        }

        // Exact inclusion-exclusion over non-overflowed deposit buckets + saturating swap sum:
        // `addr0` and `addr1` are strictly distinct (`addr1 != addr0`), and since no bucket
        // overflowed `U256::MAX`, `deposit_by_target[a] - deposit_by_proto_target[p, a]` is exact
        // with zero saturation loss.
        let mut net = protocol
            .and_then(|p| self.deposit_by_proto.get(&(chain, p)).copied())
            .unwrap_or(U256::ZERO);
        for addr in [addr0, addr1].into_iter().flatten() {
            let by_target = self
                .deposit_by_target
                .get(&(chain, addr))
                .copied()
                .unwrap_or(U256::ZERO);
            let overlap = protocol
                .and_then(|p| self.deposit_by_proto_target.get(&(chain, p, addr)).copied())
                .unwrap_or(U256::ZERO);
            net = net.saturating_add(by_target.saturating_sub(overlap));
        }
        if let Some(&swap_amt) = self.swap_by_out_asset.get(&(chain, receipt_asset)) {
            net = net.saturating_add(swap_amt);
        }
        net
    }
}

/// Replays up to 4 sorted per-key action slices in strict ascending `act_idx` order, deduplicating
/// identical `act_idx` entries so an IR action matching both target and protocol is applied once.
fn kmerge_indexed_ir_actions(lists: &[&[IndexedIrAction]; 4]) -> U256 {
    let mut cursors = [0usize; 4];
    let mut net = U256::ZERO;
    loop {
        let mut next_action: Option<IndexedIrAction> = None;
        for (slice, &cur) in lists.iter().zip(cursors.iter()) {
            if let Some(&item) = slice.get(cur)
                && next_action.is_none_or(|best| item.act_idx < best.act_idx)
            {
                next_action = Some(item);
            }
        }
        let Some(action) = next_action else {
            break;
        };
        for (slice, cur) in lists.iter().zip(cursors.iter_mut()) {
            while let Some(&item) = slice.get(*cur) {
                if item.act_idx != action.act_idx {
                    break;
                }
                *cur = cur.saturating_add(1);
            }
        }
        if action.is_withdraw {
            net = net.saturating_sub(action.amount);
        } else {
            net = net.saturating_add(action.amount);
        }
    }
    net
}

/// Distinguishes root-layer native positions (which aggregate all payable calls on the chain)
/// from targeted positions (which only match `pool_address` / `receipt_asset`).
#[derive(Clone, Copy)]
enum NativeCallScope {
    Layer0Native,
    TargetedOnly,
}

/// Pre-indexed `O(1)` fallback sums over `program.contract_calls`.
struct DesiredContractCallIndex {
    call_amt_by_target: std::collections::HashMap<(Chain, Address), U256>,
    call_uint_only_by_target: std::collections::HashMap<(Chain, Address), U256>,
    native_value_by_chain: std::collections::HashMap<Chain, U256>,
}

impl DesiredContractCallIndex {
    fn build(program: &CompiledProgram) -> Self {
        use std::collections::HashMap;

        let mut call_amt_by_target: HashMap<(Chain, Address), U256> =
            HashMap::with_capacity(program.contract_calls.len());
        let mut call_uint_only_by_target: HashMap<(Chain, Address), U256> = HashMap::new();
        let mut native_value_by_chain: HashMap<Chain, U256> = HashMap::new();

        for call in &program.contract_calls {
            if call.native_value.is_zero() {
                let uint_amt = call
                    .args
                    .iter()
                    .find_map(|a| match a.value {
                        CompiledCallArgValue::Uint256(v) => Some(v),
                        _ => None,
                    })
                    .unwrap_or(U256::ZERO);
                if !uint_amt.is_zero() {
                    let e_amt = call_amt_by_target
                        .entry((call.chain, call.target))
                        .or_insert(U256::ZERO);
                    *e_amt = e_amt.saturating_add(uint_amt);
                    let e_uint = call_uint_only_by_target
                        .entry((call.chain, call.target))
                        .or_insert(U256::ZERO);
                    *e_uint = e_uint.saturating_add(uint_amt);
                }
            } else {
                let e_amt = call_amt_by_target
                    .entry((call.chain, call.target))
                    .or_insert(U256::ZERO);
                *e_amt = e_amt.saturating_add(call.native_value);
                let e_nat = native_value_by_chain
                    .entry(call.chain)
                    .or_insert(U256::ZERO);
                *e_nat = e_nat.saturating_add(call.native_value);
            }
        }

        Self {
            call_amt_by_target,
            call_uint_only_by_target,
            native_value_by_chain,
        }
    }

    fn resolve_position(
        &self,
        chain: Chain,
        addr0: Option<Address>,
        addr1: Option<Address>,
        scope: NativeCallScope,
    ) -> U256 {
        if matches!(scope, NativeCallScope::Layer0Native) {
            // `receipt_addr` is `None` for native assets, so `addr0 == pos.pool_address` and
            // `addr1 == None`. Every payable call contributes `native_value` via either branch;
            // non-payable calls on `addr0` contribute their first `Uint256` argument.
            let native_sum = self
                .native_value_by_chain
                .get(&chain)
                .copied()
                .unwrap_or(U256::ZERO);
            let pool_uint = addr0
                .and_then(|a| self.call_uint_only_by_target.get(&(chain, a)).copied())
                .unwrap_or(U256::ZERO);
            return native_sum.saturating_add(pool_uint);
        }
        let mut sum = U256::ZERO;
        for addr in [addr0, addr1].into_iter().flatten() {
            if let Some(&amt) = self.call_amt_by_target.get(&(chain, addr)) {
                sum = sum.saturating_add(amt);
            }
        }
        sum
    }
}

/// Derives per-position target quantities strictly from compiled HCL IR actions (`Deposit`,
/// `Withdraw`, `Swap`, `Bridge`) and concrete `CompiledContractCall` amounts instead of a
/// hardcoded `1e18` stub (`#588` P0 #3).
///
/// Non-overflowing deposits use inclusion-exclusion. Withdrawals or deposit overflow require
/// ordered replay. Reuse identical long merges within this request, though distinct selections
/// can still require scanning the actions for each position.
fn derive_desired_position_targets(program: &CompiledProgram) -> BTreeMap<String, U256> {
    if program.positions.is_empty() {
        return BTreeMap::new();
    }

    let mut const_u256: std::collections::HashMap<ValueId, U256> = std::collections::HashMap::new();
    for ir_node in program.ir.graph.nodes() {
        if let IrOp::ConstLiteral { canonical_bytes } = &ir_node.op
            && let Some(val) = decode_const_literal_u256(canonical_bytes)
            && let Some(&out_val) = ir_node.outputs.first()
        {
            let _ = const_u256.insert(out_val, val);
        }
    }

    let mut ir_index = DesiredIrActionIndex::build(program, &const_u256);
    let mut call_index: Option<DesiredContractCallIndex> = None;

    let mut targets: BTreeMap<String, U256> = BTreeMap::new();
    for pos in &program.positions {
        let receipt_addr = match pos.receipt_asset.kind {
            AssetKind::Native => None,
            AssetKind::Erc20(addr) => Some(addr),
        };
        // Deduplicate `(pool_address, receipt_addr)` into at most two distinct addresses.
        let (addr0, addr1) = match (pos.pool_address, receipt_addr) {
            (Some(a), Some(b)) if a == b => (Some(a), None),
            (Some(a), b) => (Some(a), b),
            (None, b) => (b, None),
        };

        // 1. Accumulate explicit IR action amounts (`Deposit`/`Swap` add, `Withdraw` subtracts).
        let mut net_target =
            ir_index.resolve_position(pos.chain, addr0, addr1, pos.protocol, pos.receipt_asset);

        // 2. If no IR high-level action matched, derive directly from concrete compiled `call`s.
        if net_target.is_zero() && !program.contract_calls.is_empty() {
            let calls = call_index.get_or_insert_with(|| DesiredContractCallIndex::build(program));
            let scope =
                if pos.layer_depth == 0 && matches!(pos.receipt_asset.kind, AssetKind::Native) {
                    NativeCallScope::Layer0Native
                } else {
                    NativeCallScope::TargetedOnly
                };
            net_target = calls.resolve_position(pos.chain, addr0, addr1, scope);
        }

        let _ = targets.insert(String::from(pos.id.as_str()), net_target);
    }

    // 3. Propagate non-zero parent targets to child wrapper layers that declare no direct action.
    for pos in &program.positions {
        let cur = targets.get(pos.id.as_str()).copied().unwrap_or(U256::ZERO);
        if cur.is_zero()
            && let Some(parent_id) = pos.parent.as_ref()
            && let Some(&parent_amt) = targets.get(parent_id.as_str())
            && !parent_amt.is_zero()
        {
            let _ = targets.insert(String::from(pos.id.as_str()), parent_amt);
        }
    }

    targets
}

#[cfg(test)]
mod derive_desired_targets_parity_tests {
    use super::*;
    use hpm_domain::{ReceiptStandard, SourceSpan};
    use hpm_execution_ir::{IrNode, NodeId, ValueId};
    use hpm_hcl::{CompileOptions, CompiledCallArg, CompiledContractCall, CompiledPosition};

    /// Verbatim quadratic reference implementation for differential parity proofs.
    fn reference_derive_desired_position_targets(
        program: &CompiledProgram,
    ) -> BTreeMap<String, U256> {
        let mut const_u256: BTreeMap<ValueId, U256> = BTreeMap::new();
        for ir_node in program.ir.graph.nodes() {
            if let IrOp::ConstLiteral { canonical_bytes } = &ir_node.op
                && let Some(val) = decode_const_literal_u256(canonical_bytes)
                && let Some(&out_val) = ir_node.outputs.first()
            {
                let _ = const_u256.insert(out_val, val);
            }
        }

        let mut targets: BTreeMap<String, U256> = BTreeMap::new();
        for pos in &program.positions {
            let mut net_target = U256::ZERO;
            let receipt_addr = match pos.receipt_asset.kind {
                AssetKind::Native => None,
                AssetKind::Erc20(addr) => Some(addr),
            };
            let matches_addr =
                |target: Address| pos.pool_address == Some(target) || receipt_addr == Some(target);

            for ir_node in program.ir.graph.nodes() {
                if ir_node.chain != pos.chain {
                    continue;
                }
                let ir_amount = ir_node
                    .inputs
                    .iter()
                    .find_map(|vid| const_u256.get(vid).copied());
                match &ir_node.op {
                    IrOp::Deposit {
                        protocol, target, ..
                    } if matches_addr(*target) || pos.protocol == Some(*protocol) => {
                        if let Some(amt) = ir_amount {
                            net_target = net_target.saturating_add(amt);
                        }
                    }
                    IrOp::Withdraw { protocol, target }
                        if matches_addr(*target) || pos.protocol == Some(*protocol) =>
                    {
                        if let Some(amt) = ir_amount {
                            net_target = net_target.saturating_sub(amt);
                        }
                    }
                    IrOp::Swap { asset_out, .. } if pos.receipt_asset == *asset_out => {
                        if let Some(amt) = ir_amount {
                            net_target = net_target.saturating_add(amt);
                        }
                    }
                    _ => {}
                }
            }

            if net_target.is_zero() {
                for call in &program.contract_calls {
                    if call.chain != pos.chain {
                        continue;
                    }
                    if matches_addr(call.target) {
                        let call_amt = if call.native_value.is_zero() {
                            call.args
                                .iter()
                                .find_map(|a| match a.value {
                                    CompiledCallArgValue::Uint256(v) => Some(v),
                                    _ => None,
                                })
                                .unwrap_or(U256::ZERO)
                        } else {
                            call.native_value
                        };
                        net_target = net_target.saturating_add(call_amt);
                    } else if pos.layer_depth == 0
                        && matches!(pos.receipt_asset.kind, AssetKind::Native)
                        && !call.native_value.is_zero()
                    {
                        net_target = net_target.saturating_add(call.native_value);
                    }
                }
            }

            let _ = targets.insert(String::from(pos.id.as_str()), net_target);
        }

        for pos in &program.positions {
            let cur = targets.get(pos.id.as_str()).copied().unwrap_or(U256::ZERO);
            if cur.is_zero()
                && let Some(parent_id) = pos.parent.as_ref()
                && let Some(&parent_amt) = targets.get(parent_id.as_str())
                && !parent_amt.is_zero()
            {
                let _ = targets.insert(String::from(pos.id.as_str()), parent_amt);
            }
        }

        targets
    }

    fn base_compiled_program() -> (CompiledProgram, IrNode) {
        let src = r#"
workspace "parity" {
  schema_version  = "1.0.0"
  default_backend = "multicall3"
  async_strategy  = "parallel_pre_async"
  base_currency   = asset.usdc_base
  owner           = "0x7A93c4e28B1F6D045E39A7c12D84F06b91e52A38"
}
asset "eth_base" {
  chain    = "base"
  native   = true
  decimals = 18
}
asset "weth_base" {
  chain    = "base"
  address  = "0x4200000000000000000000000000000000000006"
  decimals = 18
}
asset "usdc_base" {
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
}
swap "seed_swap" {
  chain            = "base"
  asset_in         = asset.eth_base
  asset_out        = asset.usdc_base
  amount_in        = raw(1, asset.eth_base)
  max_slippage_bps = bps(50)
}
"#;
        let outcome = compile_str("parity.hcl", src, None, &CompileOptions::default());
        assert!(
            outcome.program.is_some(),
            "seed strategy failed: {:?}",
            outcome.diagnostics
        );
        let mut prog = outcome.program.expect("seed strategy compiles");
        let template = prog
            .ir
            .graph
            .nodes()
            .first()
            .cloned()
            .expect("seed program has IR node");
        prog.positions.clear();
        prog.contract_calls.clear();
        (prog, template)
    }

    fn synth_addr(tag: u8, idx: u32) -> Address {
        let mut bytes = [0u8; 20];
        bytes[0] = tag;
        bytes[16..20].copy_from_slice(&idx.to_be_bytes());
        Address::new(bytes)
    }

    fn push_const_u256(
        prog: &mut CompiledProgram,
        template: &IrNode,
        chain: Chain,
        val: U256,
    ) -> ValueId {
        let vid = ValueId(
            u32::try_from(prog.ir.graph.nodes().len().saturating_add(10_000)).unwrap_or(u32::MAX),
        );
        let mut node = template.clone();
        node.id = NodeId(u32::try_from(prog.ir.graph.nodes().len()).unwrap_or(u32::MAX));
        node.chain = chain;
        // The decoder expects the Uint256 tag before the 32 big-endian bytes.
        let mut canonical_bytes = vec![2];
        canonical_bytes.extend_from_slice(&val.to_be_bytes::<32>());
        node.op = IrOp::ConstLiteral { canonical_bytes };
        node.inputs.clear();
        node.outputs.clear();
        node.outputs.push(vid);
        prog.ir.graph.push_node(node).expect("append constant");
        vid
    }

    fn push_ir_op(
        prog: &mut CompiledProgram,
        template: &IrNode,
        chain: Chain,
        op: IrOp,
        amount_vid: ValueId,
    ) {
        let mut node = template.clone();
        node.id = NodeId(u32::try_from(prog.ir.graph.nodes().len()).unwrap_or(u32::MAX));
        node.chain = chain;
        node.op = op;
        node.inputs.clear();
        node.inputs.push(amount_vid);
        node.outputs.clear();
        prog.ir.graph.push_node(node).expect("append action");
    }

    fn make_pos(
        id: &str,
        chain: Chain,
        protocol: Option<ProtocolId>,
        pool_address: Option<Address>,
        receipt_asset: AssetId,
        parent: Option<&str>,
        layer_depth: u8,
    ) -> CompiledPosition {
        CompiledPosition {
            id: PositionId::new(id).expect("valid position id"),
            parent: parent.map(|p| PositionId::new(p).expect("valid parent id")),
            layer_depth,
            chain,
            owner: Address::ZERO,
            protocol,
            protocol_slug: None,
            underlying_protocol: None,
            base_currency: AssetId::native(chain),
            layer_kind: String::from("test"),
            receipt_standard: ReceiptStandard::Erc20Fungible,
            receipt_asset,
            pool_address,
            pool_id: None,
            custody_root: B256::ZERO,
            span: SourceSpan::new(FileId(0), 0, 1),
        }
    }

    fn make_call(
        label: &str,
        node_id: NodeId,
        chain: Chain,
        target: Address,
        uint_arg: Option<U256>,
        native_value: U256,
    ) -> CompiledContractCall {
        let args = uint_arg.map_or_default(|v| {
            vec![CompiledCallArg {
                abi_type: String::from("uint256"),
                value_id: ValueId(0),
                value: CompiledCallArgValue::Uint256(v),
            }]
        });
        CompiledContractCall {
            node_id,
            label: String::from(label),
            chain,
            target,
            contract_alias: String::from("alias"),
            method_name: Some(String::from("supply")),
            selector: Some([0x12, 0x34, 0x56, 0x78]),
            native_value,
            native_value_input: None,
            args,
            encoded_calldata: None,
        }
    }

    fn assert_parity(prog: &CompiledProgram, label: &str) {
        let expected = reference_derive_desired_position_targets(prog);
        let actual = derive_desired_position_targets(prog);
        assert_eq!(actual, expected, "parity mismatch on {label}");
    }

    #[test]
    fn empty_positions_and_zero_actions_match_reference() {
        let (mut prog, _tpl) = base_compiled_program();
        assert_parity(&prog, "empty_positions");

        prog.positions.push(make_pos(
            "idle",
            Chain::Base,
            Some(ProtocolId::UniswapV3),
            Some(synth_addr(0x10, 1)),
            AssetId::erc20(Chain::Base, synth_addr(0x20, 1)),
            None,
            0,
        ));
        assert_parity(&prog, "zero_actions");
    }

    #[test]
    fn deposit_only_self_receipt_overlap_and_u256_max_saturation_match_reference() {
        let (mut prog, tpl) = base_compiled_program();
        let shared = synth_addr(0x30, 1);
        let other = synth_addr(0x30, 2);

        prog.positions.push(make_pos(
            "vault_self",
            Chain::Base,
            Some(ProtocolId::MorphoBlue),
            Some(shared),
            AssetId::erc20(Chain::Base, shared),
            None,
            0,
        ));
        prog.positions.push(make_pos(
            "dual_addr",
            Chain::Base,
            Some(ProtocolId::MorphoBlue),
            Some(shared),
            AssetId::erc20(Chain::Base, other),
            None,
            0,
        ));
        prog.positions.push(make_pos(
            "dup_id",
            Chain::Base,
            None,
            Some(shared),
            AssetId::erc20(Chain::Base, synth_addr(0x30, 9)),
            None,
            0,
        ));
        prog.positions.push(make_pos(
            "dup_id",
            Chain::Base,
            None,
            Some(other),
            AssetId::erc20(Chain::Base, synth_addr(0x30, 10)),
            None,
            0,
        ));
        prog.positions.push(make_pos(
            "child_wrapper",
            Chain::Base,
            None,
            Some(synth_addr(0x30, 99)),
            AssetId::erc20(Chain::Base, synth_addr(0x30, 100)),
            Some("vault_self"),
            1,
        ));

        let v100 = push_const_u256(&mut prog, &tpl, Chain::Base, U256::from(100u64));
        let v250 = push_const_u256(&mut prog, &tpl, Chain::Base, U256::from(250u64));
        push_ir_op(
            &mut prog,
            &tpl,
            Chain::Base,
            IrOp::Deposit {
                protocol: ProtocolId::MorphoBlue,
                target: shared,
                pool_id: None,
            },
            v100,
        );
        push_ir_op(
            &mut prog,
            &tpl,
            Chain::Base,
            IrOp::Deposit {
                protocol: ProtocolId::AaveV3,
                target: other,
                pool_id: None,
            },
            v250,
        );
        assert_parity(&prog, "deposit_inclusion_excl");

        let vmax = push_const_u256(&mut prog, &tpl, Chain::Base, U256::MAX);
        push_ir_op(
            &mut prog,
            &tpl,
            Chain::Base,
            IrOp::Deposit {
                protocol: ProtocolId::MorphoBlue,
                target: synth_addr(0x30, 77),
                pool_id: None,
            },
            vmax,
        );
        assert_parity(&prog, "deposit_u256_max_saturation");
    }

    #[test]
    fn withdraw_only_and_mixed_clamping_match_reference() {
        let (mut prog, tpl) = base_compiled_program();
        let p_a = synth_addr(0x40, 1);
        let p_b = synth_addr(0x40, 2);

        prog.positions.push(make_pos(
            "wd_only",
            Chain::Base,
            Some(ProtocolId::UniswapV3),
            Some(p_a),
            AssetId::erc20(Chain::Base, p_b),
            None,
            0,
        ));
        prog.positions.push(make_pos(
            "mixed_clamp",
            Chain::EthereumMainnet,
            Some(ProtocolId::MorphoBlue),
            Some(p_a),
            AssetId::erc20(Chain::EthereumMainnet, p_b),
            None,
            0,
        ));

        let v500 = push_const_u256(&mut prog, &tpl, Chain::Base, U256::from(500u64));
        push_ir_op(
            &mut prog,
            &tpl,
            Chain::Base,
            IrOp::Withdraw {
                protocol: ProtocolId::UniswapV3,
                target: p_a,
            },
            v500,
        );

        let v50 = push_const_u256(&mut prog, &tpl, Chain::EthereumMainnet, U256::from(50u64));
        let v200 = push_const_u256(&mut prog, &tpl, Chain::EthereumMainnet, U256::from(200u64));
        let v75 = push_const_u256(&mut prog, &tpl, Chain::EthereumMainnet, U256::from(75u64));
        let v25 = push_const_u256(&mut prog, &tpl, Chain::EthereumMainnet, U256::from(25u64));
        push_ir_op(
            &mut prog,
            &tpl,
            Chain::EthereumMainnet,
            IrOp::Deposit {
                protocol: ProtocolId::MorphoBlue,
                target: p_a,
                pool_id: None,
            },
            v50,
        );
        push_ir_op(
            &mut prog,
            &tpl,
            Chain::EthereumMainnet,
            IrOp::Withdraw {
                protocol: ProtocolId::MorphoBlue,
                target: p_b,
            },
            v200,
        );
        push_ir_op(
            &mut prog,
            &tpl,
            Chain::EthereumMainnet,
            IrOp::Deposit {
                protocol: ProtocolId::AaveV3,
                target: p_a,
                pool_id: None,
            },
            v75,
        );
        push_ir_op(
            &mut prog,
            &tpl,
            Chain::EthereumMainnet,
            IrOp::Swap {
                asset_in: AssetId::native(Chain::EthereumMainnet),
                asset_out: AssetId::erc20(Chain::EthereumMainnet, p_b),
                max_slippage_bps: 50,
                min_amount_out: None,
            },
            v25,
        );

        assert_parity(&prog, "withdraw_and_mixed_clamping");
        assert_eq!(
            derive_desired_position_targets(&prog).get("mixed_clamp"),
            Some(&U256::from(100)),
            "the early withdrawal clamps to zero before the deposit and swap"
        );
    }

    #[test]
    fn repeated_overlapping_lists_match_ordered_scan() {
        let (mut prog, tpl) = base_compiled_program();
        let chain = Chain::Base;
        let protocol = ProtocolId::MorphoBlue;
        let a = synth_addr(0x51, 1);
        let b = synth_addr(0x51, 2);
        let swap = synth_addr(0x51, 3);
        let missing = synth_addr(0x51, 4);
        let max = push_const_u256(&mut prog, &tpl, chain, U256::MAX);
        let [one, two, four, eight] =
            [1, 2, 4, 8].map(|n| push_const_u256(&mut prog, &tpl, chain, U256::from(n)));
        let deposit = |protocol, target| IrOp::Deposit {
            protocol,
            target,
            pool_id: None,
        };

        // The target and protocol lists start at the same ordinal but diverge later.
        // Saturate before subtracting MAX, then count each subsequent action once.
        for _ in 0..DesiredIrActionIndex::MIN_REPLAY_LIST_LEN {
            push_ir_op(&mut prog, &tpl, chain, deposit(protocol, a), max);
        }
        for (op, amount) in [
            (
                IrOp::Withdraw {
                    protocol,
                    target: a,
                },
                max,
            ),
            (deposit(ProtocolId::AaveV3, a), one),
            (deposit(ProtocolId::AaveV3, b), two),
            (deposit(protocol, synth_addr(0x51, 5)), four),
            (deposit(protocol, a), ValueId(u32::MAX)), // unresolved amount
            (
                IrOp::Swap {
                    asset_in: AssetId::native(chain),
                    asset_out: AssetId::erc20(chain, swap),
                    max_slippage_bps: 50,
                    min_amount_out: None,
                },
                eight,
            ),
        ] {
            push_ir_op(&mut prog, &tpl, chain, op, amount);
        }
        for _ in 0..2 {
            for pool in [None, Some(a), Some(b)] {
                for receipt in [a, b, swap, missing] {
                    for proto in [None, Some(protocol)] {
                        prog.positions.push(make_pos(
                            &format!("pos_{}", prog.positions.len()),
                            chain,
                            proto,
                            pool,
                            AssetId::erc20(chain, receipt),
                            None,
                            0,
                        ));
                    }
                }
            }
        }
        assert_parity(&prog, "repeated, aliased and distinct selections");
    }

    #[test]
    fn replay_totals_skip_cheap_paths_and_stay_bounded() {
        use std::collections::HashMap;

        let (mut prog, tpl) = base_compiled_program();
        let chain = Chain::Base;
        let protocol = ProtocolId::Weth;
        let asset = AssetId::native(chain);
        let one = push_const_u256(&mut prog, &tpl, chain, U256::from(1));
        let constants = HashMap::from([(one, U256::from(1))]);
        for i in 0..=DesiredIrActionIndex::MAX_REPLAY_TOTALS {
            let target = synth_addr(0x52, u32::try_from(i).expect("small test index"));
            prog.positions.push(make_pos(
                &format!("pos_{i}"),
                chain,
                Some(protocol),
                Some(target),
                asset,
                None,
                0,
            ));
            push_ir_op(
                &mut prog,
                &tpl,
                chain,
                IrOp::Deposit {
                    protocol,
                    target,
                    pool_id: None,
                },
                one,
            );
        }
        assert!(
            DesiredIrActionIndex::build(&prog, &constants)
                .replay_totals
                .is_none(),
            "deposit sums need no replay table"
        );
        let other = synth_addr(0x52, 999);
        push_ir_op(
            &mut prog,
            &tpl,
            chain,
            IrOp::Withdraw {
                protocol,
                target: other,
            },
            one,
        );
        let mut index = DesiredIrActionIndex::build(&prog, &constants);
        let _ = index.resolve_position(chain, Some(other), None, None, asset);
        assert_eq!(
            index.replay_totals.as_ref().map(HashMap::capacity),
            Some(0),
            "a single withdrawal should not allocate the table"
        );
        for pos in &prog.positions {
            let _ = index.resolve_position(chain, pos.pool_address, None, pos.protocol, asset);
        }
        assert_eq!(
            index.replay_totals.as_ref().map(HashMap::len),
            Some(DesiredIrActionIndex::MAX_REPLAY_TOTALS)
        );
        assert_parity(&prog, "more distinct selections than cache slots");
    }

    #[test]
    fn contract_call_fallbacks_layer0_and_targeted_match_reference() {
        let (mut prog, tpl) = base_compiled_program();
        let p_call = synth_addr(0x40, 3);
        let p_nat = synth_addr(0x40, 4);

        prog.positions.push(make_pos(
            "call_erc20",
            Chain::Base,
            None,
            Some(p_call),
            AssetId::erc20(Chain::Base, synth_addr(0x40, 5)),
            None,
            0,
        ));
        prog.positions.push(make_pos(
            "call_native_l0",
            Chain::Base,
            None,
            Some(p_nat),
            AssetId::native(Chain::Base),
            None,
            0,
        ));
        prog.positions.push(make_pos(
            "call_native_l1",
            Chain::Base,
            None,
            Some(p_nat),
            AssetId::native(Chain::Base),
            None,
            1,
        ));

        prog.contract_calls.push(make_call(
            "c1",
            NodeId(0),
            Chain::Base,
            p_call,
            Some(U256::from(777u64)),
            U256::ZERO,
        ));
        prog.contract_calls.push(make_call(
            "c2",
            NodeId(1),
            Chain::Base,
            p_nat,
            Some(U256::from(333u64)),
            U256::ZERO,
        ));
        prog.contract_calls.push(make_call(
            "c3",
            NodeId(2),
            Chain::Base,
            synth_addr(0x40, 88),
            None,
            U256::from(1_000u64),
        ));

        assert_parity(&prog, "contract_call_fallbacks");

        // All positions now select the same withdrawal list and no target or swap
        // list. The shared zero must leave their different call scopes and parents intact.
        prog.positions.push(make_pos(
            "child",
            Chain::Base,
            None,
            None,
            AssetId::native(Chain::Base),
            Some("call_erc20"),
            1,
        ));
        let protocol = ProtocolId::AaveV3;
        for pos in &mut prog.positions {
            pos.protocol = Some(protocol);
        }
        let amount = push_const_u256(&mut prog, &tpl, Chain::Base, U256::MAX);
        for _ in 0..DesiredIrActionIndex::MIN_REPLAY_LIST_LEN {
            push_ir_op(
                &mut prog,
                &tpl,
                Chain::Base,
                IrOp::Withdraw {
                    protocol,
                    target: synth_addr(0x40, 99),
                },
                amount,
            );
        }
        assert_parity(&prog, "shared zero before fallback and inheritance");
        assert_eq!(
            derive_desired_position_targets(&prog).get("child"),
            Some(&U256::from(777))
        );
    }

    #[test]
    fn large_adversarial_mixed_portfolio_matches_reference_bit_for_bit() {
        let (mut prog, tpl) = base_compiled_program();

        for i in 0..200u32 {
            let chain = if i % 2 == 0 {
                Chain::Base
            } else {
                Chain::EthereumMainnet
            };
            let proto = match i % 4 {
                0 => Some(ProtocolId::AaveV3),
                1 => Some(ProtocolId::MorphoBlue),
                2 => Some(ProtocolId::UniswapV3),
                _ => None,
            };
            let pool = synth_addr(0x50, i);
            let receipt = if i % 5 == 0 {
                AssetId::erc20(chain, pool)
            } else if i % 7 == 0 {
                AssetId::native(chain)
            } else {
                AssetId::erc20(chain, synth_addr(0x60, i))
            };
            let parent = (i > 0 && i % 11 == 0).then(|| format!("pos_{}", i.saturating_sub(1)));
            prog.positions.push(make_pos(
                &format!("pos_{i}"),
                chain,
                proto,
                Some(pool),
                receipt,
                parent.as_deref(),
                u8::from(i % 3 == 0),
            ));

            let dep_v = push_const_u256(
                &mut prog,
                &tpl,
                chain,
                U256::from(u64::from(i).saturating_add(10)),
            );
            push_ir_op(
                &mut prog,
                &tpl,
                chain,
                IrOp::Deposit {
                    protocol: proto.unwrap_or(ProtocolId::AaveV3),
                    target: pool,
                    pool_id: None,
                },
                dep_v,
            );
            if i % 3 == 0 {
                let wd_v = push_const_u256(
                    &mut prog,
                    &tpl,
                    chain,
                    U256::from(u64::from(i).saturating_add(20)),
                );
                push_ir_op(
                    &mut prog,
                    &tpl,
                    chain,
                    IrOp::Withdraw {
                        protocol: proto.unwrap_or(ProtocolId::AaveV3),
                        target: pool,
                    },
                    wd_v,
                );
            }
            if i % 4 == 0 {
                prog.contract_calls.push(make_call(
                    &format!("call_{i}"),
                    NodeId(i),
                    chain,
                    pool,
                    Some(U256::from(u64::from(i) * 100 + 5)),
                    if i % 8 == 0 {
                        U256::from(u64::from(i) + 1)
                    } else {
                        U256::ZERO
                    },
                ));
            }
        }

        assert_parity(&prog, "large_adversarial_200_pos");
    }
}

async fn fetch_pinned_block_asset_prices(
    erpc: &ErpcClient,
    registry: &ContractRegistry,
    header: SnapshotHeader,
    base_currency: AssetId,
    base_decimals: u8,
) -> BTreeMap<AssetId, AssetBasePrice> {
    let report =
        fetch_canonical_block_pricing(erpc, registry, &[header], base_currency, base_decimals)
            .await;
    let wad = U256::from(1_000_000_000_000_000_000u128);
    let mut prices = BTreeMap::new();
    for (&(blk, token_addr), price_known) in &report.table.by_block_and_token {
        if blk == header.block_number
            && let Known::Known(quote) = price_known
            && let Some(token_unit) = U256::from(10u64).checked_pow(U256::from(quote.decimals))
            && let Some(den) = token_unit.checked_mul(wad)
            && !den.is_zero()
            && !quote.price_base_e18.is_zero()
        {
            let _ = prices.insert(
                AssetId::erc20(header.chain, token_addr),
                AssetBasePrice {
                    num: quote.price_base_e18,
                    den,
                },
            );
        }
    }
    if let Some(Known::Known(native_quote)) = report.table.native_by_block.get(&header.block_number)
        && let Some(native_unit) = U256::from(10u64).checked_pow(U256::from(native_quote.decimals))
        && let Some(den) = native_unit.checked_mul(wad)
        && !den.is_zero()
        && !native_quote.price_base_e18.is_zero()
    {
        let _ = prices.insert(
            AssetId::native(header.chain),
            AssetBasePrice {
                num: native_quote.price_base_e18,
                den,
            },
        );
    }
    prices
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "assembles pre-seeded live fork REVM backend with fail-closed pin checks, code pins, L1 fee config, gas quote, and canonical AaveV3Oracle prices at pinned SnapshotHeader"
)]
fn assemble_live_fork_env(
    fork_builder: LiveForkBuilder<'_>,
    params: &SimEnvParams<'_>,
    live_header: SnapshotHeader,
    live_nonce: u64,
    core_accounts: BTreeMap<Address, FetchedAccountState>,
    prefetch_accounts: BTreeMap<Address, FetchedAccountState>,
    fee_settlement_addrs: &BTreeSet<Address>,
    base_l1_fee_config: BaseL1FeeConfig,
    canonical_prices: BTreeMap<AssetId, AssetBasePrice>,
    gas_quote: Option<PinnedGasQuote>,
) -> Result<PreparedSimEnv, ApiError> {
    let mut verified_codehashes = BTreeMap::new();
    let mut sealed_code_pins = Vec::with_capacity(params.target_selectors.len().saturating_add(1));
    if params.use_multicall {
        let mc3_code = core_accounts
            .get(&CANONICAL_MULTICALL3)
            .filter(|acct| !acct.code.is_empty())
            .ok_or_else(|| ApiError::ServiceUnavailable {
                diag_code: DiagCode::E7002,
                title: "Live RPC Multicall3 Code Fetch Failed",
                detail: format!(
                    "missing pinned Multicall3 bytecode at block #{}",
                    live_header.block_number
                ),
                instance: String::from(params.instance),
                trace_id: String::from(params.trace_id),
            })?
            .code
            .as_ref();
        let mc3_hash = keccak256(mc3_code);
        let _ = verified_codehashes.insert(CANONICAL_MULTICALL3, mc3_hash);
        sealed_code_pins.push(SealedCodePin {
            address: CANONICAL_MULTICALL3,
            expected_runtime_codehash: mc3_hash,
            invoked_selectors: Vec::new(),
            proxy: SealedProxyExpectation::None,
        });
    }
    if params.needs_guard {
        let guard_acct = core_accounts
            .get(&params.guard_address)
            .filter(|acct| {
                !acct.code.is_empty() && keccak256(acct.code.as_ref()) == params.guard_hash
            })
            .ok_or_else(|| ApiError::Unprocessable {
                diag_code: DiagCode::E3031,
                title: "Onchain HpmPostConditionGuard Verification Failed (FC-10)",
                detail: format!(
                    "pinned guard_address {:#x} at block #{} failed codehash verification",
                    params.guard_address, live_header.block_number
                ),
                instance: String::from(params.instance),
                trace_id: String::from(params.trace_id),
                diagnostics: Vec::new(),
            })?;
        let _ =
            verified_codehashes.insert(params.guard_address, keccak256(guard_acct.code.as_ref()));
    }
    let mut guard_code_checks = Vec::with_capacity(params.target_selectors.len());

    for (&target_addr, selectors) in params.target_selectors {
        let code_bytes = core_accounts
            .get(&target_addr)
            .filter(|acct| !acct.code.is_empty())
            .ok_or_else(|| ApiError::ServiceUnavailable {
                diag_code: DiagCode::E7002,
                title: "Live RPC Target Contract Code Fetch Failed",
                detail: format!(
                    "missing pinned bytecode for {target_addr:#x} at block #{}",
                    live_header.block_number
                ),
                instance: String::from(params.instance),
                trace_id: String::from(params.trace_id),
            })?
            .code
            .as_ref();
        let code_hash = keccak256(code_bytes);
        let _ = verified_codehashes.insert(target_addr, code_hash);
        sealed_code_pins.push(SealedCodePin {
            address: target_addr,
            expected_runtime_codehash: code_hash,
            invoked_selectors: Vec::from(selectors.as_slice()),
            proxy: SealedProxyExpectation::None,
        });
        guard_code_checks.push(CodehashCheck {
            target: target_addr,
            expectedHash: code_hash,
        });
    }

    let backend = match fork_builder {
        LiveForkBuilder::ServerRuntime(rt) => rt.build_live_fork_db(live_header).map_err(|e| {
            map_runtime_error(
                e,
                String::from(params.instance),
                String::from(params.trace_id),
            )
        })?,
        LiveForkBuilder::CustomLoopbackUrl { state, url } => {
            // Reuses a warm EIP-1898 block-hash-pinned `ErpcForkDb` (each owning its own
            // dedicated isolated `ErpcClient` on its OS-thread bridge runtime) via O(1) `share()`.
            let fork_cfg = build_loopback_sim_erpc_config(
                url,
                params.chain,
                params.instance,
                params.trace_id,
            )?;
            let fork_db = state
                .get_or_insert_loopback_fork_db(fork_cfg, live_header)
                .map_err(|err| match err {
                    LoopbackForkDbError::Rpc(rpc_err) => ApiError::ServiceUnavailable {
                        diag_code: DiagCode::E7002,
                        title: "RPC Client Initialization Failed",
                        detail: format!("{rpc_err}"),
                        instance: String::from(params.instance),
                        trace_id: String::from(params.trace_id),
                    },
                    LoopbackForkDbError::Sim(sim_err) => ApiError::Internal {
                        diag_code: DiagCode::E7002,
                        detail: format!("failed spawning live ErpcForkDb bridge: {sim_err}"),
                        instance: String::from(params.instance),
                        trace_id: String::from(params.trace_id),
                    },
                })?;
            SimBackendDb::ErpcFork(fork_db)
        }
    };

    if let SimBackendDb::ErpcFork(ref fork_db) = backend {
        seed_fork_db_accounts(
            fork_db,
            core_accounts,
            fee_settlement_addrs,
            params.instance,
            params.trace_id,
        )?;
        seed_fork_db_accounts(
            fork_db,
            prefetch_accounts,
            fee_settlement_addrs,
            params.instance,
            params.trace_id,
        )?;
    }

    Ok(PreparedSimEnv {
        header: live_header,
        backend,
        nonce: live_nonce,
        verified_codehashes,
        sealed_code_pins,
        guard_code_checks,
        base_l1_fee_config,
        canonical_prices,
        gas_quote,
        simulation_mode: "live_fork",
        guard_verified_onchain: params.needs_guard,
    })
}

fn assemble_live_fallback_offline_env(
    params: &SimEnvParams<'_>,
    live_header: SnapshotHeader,
    live_nonce: u64,
    mc3_code: &[u8],
    fetched_targets: &mut BTreeMap<Address, Vec<u8>>,
    canonical_prices: BTreeMap<AssetId, AssetBasePrice>,
) -> Result<PreparedSimEnv, ApiError> {
    // Live guard not deployed onchain (or Multicall3 / target missing bytecode):
    // execute strictly as non-signable `offline_witness` (NEVER cached for POST /v1/execute!).
    let effective_mc3 = if mc3_code.is_empty() {
        params.multicall3_bytes
    } else {
        mc3_code
    };
    let mc3_hash = keccak256(effective_mc3);

    let mut witness_contracts: BTreeMap<Address, Vec<u8>> = BTreeMap::new();
    let mut verified_codehashes = BTreeMap::new();
    let _ = verified_codehashes.insert(CANONICAL_MULTICALL3, mc3_hash);
    let _ = verified_codehashes.insert(params.guard_address, params.guard_hash);

    let mut sealed_code_pins = Vec::with_capacity(params.target_selectors.len().saturating_add(1));
    sealed_code_pins.push(SealedCodePin {
        address: CANONICAL_MULTICALL3,
        expected_runtime_codehash: mc3_hash,
        invoked_selectors: Vec::new(),
        proxy: SealedProxyExpectation::None,
    });
    let mut guard_code_checks = Vec::with_capacity(params.target_selectors.len());

    for (&target_addr, selectors) in params.target_selectors {
        let code_bytes = match fetched_targets.remove(&target_addr) {
            Some(live_bytes) if !live_bytes.is_empty() => live_bytes,
            _ if target_addr == canonical_weth_for_chain(params.chain) => {
                Vec::from(params.weth9_bytes)
            }
            _ => {
                return Err(ApiError::Unprocessable {
                    diag_code: DiagCode::E3031,
                    title: "Target Contract Has No Onchain Bytecode (FC-02)",
                    detail: format!(
                        "target contract {target_addr:#x} has no deployed bytecode at pinned block #{}",
                        live_header.block_number
                    ),
                    instance: String::from(params.instance),
                    trace_id: String::from(params.trace_id),
                    diagnostics: Vec::new(),
                });
            }
        };
        let code_hash = keccak256(&code_bytes);
        let _ = verified_codehashes.insert(target_addr, code_hash);
        sealed_code_pins.push(SealedCodePin {
            address: target_addr,
            expected_runtime_codehash: code_hash,
            invoked_selectors: Vec::from(selectors.as_slice()),
            proxy: SealedProxyExpectation::None,
        });
        guard_code_checks.push(CodehashCheck {
            target: target_addr,
            expectedHash: code_hash,
        });
        let _ = witness_contracts.insert(target_addr, code_bytes);
    }

    let backend = build_offline_witness_db(
        live_header,
        params.sender,
        live_nonce,
        &witness_contracts,
        effective_mc3,
        params.guard_address,
        params.guard_bytes,
        params.instance,
        params.trace_id,
    )?;

    Ok(PreparedSimEnv {
        header: live_header,
        backend,
        nonce: live_nonce,
        verified_codehashes,
        sealed_code_pins,
        guard_code_checks,
        base_l1_fee_config: BaseL1FeeConfig::realistic_offline_post_jovian(
            live_header.block_number,
        ),
        canonical_prices,
        gas_quote: None,
        simulation_mode: "offline_witness",
        guard_verified_onchain: false,
    })
}

fn prepare_offline_witness_env(params: &SimEnvParams<'_>) -> Result<PreparedSimEnv, ApiError> {
    let offline_header = build_local_revm_header(params.chain, params.now_secs);
    let mc3_hash = cached_local_sim_codehash(params.multicall3_bytes);
    let offline_nonce = params.nonce_override.unwrap_or(0);

    let mut witness_contracts: BTreeMap<Address, Vec<u8>> = BTreeMap::new();
    let mut verified_codehashes = BTreeMap::new();
    let _ = verified_codehashes.insert(CANONICAL_MULTICALL3, mc3_hash);
    let _ = verified_codehashes.insert(params.guard_address, params.guard_hash);

    let mut sealed_code_pins = Vec::with_capacity(params.target_selectors.len().saturating_add(1));
    sealed_code_pins.push(SealedCodePin {
        address: CANONICAL_MULTICALL3,
        expected_runtime_codehash: mc3_hash,
        invoked_selectors: Vec::new(),
        proxy: SealedProxyExpectation::None,
    });
    let mut guard_code_checks = Vec::with_capacity(params.target_selectors.len());

    for (&target_addr, selectors) in params.target_selectors {
        let chain_weth = canonical_weth_for_chain(params.chain);
        if target_addr != chain_weth {
            return Err(ApiError::Unprocessable {
                diag_code: DiagCode::E3031,
                title: "Live RPC Fork Required For Protocol Contract",
                detail: format!(
                    "offline local witness only bundles canonical WETH9 ({chain_weth:#x} on {}); configure eRPC or pass a loopback `rpc_url` to simulate contract {target_addr:#x} against live fork state",
                    params.chain.slug()
                ),
                instance: String::from(params.instance),
                trace_id: String::from(params.trace_id),
                diagnostics: Vec::new(),
            });
        }
        let code_hash = cached_local_sim_codehash(params.weth9_bytes);
        let _ = verified_codehashes.insert(target_addr, code_hash);
        sealed_code_pins.push(SealedCodePin {
            address: target_addr,
            expected_runtime_codehash: code_hash,
            invoked_selectors: Vec::from(selectors.as_slice()),
            proxy: SealedProxyExpectation::None,
        });
        guard_code_checks.push(CodehashCheck {
            target: target_addr,
            expectedHash: code_hash,
        });
        let _ = witness_contracts.insert(target_addr, Vec::from(params.weth9_bytes));
    }

    let backend = build_offline_witness_db(
        offline_header,
        params.sender,
        offline_nonce,
        &witness_contracts,
        params.multicall3_bytes,
        params.guard_address,
        params.guard_bytes,
        params.instance,
        params.trace_id,
    )?;

    Ok(PreparedSimEnv {
        header: offline_header,
        backend,
        nonce: offline_nonce,
        verified_codehashes,
        sealed_code_pins,
        guard_code_checks,
        base_l1_fee_config: BaseL1FeeConfig::realistic_offline_post_jovian(
            offline_header.block_number,
        ),
        canonical_prices: BTreeMap::new(),
        gas_quote: None,
        simulation_mode: "offline_witness",
        guard_verified_onchain: false,
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "private helper assembling deterministic offline witness snapshot accounts without cloning"
)]
fn build_offline_witness_db(
    header: SnapshotHeader,
    sender: Address,
    sender_nonce: u64,
    contracts: &BTreeMap<Address, Vec<u8>>,
    multicall3_bytes: &[u8],
    guard_address: Address,
    guard_bytes: &[u8],
    instance: &str,
    trace_id: &str,
) -> Result<SimBackendDb, ApiError> {
    let mut snapshot = OfflineWitnessSnapshot::pinned_to(header);
    snapshot.insert_eoa(
        sender,
        U256::from(100_000_000_000_000_000_000u128),
        sender_nonce,
    );
    snapshot.insert_eoa(DEFAULT_SIM_COINBASE, U256::ZERO, 0);
    let _ = snapshot
        .try_insert_contract(CANONICAL_MULTICALL3, multicall3_bytes, U256::ZERO, 1)
        .map_err(|err| ApiError::Internal {
            diag_code: DiagCode::E7002,
            detail: format!("failed seeding Multicall3 in offline witness DB: {err}"),
            instance: String::from(instance),
            trace_id: String::from(trace_id),
        })?;
    let _ = snapshot
        .try_insert_contract(guard_address, guard_bytes, U256::ZERO, 1)
        .map_err(|err| ApiError::Internal {
            diag_code: DiagCode::E7002,
            detail: format!("failed seeding HpmPostConditionGuard in offline witness DB: {err}"),
            instance: String::from(instance),
            trace_id: String::from(trace_id),
        })?;
    for (&addr, code) in contracts {
        let _ = snapshot
            .try_insert_contract(addr, code, U256::ZERO, 1)
            .map_err(|err| ApiError::Internal {
                diag_code: DiagCode::E7002,
                detail: format!("failed seeding contract {addr:#x} in offline witness DB: {err}"),
                instance: String::from(instance),
                trace_id: String::from(trace_id),
            })?;
    }
    Ok(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
        snapshot,
        WitnessMissPolicy::AllowEmptyAccountLookup,
    )))
}

struct CachedLocalSimBytecodes {
    multicall3: Bytes,
    weth9: Bytes,
    multicall3_hash: B256,
    weth9_hash: B256,
}

static CACHED_LOCAL_SIM_BYTECODES: std::sync::LazyLock<Result<CachedLocalSimBytecodes, String>> =
    std::sync::LazyLock::new(|| {
        let multicall3_vec = hex::decode(PROOF_MULTICALL3_RUNTIME_HEX)
            .map_err(|err| format!("failed decoding Multicall3 witness bytecode: {err}"))?;
        let weth9_vec = hex::decode(WETH9_RUNTIME_HEX)
            .map_err(|err| format!("failed decoding WETH9 witness bytecode: {err}"))?;
        let multicall3_hash = keccak256(&multicall3_vec);
        let weth9_hash = keccak256(&weth9_vec);
        Ok(CachedLocalSimBytecodes {
            multicall3: Bytes::from(multicall3_vec),
            weth9: Bytes::from(weth9_vec),
            multicall3_hash,
            weth9_hash,
        })
    });

fn cached_local_sim_codehash(bytes: &[u8]) -> B256 {
    if let Ok(cached) = CACHED_LOCAL_SIM_BYTECODES.as_ref() {
        if std::ptr::eq(bytes, cached.multicall3.as_ref()) {
            return cached.multicall3_hash;
        }
        if std::ptr::eq(bytes, cached.weth9.as_ref()) {
            return cached.weth9_hash;
        }
    }
    keccak256(bytes)
}

struct LocalSimBytecodes {
    multicall3: Bytes,
    weth9: Bytes,
}

fn decode_embedded_local_sim_bytecodes(
    instance: &str,
    trace_id: &str,
) -> Result<LocalSimBytecodes, ApiError> {
    let cached = CACHED_LOCAL_SIM_BYTECODES
        .as_ref()
        .map_err(|detail| ApiError::Internal {
            diag_code: DiagCode::E7002,
            detail: String::from(detail.as_str()),
            instance: String::from(instance),
            trace_id: String::from(trace_id),
        })?;
    Ok(LocalSimBytecodes {
        multicall3: Bytes::clone(&cached.multicall3),
        weth9: Bytes::clone(&cached.weth9),
    })
}

/// Solc-compiled runtime bytecode for canonical `WETH9` (used ONLY in non-signable offline witness mode).
const WETH9_RUNTIME_HEX: &str = "60806040526004361061009d575f3560e01c8063313ce56711610062578063313ce5671461018757806370a08231146101ad57806395d89b41146101d8578063a9059cbb14610207578063d0e30db014610226578063dd62ed3e1461022e575f80fd5b806306fdde03146100b0578063095ea7b3146100fe57806318160ddd1461012d57806323b872dd146101495780632e1a7d4d14610168575f80fd5b366100ac576100aa610264565b005b5f80fd5b3480156100bb575f80fd5b506100e86040518060400160405280600d81526020016c2bb930b83832b21022ba3432b960991b81525081565b6040516100f5919061075b565b60405180910390f35b348015610109575f80fd5b5061011d6101183660046107c2565b6102f5565b60405190151581526020016100f5565b348015610138575f80fd5b50475b6040519081526020016100f5565b348015610154575f80fd5b5061011d6101633660046107ea565b610361565b348015610173575f80fd5b506100aa610182366004610823565b6105c2565b348015610192575f80fd5b5061019b601281565b60405160ff90911681526020016100f5565b3480156101b8575f80fd5b5061013b6101c736600461083a565b5f6020819052908152604090205481565b3480156101e3575f80fd5b506100e8604051806040016040528060048152602001630ae8aa8960e31b81525081565b348015610212575f80fd5b5061011d6102213660046107c2565b610748565b6100aa610264565b348015610239575f80fd5b5061013b610248366004610853565b600160209081525f928352604080842090915290825290205481565b335f9081526020819052604081208054349290610282908490610898565b909155505060405134815233907fe1fffcc4923d04b559f4d29a8bfc6cda04eb5b0d3c460751c2402c5c5cc9109c9060200160405180910390a260405134815233905f907fddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef9060200160405180910390a3565b335f8181526001602090815260408083206001600160a01b038716808552925280832085905551919290917f8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b9259061034f9086815260200190565b60405180910390a35060015b92915050565b6001600160a01b0383165f908152602081905260408120548211156103cd5760405162461bcd60e51b815260206004820152601a60248201527f574554483a20696e73756666696369656e742062616c616e636500000000000060448201526064015b60405180910390fd5b6001600160a01b038416331480159061040957506001600160a01b0384165f9081526001602090815260408083203384529091529020545f1914155b15610511576001600160a01b0384165f9081526001602090815260408083203384529091529020548211156104805760405162461bcd60e51b815260206004820152601c60248201527f574554483a20696e73756666696369656e7420616c6c6f77616e63650000000060448201526064016103c4565b6001600160a01b0384165f908152600160209081526040808320338452909152812080548492906104b29084906108ab565b90915550506001600160a01b0384165f81815260016020908152604080832033808552908352928190205490519081529192917f8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925910160405180910390a35b6001600160a01b0384165f90815260208190526040812080548492906105389084906108ab565b90915550506001600160a01b0383165f9081526020819052604081208054849290610564908490610898565b92505081905550826001600160a01b0316846001600160a01b03167fddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef846040516105b091815260200190565b60405180910390a35060019392505050565b335f908152602081905260409020548111156106205760405162461bcd60e51b815260206004820152601a60248201527f574554483a20696e73756666696369656e742062616c616e636500000000000060448201526064016103c4565b335f908152602081905260408120805483929061063e9084906108ab565b909155505060405181815233907f7fcf532c15f0a6db0bd6d0e038bea71d30d808c7d98cb3bf7268a95bf5081b659060200160405180910390a26040518181525f9033907fddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef9060200160405180910390a36040515f90339083908381818185875af1925050503d805f81146106ee576040519150601f19603f3d011682016040523d82523d5f602084013e6106f3565b606091505b50509050806107445760405162461bcd60e51b815260206004820152601960248201527f574554483a20455448207472616e73666572206661696c65640000000000000060448201526064016103c4565b5050565b5f610754338484610361565b9392505050565b5f602080835283518060208501525f5b818110156107875785810183015185820160400152820161076b565b505f604082860101526040601f19601f8301168501019250505092915050565b80356001600160a01b03811681146107bd575f80fd5b919050565b5f80604083850312156107d3575f80fd5b6107dc836107a7565b946020939093013593505050565b5f805f606084860312156107fc575f80fd5b610805846107a7565b9250610813602085016107a7565b9150604084013590509250925092565b5f60208284031215610833575f80fd5b5035919050565b5f6020828403121561084a575f80fd5b610754826107a7565b5f8060408385031215610864575f80fd5b61086d836107a7565b915061087b602084016107a7565b90509250929050565b634e487b7160e01b5f52601160045260245ffd5b8082018082111561035b5761035b610884565b8181038181111561035b5761035b61088456fea2646970667358221220b50f36e54788d1d88fa2bb143e3a19dfadc406c4a893f51dcc33c63530cc701c64736f6c63430008180033";

const PROOF_MULTICALL3_RUNTIME_HEX: &str = "608060405260043610610033575f3560e01c8063174dea71146100375780634d2301cc1461006057806382ad56cb14610095575b5f80fd5b61004a610045366004610446565b6100a8565b6040516100579190610485565b60405180910390f35b34801561006b575f80fd5b5061008761007a366004610531565b6001600160a01b03163190565b604051908152602001610057565b61004a6100a3366004610446565b610288565b60605f828067ffffffffffffffff8111156100c5576100c561055e565b60405190808252806020026020018201604052801561010a57816020015b604080518082019091525f8152606060208201528152602001906001900390816100e35790505b5092505f5b8181101561022c573686868381811061012a5761012a610572565b905060200281019061013c9190610586565b6040810135948501949091505f806101576020850185610531565b6001600160a01b03168361016e60608701876105a4565b60405161017c9291906105e7565b5f6040518083038185875af1925050503d805f81146101b6576040519150601f19603f3d011682016040523d82523d5f602084013e6101bb565b606091505b5090925090506101d160408501602086016105f6565b1580156101dc575081155b156101e957805160208201fd5b604051806040016040528083151581526020018281525088868151811061021257610212610572565b60200260200101819052508460010194505050505061010f565b508134146102805760405162461bcd60e51b815260206004820152601a60248201527f4d756c746963616c6c333a2076616c7565206d69736d61746368000000000000604482015260640160405180910390fd5b505092915050565b6060818067ffffffffffffffff8111156102a4576102a461055e565b6040519080825280602002602001820160405280156102e957816020015b604080518082019091525f8152606060208201528152602001906001900390816102c25790505b5091505f5b81811015610280573685858381811061030957610309610572565b905060200281019061031b9190610615565b90505f8061032c6020840184610531565b6001600160a01b031661034260408501856105a4565b6040516103509291906105e7565b5f604051808303815f865af19150503d805f8114610389576040519150601f19603f3d011682016040523d82523d5f602084013e61038e565b606091505b5090925090506103a460408401602085016105f6565b1580156103af575081155b156103bc57805160208201fd5b60405180604001604052808315158152602001828152508685815181106103e5576103e5610572565b60200260200101819052508360010193505050506102ee565b5f8083601f84011261040e575f80fd5b50813567ffffffffffffffff811115610425575f80fd5b6020830191508360208260051b850101111561043f575f80fd5b9250929050565b5f8060208385031215610457575f80fd5b823567ffffffffffffffff81111561046d575f80fd5b610479858286016103fe565b90969095509350505050565b5f60208083018184528085518083526040925060408601915060408160051b8701018488015f5b8381101561052357888303603f19018552815180511515845287015187840187905280518785018190525f5b818110156104f4578281018a01518682016060015289016104d8565b505f85820160609081019190915296890196601f909101601f19169094019093019250908601906001016104ac565b509098975050505050505050565b5f60208284031215610541575f80fd5b81356001600160a01b0381168114610557575f80fd5b9392505050565b634e487b7160e01b5f52604160045260245ffd5b634e487b7160e01b5f52603260045260245ffd5b5f8235607e1983360301811261059a575f80fd5b9190910192915050565b5f808335601e198436030181126105b9575f80fd5b83018035915067ffffffffffffffff8211156105d3575f80fd5b60200191503681900382131561043f575f80fd5b818382375f9101908152919050565b5f60208284031215610606575f80fd5b81358015158114610557575f80fd5b5f8235605e1983360301811261059a575f80fdfea2646970667358221220880ab64ae54a3b6fd3b6834c95034089f28135202cca1e76d809086240921d5864736f6c63430008180033";

/// Optional request-level slippage/drain tightening overrides supplied to `POST /v1/simulate`.
#[derive(Clone, Copy, Debug)]
struct MandateCapOverrides {
    max_slippage_bps: Option<u16>,
    max_drain_bps: Option<u16>,
}

fn copy_risk_mandate(src: &RiskMandate) -> RiskMandate {
    RiskMandate {
        name: String::from(src.name.as_str()),
        chains: src.chains.iter().copied().collect(),
        protocols: src.protocols.iter().copied().collect(),
        max_slippage_bps: src.max_slippage_bps,
        max_drain_bps: src.max_drain_bps,
        health: src.health,
        mode: src.mode,
        raw_calldata: src.raw_calldata,
        metamorphic: src.metamorphic,
    }
}

fn intersect_borrow_authority(a: BorrowAuthority, b: BorrowAuthority) -> BorrowAuthority {
    match (a, b) {
        (BorrowAuthority::Forbidden, _) | (_, BorrowAuthority::Forbidden) => {
            BorrowAuthority::Forbidden
        }
        (BorrowAuthority::Permitted { cap: cap_a }, BorrowAuthority::Permitted { cap: cap_b }) => {
            match (cap_a, cap_b) {
                (None, None) => BorrowAuthority::Permitted { cap: None },
                (Some(cap), None) | (None, Some(cap)) => {
                    BorrowAuthority::Permitted { cap: Some(cap) }
                }
                (Some(ca), Some(cb)) if ca.asset() == cb.asset() => BorrowAuthority::Permitted {
                    cap: Some(if ca.raw() <= cb.raw() { ca } else { cb }),
                },
                (Some(_), Some(_)) => BorrowAuthority::Forbidden,
            }
        }
    }
}

fn tighten_health_band(a: HealthBand, b: HealthBand) -> Result<HealthBand, DomainError> {
    let intermediate_floor_bps = a.intermediate_floor_bps().max(b.intermediate_floor_bps());
    let target_bps = a
        .target_bps()
        .max(b.target_bps())
        .max(intermediate_floor_bps);
    let tolerance_bps = a.tolerance_bps().min(b.tolerance_bps()).min(target_bps);
    let borrow = intersect_borrow_authority(a.borrow(), b.borrow());
    HealthBand::new(target_bps, tolerance_bps, intermediate_floor_bps, borrow)
}

fn tighten_mandate_with_hcl(
    mandate: &mut RiskMandate,
    runtime_name: &str,
    hcl_mandate: &RiskMandate,
    instance: &str,
    trace_id: &str,
) -> Result<(), ApiError> {
    if !hcl_mandate.chains.is_empty() {
        if mandate.chains.is_empty() {
            mandate.chains = hcl_mandate.chains.iter().copied().collect();
        } else {
            mandate.chains.retain(|c| hcl_mandate.chains.contains(c));
            if mandate.chains.is_empty() {
                return Err(ApiError::BadRequest {
                    diag_code: DiagCode::E5001,
                    title: "Conflicting Risk Mandate Chain Allowlists",
                    detail: format!(
                        "governing HCL risk_mandate `{}` has no chain overlap with runtime mandate `{runtime_name}`",
                        hcl_mandate.name
                    ),
                    instance: String::from(instance),
                    trace_id: String::from(trace_id),
                });
            }
        }
    }

    if !hcl_mandate.protocols.is_empty() {
        if mandate.protocols.is_empty() {
            mandate.protocols = hcl_mandate.protocols.iter().copied().collect();
        } else {
            mandate
                .protocols
                .retain(|p| hcl_mandate.protocols.contains(p));
            if mandate.protocols.is_empty() {
                return Err(ApiError::BadRequest {
                    diag_code: DiagCode::E5001,
                    title: "Conflicting Risk Mandate Protocol Allowlists",
                    detail: format!(
                        "governing HCL risk_mandate `{}` has no protocol overlap with runtime mandate `{runtime_name}`",
                        hcl_mandate.name
                    ),
                    instance: String::from(instance),
                    trace_id: String::from(trace_id),
                });
            }
        }
    }

    if hcl_mandate.max_slippage_bps.raw() < mandate.max_slippage_bps.raw() {
        mandate.max_slippage_bps = hcl_mandate.max_slippage_bps;
    }
    if hcl_mandate.max_drain_bps.raw() < mandate.max_drain_bps.raw() {
        mandate.max_drain_bps = hcl_mandate.max_drain_bps;
    }
    mandate.health = tighten_health_band(mandate.health, hcl_mandate.health).map_err(|err| {
        ApiError::BadRequest {
            diag_code: DiagCode::E5001,
            title: "Invalid Governing Health Band",
            detail: format!(
                "failed tightening health band for risk_mandate `{}`: {err}",
                hcl_mandate.name
            ),
            instance: String::from(instance),
            trace_id: String::from(trace_id),
        }
    })?;
    if hcl_mandate.mode == MandateMode::Passive {
        mandate.mode = MandateMode::Passive;
    }
    if hcl_mandate.raw_calldata == RawCalldataPolicy::Disallowed {
        mandate.raw_calldata = RawCalldataPolicy::Disallowed;
    }
    if hcl_mandate.metamorphic == MetamorphicPolicy::RejectSelfDestruct {
        mandate.metamorphic = MetamorphicPolicy::RejectSelfDestruct;
    }
    Ok(())
}

fn apply_mandate_cap_overrides(
    mandate: &mut RiskMandate,
    overrides: MandateCapOverrides,
    instance: &str,
    trace_id: &str,
) -> Result<(), ApiError> {
    if let Some(slip) = overrides.max_slippage_bps {
        let parsed = Bps::new(u32::from(slip)).map_err(|err| ApiError::BadRequest {
            diag_code: DiagCode::E5001,
            title: "Invalid max_slippage_bps",
            detail: format!("{err}"),
            instance: String::from(instance),
            trace_id: String::from(trace_id),
        })?;
        if parsed.raw() > mandate.max_slippage_bps.raw() {
            return Err(ApiError::BadRequest {
                diag_code: DiagCode::E5001,
                title: "Request Loosens Governing Risk Mandate",
                detail: format!(
                    "requested max_slippage_bps ({}) exceeds governing risk mandate `{}` limit ({} bps)",
                    parsed.raw(),
                    mandate.name,
                    mandate.max_slippage_bps.raw()
                ),
                instance: String::from(instance),
                trace_id: String::from(trace_id),
            });
        }
        mandate.max_slippage_bps = parsed;
    }

    if let Some(drain) = overrides.max_drain_bps {
        let parsed = Bps::new(u32::from(drain)).map_err(|err| ApiError::BadRequest {
            diag_code: DiagCode::E5001,
            title: "Invalid max_drain_bps",
            detail: format!("{err}"),
            instance: String::from(instance),
            trace_id: String::from(trace_id),
        })?;
        if parsed.raw() > mandate.max_drain_bps.raw() {
            return Err(ApiError::BadRequest {
                diag_code: DiagCode::E5001,
                title: "Request Loosens Governing Risk Mandate",
                detail: format!(
                    "requested max_drain_bps ({}) exceeds governing risk mandate `{}` limit ({} bps)",
                    parsed.raw(),
                    mandate.name,
                    mandate.max_drain_bps.raw()
                ),
                instance: String::from(instance),
                trace_id: String::from(trace_id),
            });
        }
        mandate.max_drain_bps = parsed;
    }
    Ok(())
}

fn resolve_simulation_mandate(
    runtime_mandate: &RiskMandate,
    program: &CompiledProgram,
    sim_chain: Chain,
    overrides: MandateCapOverrides,
    instance: &str,
    trace_id: &str,
) -> Result<RiskMandate, ApiError> {
    let mut mandate = copy_risk_mandate(runtime_mandate);

    if !program.mandates.is_empty() {
        let mut names = String::new();
        for (idx, hcl_mandate) in program.mandates.values().enumerate() {
            if idx > 0 {
                names.push('+');
            }
            names.push_str(hcl_mandate.name.as_str());
            tighten_mandate_with_hcl(
                &mut mandate,
                runtime_mandate.name.as_str(),
                hcl_mandate,
                instance,
                trace_id,
            )?;
        }
        mandate.name = names;
    }

    if !mandate.chains.is_empty() && !mandate.chains.contains(&sim_chain) {
        return Err(ApiError::BadRequest {
            diag_code: DiagCode::E5001,
            title: "Chain Disallowed by Risk Mandate",
            detail: format!(
                "simulation target chain `{}` is outside governing risk mandate `{}` chain allowlist",
                sim_chain.slug(),
                mandate.name
            ),
            instance: String::from(instance),
            trace_id: String::from(trace_id),
        });
    }

    apply_mandate_cap_overrides(&mut mandate, overrides, instance, trace_id)?;
    Ok(mandate)
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn assert_plan_program_id(program: &CompiledProgram, actual: hpm_domain::ProgramId) {
        assert_eq!(
            actual,
            program.ir.compute_program_id(),
            "the planner must bind the canonical ID of the unmodified compiler IR"
        );
    }

    #[test]
    fn canonical_weth_for_chain_matches_each_network_and_distinguishes_arbitrum() {
        assert_eq!(
            canonical_weth_for_chain(Chain::EthereumMainnet),
            address!("0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2")
        );
        assert_eq!(
            canonical_weth_for_chain(Chain::Base),
            address!("0x4200000000000000000000000000000000000006")
        );
        assert_eq!(
            canonical_weth_for_chain(Chain::Optimism),
            address!("0x4200000000000000000000000000000000000006")
        );
        assert_eq!(
            canonical_weth_for_chain(Chain::ArbitrumOne),
            address!("0x82aF49447D8a07e3bd95BD0d56f35241523fBab1")
        );
        assert_ne!(
            canonical_weth_for_chain(Chain::ArbitrumOne),
            canonical_weth_for_chain(Chain::EthereumMainnet)
        );
        assert_ne!(
            canonical_weth_for_chain(Chain::ArbitrumOne),
            canonical_weth_for_chain(Chain::Base)
        );
    }

    #[test]
    fn cached_local_sim_bytecodes_match_fresh_decode_keccak_and_custom_slice_fallback()
    -> Result<(), String> {
        let first = decode_embedded_local_sim_bytecodes("/v1/simulate", "trace-1")
            .map_err(|e| format!("first decode failed: {e:?}"))?;
        let second = decode_embedded_local_sim_bytecodes("/v1/simulate", "trace-2")
            .map_err(|e| format!("second decode failed: {e:?}"))?;

        let expected_mc3 = hex::decode(PROOF_MULTICALL3_RUNTIME_HEX)
            .map_err(|e| format!("fresh mc3 hex decode: {e}"))?;
        let expected_weth =
            hex::decode(WETH9_RUNTIME_HEX).map_err(|e| format!("fresh weth hex decode: {e}"))?;

        if first.multicall3.as_ref() != expected_mc3.as_slice() {
            return Err(String::from(
                "cached Multicall3 bytes differ from fresh hex decode",
            ));
        }
        if first.weth9.as_ref() != expected_weth.as_slice() {
            return Err(String::from(
                "cached WETH9 bytes differ from fresh hex decode",
            ));
        }
        if !std::ptr::eq(first.multicall3.as_ref(), second.multicall3.as_ref()) {
            return Err(String::from(
                "repeated calls must share the same O(1) refcounted Multicall3 buffer",
            ));
        }
        if !std::ptr::eq(first.weth9.as_ref(), second.weth9.as_ref()) {
            return Err(String::from(
                "repeated calls must share the same O(1) refcounted WETH9 buffer",
            ));
        }
        if cached_local_sim_codehash(&first.multicall3) != keccak256(&expected_mc3) {
            return Err(String::from(
                "cached Multicall3 codehash differs from fresh keccak256",
            ));
        }
        if cached_local_sim_codehash(&first.weth9) != keccak256(&expected_weth) {
            return Err(String::from(
                "cached WETH9 codehash differs from fresh keccak256",
            ));
        }

        // Non-cached slices (both distinct buffers and shorter subslices sharing base pointer)
        // must fall back cleanly to keccak256(bytes).
        let custom = [0x60u8, 0x00, 0x60, 0x00, 0xf3];
        if cached_local_sim_codehash(&custom) != keccak256(custom) {
            return Err(String::from(
                "custom bytecode slice must fall back to keccak256",
            ));
        }
        let prefix_len = first.multicall3.len().saturating_sub(1);
        let prefix = first
            .multicall3
            .get(..prefix_len)
            .ok_or_else(|| String::from("expected non-empty multicall3 prefix"))?;
        if cached_local_sim_codehash(prefix) != keccak256(prefix) {
            return Err(String::from(
                "prefix slice sharing base pointer must NOT hit cached hash",
            ));
        }
        Ok(())
    }

    #[test]
    fn execute_unsigned_response_view_matches_owned_dto_byte_for_byte() {
        let tx = UnsignedEip1559TxDto {
            tx_index: 0,
            chain_id: 8453,
            chain: String::from("base"),
            from: String::from("0x7a93c4e28b1f6d045e39a7c12d84f06b91e52a38"),
            to: String::from("0xcA11bde05977b3631167028862bE2a173976CA11"),
            nonce: 7,
            value_wei: String::from("1000000000000000000"),
            max_fee_per_gas_wei: String::from("2000000"),
            max_priority_fee_per_gas_wei: String::from("100000"),
            gas_limit: 250_000,
            data_hex: String::from("0xd0e30db0"),
            calldata_blake3: String::from(
                "0x1111111111111111111111111111111111111111111111111111111111111111",
            ),
        };
        let owned = ExecuteUnsignedResponse {
            schema_version: String::from(SCHEMA_VERSION),
            verification: crate::dto::ApprovalVerificationMetadataDto {
                verified_binding: true,
                custody_mode: String::from("unsigned_client_side_only"),
                execution_id: String::from(
                    "0x2222222222222222222222222222222222222222222222222222222222222222",
                ),
                approval_digest: String::from(
                    "0x3333333333333333333333333333333333333333333333333333333333333333",
                ),
                certificate_expires_at_unix_secs: 1_795_876_500,
                remaining_validity_secs: 290,
                pinned_block_number: 54_218_400,
                pinned_block_hash: String::from(
                    "0x4444444444444444444444444444444444444444444444444444444444444444",
                ),
            },
            unsigned_transactions: vec![tx],
            signing_instructions: String::from(UNSIGNED_SIGNING_INSTRUCTIONS),
        };
        let view = ExecuteUnsignedResponseView {
            schema_version: SCHEMA_VERSION,
            verification: ApprovalVerificationMetadataView {
                verified_binding: true,
                custody_mode: "unsigned_client_side_only",
                execution_id: owned.verification.execution_id.as_str(),
                approval_digest: owned.verification.approval_digest.as_str(),
                certificate_expires_at_unix_secs: owned
                    .verification
                    .certificate_expires_at_unix_secs,
                remaining_validity_secs: owned.verification.remaining_validity_secs,
                pinned_block_number: owned.verification.pinned_block_number,
                pinned_block_hash: owned.verification.pinned_block_hash.as_str(),
            },
            unsigned_transactions: owned.unsigned_transactions.as_slice(),
            signing_instructions: UNSIGNED_SIGNING_INSTRUCTIONS,
        };
        assert_eq!(
            serde_json::to_vec(&view).ok(),
            serde_json::to_vec(&owned).ok(),
            "ExecuteUnsignedResponseView must serialize byte-for-byte identically to ExecuteUnsignedResponse"
        );
    }

    async fn post_authed_json<T: serde::de::DeserializeOwned>(
        app: axum::Router,
        token: &str,
        uri: &str,
        payload: serde_json::Value,
    ) -> T {
        use axum::body::Body;
        use axum::http::{Method, Request, StatusCode, header};
        use tower::ServiceExt as _;

        let req = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .header(crate::SESSION_HEADER, token)
            .body(Body::from(payload.to_string()))
            .expect("request");
        let resp = app.oneshot(req).await.expect("response");
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .expect("body bytes");
        assert_eq!(
            status,
            StatusCode::OK,
            "POST {uri} failed ({status}): {}",
            String::from_utf8_lossy(&bytes)
        );
        serde_json::from_slice(&bytes).expect("deserialize json")
    }

    const TEST_CACHED_PLAN_WETH_HCL: &str = r#"
workspace "cached_plan_weth_wrap" {
  schema_version  = "1.0.0"
  default_backend = "multicall3"
  async_strategy  = "parallel_pre_async"
  base_currency   = asset.usdc_base
  owner           = "0x7A93c4e28B1F6D045E39A7c12D84F06b91e52A38"
}
asset "eth_base" {
  chain    = "base"
  native   = true
  decimals = 18
}
asset "weth_base" {
  chain    = "base"
  address  = "0x4200000000000000000000000000000000000006"
  decimals = 18
}
asset "usdc_base" {
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
}
contract "weth_direct" {
  chain         = "base"
  address       = "0x4200000000000000000000000000000000000006"
  registry_ref  = "weth_base"
  verified_hash = "0x8a3a1f6a9f9dce633117adee5b458245835a8645a8c8726a26382a4622508b1c"
}
call "wrap_eth" {
  chain = "base"
  call  = weth_direct::deposit()
  value = 100000000000000000
}
"#;

    #[tokio::test]
    async fn plan_keeps_the_compiler_id_across_backend_and_address_overrides() {
        let token = "unit-plan-backend-token-0123456789abcdef0123456789abcdef";
        let state = build_compile_cache_test_state(token);
        let app = crate::build_router(state.share());
        let session = AuthenticatedSession::from_token(token);
        let sender = Address::repeat_byte(0x11);
        let executor = Address::repeat_byte(0x22);
        let mut first_program = None;
        for backend in [
            "weiroll",
            "multicall3",
            "raw_calldata",
            "makina:makina_core_v2",
            "makina:medici_v1",
            "makina:makina_x",
        ] {
            let plan: PlanApiResponse = post_authed_json(
                app.clone(),
                token,
                "/v1/plan",
                serde_json::json!({
                    "source": TEST_CACHED_PLAN_WETH_HCL, "backend": backend,
                    "sender": sender, "executor": executor,
                }),
            )
            .await;
            let cached = state
                .get_plan(&session.session_key, &plan.plan_id)
                .expect("plan");
            let program = cached.program.as_ref().expect("compiled program");
            let first = first_program.get_or_insert_with(|| Arc::clone(program));
            assert!(
                Arc::ptr_eq(first, program),
                "expected a compile hit after the first plan"
            );
            assert_eq!(
                plan.program_id,
                format!("{:#x}", program.ir.compute_program_id().0)
            );
            let bundle = plan.dag.atomic_bundles.first().expect("wrap bundle");
            assert_eq!(bundle.target, backend);
            assert_eq!(bundle.sender, sender.to_string());
            let expected_executor = if backend == "raw_calldata" {
                sender
            } else {
                executor
            };
            assert_eq!(bundle.executor, expected_executor.to_string());
        }
    }

    #[tokio::test]
    async fn cached_plan_program_reused_on_simulate_plan_id_with_identical_digest_and_zero_recompile()
     {
        let token = "unit-cached-plan-token-0123456789abcdef0123456789abcdef";
        let state = build_compile_cache_test_state(token);
        // Pin server clock so sequential `/v1/simulate` calls cannot cross a wall-clock second
        // boundary and mint differing `approval_digest` / certificate expiry values.
        state.set_clock_override_for_testing(Some(1_795_876_210));
        let app = crate::build_router(state.share());
        let source = TEST_CACHED_PLAN_WETH_HCL;

        // 1. POST /v1/plan populates CachedPlan.program with `Some(Arc<CompiledProgram>)`.
        let planned: PlanApiResponse = post_authed_json(
            app.clone(),
            token,
            "/v1/plan",
            serde_json::json!({ "source": source }),
        )
        .await;
        let session_key = AuthenticatedSession::from_token(token).session_key;
        let cached = state
            .get_plan(session_key.as_str(), planned.plan_id.as_str())
            .expect("plan cached");
        let cached_program = cached
            .program
            .as_ref()
            .map(Arc::clone)
            .expect("CachedPlan must retain Arc<CompiledProgram>");

        // 2. POST /v1/simulate by `plan_id` matches direct `source` simulation bit-for-bit.
        let sim_plan: SimulateResponse = post_authed_json(
            app.clone(),
            token,
            "/v1/simulate",
            serde_json::json!({ "plan_id": planned.plan_id, "chain": "base" }),
        )
        .await;
        let sim_src: SimulateResponse = post_authed_json(
            app.clone(),
            token,
            "/v1/simulate",
            serde_json::json!({ "source": source, "chain": "base" }),
        )
        .await;
        assert_eq!(
            sim_plan.report.approval_digest,
            sim_src.report.approval_digest
        );
        assert_eq!(sim_plan.execution_id, sim_src.execution_id);
        assert_eq!(sim_plan.plan_id, sim_src.plan_id);
        assert_eq!(sim_plan.report.success, sim_src.report.success);

        // 3. Proof of zero recompile: `program: Some(Arc)` succeeds even with invalid sentinel
        //    source, while `program: None` falls back cleanly to compiling `cached.source`.
        let sentinel_id = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let fallback_id = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        // A caller can insert a program with a stale ID through the public plan cache.
        let mut supplied = Arc::clone(&cached_program);
        Arc::make_mut(&mut supplied).program_id = hpm_domain::ProgramId(B256::ZERO);
        for (id, src_text, prog_opt) in [
            (sentinel_id, "not { valid hcl syntax !!!", Some(supplied)),
            (fallback_id, source, None),
        ] {
            state.cache_plan(
                session_key.as_str(),
                id,
                CachedPlan {
                    path: String::from("cached.hcl"),
                    source: String::from(src_text),
                    input_bindings: BTreeMap::new(),
                    sender: cached.sender,
                    executor: cached.executor,
                    backend: cached.backend,
                    async_strategy: cached.async_strategy,
                    base_currency: cached.base_currency,
                    program: prog_opt,
                    program_id: cached.program_id,
                },
            );
            let sim: SimulateResponse = post_authed_json(
                app.clone(),
                token,
                "/v1/simulate",
                serde_json::json!({ "plan_id": id, "chain": "base" }),
            )
            .await;
            assert_eq!(sim.report.approval_digest, sim_plan.report.approval_digest);
        }

        // Simulation must still derive the planner's ID from the actual IR.
        let req = serde_json::from_value(serde_json::json!({
            "plan_id": sentinel_id, "chain": "base"
        }))
        .expect("simulation request");
        let prep = prepare_simulation_plan_blocking(
            &state,
            &session_key,
            req,
            state.get_plan(&session_key, sentinel_id),
            String::from("/v1/simulate"),
            String::from("stale-id"),
        )
        .expect("prepare caller-supplied program");
        assert_eq!(prep.planned.plan.program_id, cached_program.program_id);

        state.set_clock_override_for_testing(None);
    }

    fn recached(plan: &CachedPlan) -> CachedPlan {
        CachedPlan {
            path: String::from(plan.path.as_str()),
            source: String::from(plan.source.as_str()),
            input_bindings: BTreeMap::new(),
            sender: plan.sender,
            executor: plan.executor,
            backend: plan.backend,
            async_strategy: plan.async_strategy,
            base_currency: plan.base_currency,
            program_id: plan.program_id,
            program: plan.program.as_ref().map(Arc::clone),
        }
    }

    #[tokio::test]
    async fn large_plans_release_old_programs_and_every_plan_id_still_simulates() {
        use std::fmt::Write as _;

        const PLANS: usize = 16;
        let token = "unit-plan-bytes-token-0123456789abcdef0123456789abcdef";
        let state = build_compile_cache_test_state(token);
        state.set_clock_override_for_testing(Some(1_795_876_210));
        let app = crate::build_router(state.share());
        // Two sessions take turns. Below the source limit, one costs the other a compile at most.
        let sessions = [
            format!("{token}:1111111111111111"),
            format!("{token}:2222222222222222"),
        ];
        let session_of = |i: usize| sessions.get(i % 2).expect("session");
        let key_of = |i: usize| AuthenticatedSession::from_token(session_of(i)).session_key;

        // 100 outputs each own a copy of the binding, so a 60 KB request retains 5 MB.
        let mut outputs = String::from("input \"chunk\" {\n  type = \"string\"\n}\n");
        for i in 0..100 {
            writeln!(outputs, "output \"o{i}\" {{ value = input.chunk }}").expect("output");
        }
        let request = |i: usize| {
            let source = TEST_CACHED_PLAN_WETH_HCL
                .replace("value = 100000000000000000", &format!("value = {}", i + 1));
            serde_json::json!({
                "source": format!("{source}{outputs}"),
                "input_bindings": {"chunk": "a".repeat(50_000)},
            })
        };
        let mut plan_ids = Vec::new();
        let mut in_use = None;
        for i in 0..PLANS {
            let plan: PlanApiResponse =
                post_authed_json(app.clone(), session_of(i), "/v1/plan", request(i)).await;
            // Hold the second plan like a simulation that started before the large plans came.
            if i == 1 {
                in_use = state.get_plan(&key_of(i), &plan.plan_id);
            }
            plan_ids.push(plan.plan_id);
        }

        let kept: Vec<bool> = plan_ids
            .iter()
            .enumerate()
            .map(|(i, id)| {
                let plan = state.get_plan(&key_of(i), id).expect("plan_id stays valid");
                plan.program.is_some()
            })
            .collect();
        let kept_count = kept.iter().filter(|kept| **kept).count();
        assert!(
            kept_count * 5_000_000 <= 48 * 1024 * 1024,
            "{kept_count} programs of 5 MB exceed the budget"
        );
        assert_eq!(
            kept.last(),
            Some(&true),
            "the newest plan keeps its program"
        );
        assert_eq!(kept.first(), Some(&false), "the oldest program goes first");
        assert!(
            in_use.expect("held plan").program.is_some(),
            "a plan in use keeps its program"
        );

        // The plan without a program simulates to exactly what its source does.
        let plan_id = plan_ids.first().expect("first plan");
        let by_id: SimulateResponse = post_authed_json(
            app.clone(),
            session_of(0),
            "/v1/simulate",
            serde_json::json!({"plan_id": plan_id, "chain": "base"}),
        )
        .await;
        let mut by_source = request(0);
        let _ = by_source
            .as_object_mut()
            .expect("request object")
            .insert(String::from("chain"), serde_json::json!("base"));
        let by_source: SimulateResponse =
            post_authed_json(app.clone(), session_of(0), "/v1/simulate", by_source).await;
        assert_eq!(&by_id.plan_id, plan_id);
        assert_eq!(by_id.plan_id, by_source.plan_id);
        assert_eq!(by_id.execution_id, by_source.execution_id);
        assert_eq!(by_id.approval_digest, by_source.approval_digest);
        // The other session still cannot use it.
        let (status, _) = post_authed_raw(
            app,
            session_of(1),
            "/v1/simulate",
            serde_json::json!({"plan_id": plan_id, "chain": "base"}),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        state.set_clock_override_for_testing(None);
    }

    #[tokio::test]
    async fn shipped_examples_fill_the_plan_cache_without_losing_a_plan_or_program() {
        let token = "unit-plan-examples-token-0123456789abcdef0123456789abcdef";
        let state = build_compile_cache_test_state(token);
        let app = crate::build_router(state.share());
        let session = AuthenticatedSession::from_token(token).session_key;
        let other = AuthenticatedSession::from_token(&format!("{token}:1111111111111111"));
        let capacity = state.config().artifact_cache_capacity;
        let examples = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples");
        let mut planned = 0usize;
        for entry in std::fs::read_dir(examples).expect("examples") {
            let path = entry.expect("entry").path();
            if path.extension().is_none_or(|ext| ext != "hcl") {
                continue;
            }
            let source = std::fs::read_to_string(&path).expect("example");
            let plan: PlanApiResponse = post_authed_json(
                app.clone(),
                token,
                "/v1/plan",
                serde_json::json!({"source": source}),
            )
            .await;
            planned += 1;
            let saved = state.get_plan(&session, &plan.plan_id).expect("plan");
            let key_of = |i: usize| {
                if i.is_multiple_of(2) {
                    session.as_str()
                } else {
                    other.session_key.as_str()
                }
            };
            for i in 0..capacity {
                state.cache_plan(key_of(i), &format!("{i}"), recached(&saved));
            }
            for i in 0..capacity {
                let kept = state.get_plan(key_of(i), &format!("{i}"));
                assert!(kept.is_some(), "{} lost plan {i}", path.display());
                assert_eq!(
                    kept.is_some_and(|plan| plan.program.is_some()),
                    saved.program.is_some(),
                    "{} lost program {i}",
                    path.display()
                );
            }
        }
        assert_eq!(planned, 14, "every shipped example plans");
    }

    #[tokio::test]
    async fn plan_without_program_is_unknown_once_its_source_compiles_to_another_program() {
        let token = "unit-plan-changed-token-0123456789abcdef0123456789abcdef";
        let state = build_compile_cache_test_state(token);
        let app = crate::build_router(state.share());
        let session = AuthenticatedSession::from_token(token).session_key;
        let planned: PlanApiResponse = post_authed_json(
            app.clone(),
            token,
            "/v1/plan",
            serde_json::json!({"source": TEST_CACHED_PLAN_WETH_HCL}),
        )
        .await;
        let saved = state.get_plan(&session, &planned.plan_id).expect("plan");
        let mut changed = recached(&saved);
        changed.program = None;
        changed.program_id = hpm_domain::ProgramId(B256::ZERO);
        state.cache_plan(&session, &planned.plan_id, changed);

        let simulate = |plan_id: &str| {
            let body = serde_json::json!({"plan_id": plan_id, "chain": "base"});
            post_authed_raw(app.clone(), token, "/v1/simulate", body)
        };
        let unknown_id = format!("{:#x}", B256::ZERO);
        let (status, body) = simulate(&planned.plan_id).await;
        let (unknown_status, unknown) = simulate(&unknown_id).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(unknown_status, StatusCode::NOT_FOUND);
        let unknown = String::from_utf8(unknown).expect("utf8");
        assert_eq!(
            String::from_utf8(body).expect("utf8"),
            unknown.replace(&unknown_id, &planned.plan_id)
        );
    }

    async fn post_authed_raw(
        app: axum::Router,
        token: &str,
        uri: &str,
        payload: serde_json::Value,
    ) -> (StatusCode, Vec<u8>) {
        use axum::body::Body;
        use axum::http::{Method, Request, header};
        use tower::ServiceExt as _;

        let req = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .header(crate::SESSION_HEADER, token)
            // Keep request-specific trace IDs stable for byte comparisons of 422 bodies.
            .header(
                crate::TRACEPARENT_HEADER,
                "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            )
            .body(Body::from(payload.to_string()))
            .expect("request");
        let resp = app.oneshot(req).await.expect("response");
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
            .await
            .expect("body bytes");
        (status, bytes.to_vec())
    }

    fn build_compile_cache_test_state(token: &str) -> ApiState {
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
        ApiState::from_workspace(&root, cfg, rt_cfg).expect("ApiState")
    }

    const TEST_WARNING_UNBOUND_INPUT_HCL: &str = r#"
workspace "warn_unbound_input" {
  schema_version  = "1.0.0"
  default_backend = "multicall3"
  async_strategy  = "parallel_pre_async"
  base_currency   = asset.usdc_base
  owner           = "0x7A93c4e28B1F6D045E39A7c12D84F06b91e52A38"
}
input "required_wei" {
  type = "uint256"
}
asset "eth_base" {
  chain    = "base"
  native   = true
  decimals = 18
}
asset "weth_base" {
  chain    = "base"
  address  = "0x4200000000000000000000000000000000000006"
  decimals = 18
}
asset "usdc_base" {
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
}
contract "weth_direct" {
  chain         = "base"
  address       = "0x4200000000000000000000000000000000000006"
  registry_ref  = "weth_base"
  verified_hash = "0x8a3a1f6a9f9dce633117adee5b458245835a8645a8c8726a26382a4622508b1c"
}
call "wrap_eth" {
  chain = "base"
  call  = weth_direct::deposit()
  value = 100000000000000000
}
"#;

    #[tokio::test]
    async fn simulate_by_plan_reuses_only_the_matching_compile_and_preserves_warnings() {
        let token = "unit-warn-sim-token-0123456789abcdef0123456789abcdef";
        let session = AuthenticatedSession::from_token(token).session_key;
        let state = build_compile_cache_test_state(token);
        state.set_clock_override_for_testing(Some(1_795_876_210));
        let app = crate::build_router(state.share());
        let source = format!(
            "{TEST_WARNING_UNBOUND_INPUT_HCL}\ninput \"price\" {{ type = \"uint256\" }}\ninput \"fee\" {{ type = \"uint256\" }}\n"
        );
        let path = "preview.hcl";
        let request = serde_json::json!({
            "source": source, "path": path, "input_bindings": { "required_wei": "100" }
        });
        let plan: PlanApiResponse =
            post_authed_json(app.clone(), token, "/v1/plan", request.clone()).await;
        let saved = state.get_plan(&session, &plan.plan_id).expect("plan");
        assert!(saved.program.is_none());
        assert_eq!(plan.diagnostics.warning_count, 2);
        // Plan-ID requests use the planned path and bindings even when the request omits them.
        let simulation = serde_json::json!({"plan_id": plan.plan_id, "chain": "base"});
        let cold = post_authed_raw(app.clone(), token, "/v1/simulate", simulation.clone()).await;
        assert_eq!(cold.0, StatusCode::OK);
        let cold_review = state.latest_review(&session).expect("cold review");

        let compiled: CompileResponse =
            post_authed_json(app.clone(), token, "/v1/compile", request).await;
        assert_eq!(compiled.diagnostics, plan.diagnostics);
        let charge = state.compile_cache_stats();
        let key = state.compile_cache_key(
            &session,
            path,
            &source,
            &saved.input_bindings,
            CompileMode::Check,
        );
        let artifact = state.get_cached_compile(&key).expect("private compile");
        let program = artifact.program.as_ref().expect("retained program");
        for scope in [session.as_str(), "other-session"] {
            let prepared = prepare_simulation_plan_blocking(
                &state,
                scope,
                serde_json::from_value(simulation.clone()).expect("simulation"),
                Some(Arc::clone(&saved)),
                String::from("/v1/simulate"),
                String::from("warning-test"),
            )
            .expect("prepare");
            assert_eq!(Arc::ptr_eq(program, &prepared.program), scope == session);
        }

        let warm = post_authed_raw(app.clone(), token, "/v1/simulate", simulation).await;
        assert_eq!(cold, warm);
        let latest = state.latest_review(&session).expect("review");
        assert_eq!(latest.plan, cold_review.plan);
        assert_eq!(latest.plan.diagnostics, plan.diagnostics);
        assert!(!latest.simulation.signable);

        let conflict = serde_json::json!({
            "plan_id": plan.plan_id, "input_bindings": { "required_wei": "101" }
        });
        let (status, _) = post_authed_raw(app, token, "/v1/simulate", conflict).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(state.compile_cache_stats(), charge);
    }

    #[tokio::test]
    async fn diff_replays_are_local_to_each_successful_request() {
        use std::fmt::Write as _;

        let token = "unit-diff-replay-token-0123456789abcdef0123456789abcdef";
        let app = crate::build_router(build_compile_cache_test_state(token));
        let session = format!("{token}:0123456789abcdef");
        let mut first = None;
        // Identical action ordinals with different amounts, a failed compile and a warm repeat.
        for (amount, expected) in [
            ("7", Some("64")),
            ("invalid.", None),
            ("9", Some("96")),
            ("7", Some("64")),
        ] {
            let mut source = String::from(TEST_CACHED_PLAN_WETH_HCL);
            for id in ["a", "b"] {
                writeln!(
                    source,
                    r#"position "{id}" {{
  chain = "base"
  protocol = "weth"
  receipt_asset = asset.weth_base
}}"#
                )
                .expect("position");
            }
            for i in 0..16 {
                writeln!(
                    source,
                    r#"deposit "d{i}" {{
  position = position.a
  amount = raw({amount}, asset.eth_base)
}}
withdraw "w{i}" {{
  position = position.b
  amount = 3
}}"#
                )
                .expect("actions");
            }
            let (status, body) = post_authed_raw(
                app.clone(),
                &session,
                "/v1/diff",
                serde_json::json!({ "source": source, "observed_positions": [] }),
            )
            .await;
            let Some(expected) = expected else {
                assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
                continue;
            };
            assert_eq!(status, StatusCode::OK);
            let diff: DiffResponse = serde_json::from_slice(&body).expect("diff");
            let targets: Vec<_> = diff
                .entries
                .iter()
                .map(|entry| (entry.position_id.as_str(), entry.desired_raw.as_str()))
                .collect();
            assert_eq!(targets, [("a", expected), ("b", expected)]);
            if amount == "7" {
                if let Some(previous) = &first {
                    assert_eq!(&body, previous);
                } else {
                    first = Some(body);
                }
            }
        }
    }

    #[tokio::test]
    async fn queued_compile_reuses_the_requested_response_after_admission() {
        use futures_util::FutureExt as _;

        for render_miette in [false, true] {
            let state = build_compile_cache_test_state(
                "unit-cache-queue-token-0123456789abcdef0123456789abcdef",
            );
            let mut permits = Vec::new();
            while let Some(Some(permit)) = state.acquire_cpu_permit().now_or_never() {
                permits.push(permit);
            }
            let request = || CompileRequest {
                path: None,
                source: String::from(TEST_WARNING_UNBOUND_INPUT_HCL),
                mode: None,
                input_bindings: BTreeMap::new(),
                render_miette,
            };
            let mut queued = std::pin::pin!(post_compile(
                State(state.share()),
                None,
                None,
                Json(request())
            ));
            assert!(futures_util::poll!(queued.as_mut()).is_pending());

            // Model a worker publishing its result before releasing its permit.
            let key = state.compile_cache_key(
                "unscoped",
                "strategy.hcl",
                TEST_WARNING_UNBOUND_INPUT_HCL,
                &BTreeMap::new(),
                CompileMode::Check,
            );
            let expected = compile_and_cache_json(&state, Some(key), request(), CompileMode::Check);
            drop(permits);
            let response = queued
                .now_or_never()
                .expect("cache hit should finish without spawning another worker")
                .expect("compile");
            assert_eq!(
                axum::body::to_bytes(response.into_body(), expected.len())
                    .await
                    .expect("read cached body"),
                expected,
            );
        }
    }

    #[tokio::test]
    async fn compile_cache_byte_exact_parity_across_compile_plan_and_diff() {
        let token = "unit-cache-parity-token-0123456789abcdef0123456789abcdef";
        let state = build_compile_cache_test_state(token);
        let app = crate::build_router(state.share());
        let session = format!("{token}:0123456789abcdef");

        // 1. POST /v1/compile cold miss vs warm hit (render_miette false & true) are byte-exact.
        let (st1, compile_cold) = post_authed_raw(
            app.clone(),
            &session,
            "/v1/compile",
            serde_json::json!({ "source": TEST_CACHED_PLAN_WETH_HCL, "path": "weth.hcl", "render_miette": false }),
        )
        .await;
        assert_eq!(st1, StatusCode::OK);
        assert_eq!(state.compile_cache_stats().0, 1);

        let (st2, compile_warm) = post_authed_raw(
            app.clone(),
            &session,
            "/v1/compile",
            serde_json::json!({ "source": TEST_CACHED_PLAN_WETH_HCL, "path": "weth.hcl", "render_miette": false }),
        )
        .await;
        assert_eq!(st2, StatusCode::OK);
        assert_eq!(compile_cold, compile_warm);

        let (st3, compile_miette) = post_authed_raw(
            app.clone(),
            &session,
            "/v1/compile",
            serde_json::json!({ "source": TEST_CACHED_PLAN_WETH_HCL, "path": "weth.hcl", "render_miette": true }),
        )
        .await;
        assert_eq!(st3, StatusCode::OK);
        assert_eq!(compile_cold, compile_miette);
        assert_eq!(state.compile_cache_stats().0, 1);

        // 2. POST /v1/plan warm hit matches a completely fresh cold ApiState byte-for-byte.
        let (plan_warm_st, plan_warm) = post_authed_raw(
            app.clone(),
            &session,
            "/v1/plan",
            serde_json::json!({ "source": TEST_CACHED_PLAN_WETH_HCL, "path": "weth.hcl" }),
        )
        .await;
        assert_eq!(plan_warm_st, StatusCode::OK);
        let fresh_plan_app = crate::build_router(build_compile_cache_test_state(token));
        let (plan_cold_st, plan_cold) = post_authed_raw(
            fresh_plan_app,
            &session,
            "/v1/plan",
            serde_json::json!({ "source": TEST_CACHED_PLAN_WETH_HCL, "path": "weth.hcl" }),
        )
        .await;
        assert_eq!(plan_cold_st, StatusCode::OK);
        assert_eq!(plan_warm, plan_cold);

        // 3. POST /v1/diff warm hit matches fresh cold ApiState byte-for-byte (both explicit
        //    observed_positions AND server snapshot paths).
        let explicit_obs = serde_json::json!([
            {
                "position_id": "legacy_pos",
                "chain": "base",
                "protocol": "aave_v3",
                "receipt_asset": "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
                "receipt_amount_raw": "5000000"
            }
        ]);
        for payload in [
            serde_json::json!({ "source": TEST_CACHED_PLAN_WETH_HCL, "path": "weth.hcl" }),
            serde_json::json!({
                "source": TEST_CACHED_PLAN_WETH_HCL,
                "path": "weth.hcl",
                "observed_positions": explicit_obs
            }),
        ] {
            let (diff_warm_st, diff_warm) =
                post_authed_raw(app.clone(), &session, "/v1/diff", payload.clone()).await;
            assert_eq!(diff_warm_st, StatusCode::OK);
            let fresh_diff_app = crate::build_router(build_compile_cache_test_state(token));
            let (diff_cold_st, diff_cold) =
                post_authed_raw(fresh_diff_app, &session, "/v1/diff", payload).await;
            assert_eq!(diff_cold_st, StatusCode::OK);
            assert_eq!(diff_warm, diff_cold);
        }
    }

    #[tokio::test]
    async fn compile_cache_isolates_sessions_and_distinguishes_mode_vars_path_and_miette() {
        let token = "unit-cache-iso-token-0123456789abcdef0123456789abcdef";
        let state = build_compile_cache_test_state(token);
        let app = crate::build_router(state.share());
        let session_a = format!("{token}:1111111111111111");
        let session_b = format!("{token}:2222222222222222");

        // Session A warms cache -> 1 entry.
        let (sa, bytes_a) = post_authed_raw(
            app.clone(),
            &session_a,
            "/v1/compile",
            serde_json::json!({ "source": TEST_WARNING_UNBOUND_INPUT_HCL, "path": "a.hcl", "mode": "check", "render_miette": false }),
        )
        .await;
        assert_eq!(sa, StatusCode::OK);
        assert_eq!(state.compile_cache_stats().0, 1);

        // Session B with identical payload MUST miss cache (2 entries) and return identical JSON.
        let (sb, bytes_b) = post_authed_raw(
            app.clone(),
            &session_b,
            "/v1/compile",
            serde_json::json!({ "source": TEST_WARNING_UNBOUND_INPUT_HCL, "path": "a.hcl", "mode": "check", "render_miette": false }),
        )
        .await;
        assert_eq!(sb, StatusCode::OK);
        assert_eq!(bytes_a, bytes_b);
        assert_eq!(state.compile_cache_stats().0, 2);

        // Same session with render_miette: true populates miette on the same entry (still 2 entries)
        // and includes rendered_diagnostics while render_miette: false keeps it null.
        let (sm, bytes_miette) = post_authed_raw(
            app.clone(),
            &session_a,
            "/v1/compile",
            serde_json::json!({ "source": TEST_WARNING_UNBOUND_INPUT_HCL, "path": "a.hcl", "mode": "check", "render_miette": true }),
        )
        .await;
        assert_eq!(sm, StatusCode::OK);
        assert_eq!(state.compile_cache_stats().0, 2);
        let parsed_no_m: CompileResponse = serde_json::from_slice(&bytes_a).expect("parse");
        let parsed_m: CompileResponse = serde_json::from_slice(&bytes_miette).expect("parse");
        assert!(parsed_no_m.rendered_diagnostics.is_none());
        assert!(parsed_m.rendered_diagnostics.is_some());
        assert!(parsed_m.diagnostics.warning_count >= 1);

        let fresh = crate::build_router(build_compile_cache_test_state(token));
        let (status, direct) = post_authed_raw(
            fresh,
            &session_a,
            "/v1/compile",
            serde_json::json!({ "source": TEST_WARNING_UNBOUND_INPUT_HCL, "path": "a.hcl", "mode": "check", "render_miette": true }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(bytes_miette, direct);

        // Same source in mode="plan" fails closed on unbound input (E2006) -> distinct entry (3).
        let (sp, bytes_plan_mode) = post_authed_raw(
            app.clone(),
            &session_a,
            "/v1/compile",
            serde_json::json!({ "source": TEST_WARNING_UNBOUND_INPUT_HCL, "path": "a.hcl", "mode": "plan" }),
        )
        .await;
        assert_eq!(sp, StatusCode::OK);
        assert_eq!(state.compile_cache_stats().0, 3);
        let parsed_plan: CompileResponse = serde_json::from_slice(&bytes_plan_mode).expect("parse");
        assert!(!parsed_plan.success);
        assert!(parsed_plan.diagnostics.error_count > 0);

        // Providing input_bindings resolves the warning -> distinct entry (4) with 0 warnings.
        let (sv, bytes_bound) = post_authed_raw(
            app.clone(),
            &session_a,
            "/v1/compile",
            serde_json::json!({
                "source": TEST_WARNING_UNBOUND_INPUT_HCL,
                "path": "a.hcl",
                "mode": "plan",
                "input_bindings": { "required_wei": "100" }
            }),
        )
        .await;
        assert_eq!(sv, StatusCode::OK);
        assert_eq!(state.compile_cache_stats().0, 4);
        let parsed_bound: CompileResponse = serde_json::from_slice(&bytes_bound).expect("parse");
        assert!(parsed_bound.success);
        assert_eq!(parsed_bound.diagnostics.error_count, 0);
        assert_eq!(parsed_bound.diagnostics.warning_count, 0);

        // Different logical path creates distinct entry (5).
        let (spath, _) = post_authed_raw(
            app,
            &session_a,
            "/v1/compile",
            serde_json::json!({ "source": TEST_WARNING_UNBOUND_INPUT_HCL, "path": "b.hcl", "mode": "check" }),
        )
        .await;
        assert_eq!(spath, StatusCode::OK);
        assert_eq!(state.compile_cache_stats().0, 5);
    }

    #[tokio::test]
    async fn plan_replays_each_cached_warning_without_promoting_the_program_to_simulation() {
        let token = "unit-plan-warnings-token-0123456789abcdef0123456789abcdef";
        let session_key = AuthenticatedSession::from_token(token).session_key;
        let state = build_compile_cache_test_state(token);
        let app = crate::build_router(state.share());
        let source = format!(
            "{TEST_WARNING_UNBOUND_INPUT_HCL}\ninput \"another_amount\" {{\n  type = \"uint256\"\n}}\n"
        );
        let compiled: CompileResponse = post_authed_json(
            app.clone(),
            token,
            "/v1/compile",
            serde_json::json!({"source": source}),
        )
        .await;
        assert_eq!(compiled.diagnostics.warning_count, 2);
        let key = state.compile_cache_key(
            &session_key,
            "strategy.hcl",
            &source,
            &BTreeMap::new(),
            CompileMode::Check,
        );
        let cached = state.get_cached_compile(&key).expect("cached compile");
        let program = cached.plan_program().expect("retained program");
        assert_eq!(
            DiagnosticEnvelopeDto::from_domain(&program.diagnostics, Some(&source)),
            compiled.diagnostics
        );
        for sender in [Address::repeat_byte(0x11), Address::repeat_byte(0x22)] {
            let plan: PlanApiResponse = post_authed_json(
                app.clone(),
                token,
                "/v1/plan",
                serde_json::json!({"source": source, "sender": sender.to_checksum(None)}),
            )
            .await;
            assert_eq!(plan.diagnostics, compiled.diagnostics);
            let saved = state.get_plan(&session_key, &plan.plan_id).expect("plan");
            assert_eq!(saved.sender, sender);
            assert!(saved.program.is_none());
        }
    }

    #[tokio::test]
    async fn compile_cache_preserves_warnings_and_errors_verbatim_in_plan_and_diff() {
        let token = "unit-cache-warn-token-0123456789abcdef0123456789abcdef";
        let state = build_compile_cache_test_state(token);
        let app = crate::build_router(state.share());
        let session = format!("{token}:abcdef0123456789");

        // Warm cache with warning-bearing HCL (unbound input -> W2005 in check mode).
        let (sc, _) = post_authed_raw(
            app.clone(),
            &session,
            "/v1/compile",
            serde_json::json!({ "source": TEST_WARNING_UNBOUND_INPUT_HCL, "path": "warn.hcl" }),
        )
        .await;
        assert_eq!(sc, StatusCode::OK);
        assert_eq!(state.compile_cache_stats().0, 1);

        // POST /v1/plan MUST preserve the exact W2005 warning diagnostic byte-for-byte vs uncached.
        let (plan_warm_st, plan_warm) = post_authed_raw(
            app.clone(),
            &session,
            "/v1/plan",
            serde_json::json!({ "source": TEST_WARNING_UNBOUND_INPUT_HCL, "path": "warn.hcl" }),
        )
        .await;
        let fresh_plan = crate::build_router(build_compile_cache_test_state(token));
        let (plan_cold_st, plan_cold) = post_authed_raw(
            fresh_plan,
            &session,
            "/v1/plan",
            serde_json::json!({ "source": TEST_WARNING_UNBOUND_INPUT_HCL, "path": "warn.hcl" }),
        )
        .await;
        assert_eq!(plan_warm_st, StatusCode::OK);
        assert_eq!(plan_cold_st, StatusCode::OK);
        assert_eq!(plan_warm, plan_cold);
        let plan_dto: PlanApiResponse = serde_json::from_slice(&plan_warm).expect("plan dto");
        assert!(
            plan_dto.diagnostics.warning_count >= 1,
            "plan must preserve W2005 warning diagnostic"
        );

        // POST /v1/diff (server snapshot + explicit observed) MUST preserve exact W2005 warnings.
        let explicit_obs = serde_json::json!([
            {
                "position_id": "warn_obs",
                "chain": "base",
                "protocol": "aave_v3",
                "receipt_asset": "8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
                "receipt_amount_raw": "1000"
            }
        ]);
        for payload in [
            serde_json::json!({ "source": TEST_WARNING_UNBOUND_INPUT_HCL, "path": "warn.hcl" }),
            serde_json::json!({
                "source": TEST_WARNING_UNBOUND_INPUT_HCL,
                "path": "warn.hcl",
                "observed_positions": explicit_obs
            }),
        ] {
            let (diff_warm_st, diff_warm) =
                post_authed_raw(app.clone(), &session, "/v1/diff", payload.clone()).await;
            let fresh_diff = crate::build_router(build_compile_cache_test_state(token));
            let (diff_cold_st, diff_cold) =
                post_authed_raw(fresh_diff, &session, "/v1/diff", payload).await;
            assert_eq!(diff_warm_st, StatusCode::OK);
            assert_eq!(diff_cold_st, StatusCode::OK);
            assert_eq!(diff_warm, diff_cold);
            let diff_dto: DiffResponse = serde_json::from_slice(&diff_warm).expect("diff dto");
            assert!(
                diff_dto.diagnostics.warning_count >= 1,
                "diff must preserve W2005 warning diagnostic"
            );
        }

        // Error-bearing HCL cached via /v1/compile must still yield HTTP 422 on /v1/plan & /v1/diff.
        let bad_hcl = "unknown_block \"broken\" { bad_attr = 1 }";
        let (sb_c, _) = post_authed_raw(
            app.clone(),
            &session,
            "/v1/compile",
            serde_json::json!({ "source": bad_hcl, "path": "bad.hcl" }),
        )
        .await;
        assert_eq!(sb_c, StatusCode::OK);
        for route in ["/v1/plan", "/v1/diff"] {
            let payload = serde_json::json!({ "source": bad_hcl, "path": "bad.hcl" });
            let fresh = crate::build_router(build_compile_cache_test_state(token));
            let cold = post_authed_raw(fresh, &session, route, payload.clone()).await;
            let warm = post_authed_raw(app.clone(), &session, route, payload).await;
            assert_eq!(warm.0, StatusCode::UNPROCESSABLE_ENTITY);
            assert_eq!(warm, cold);
        }
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end live abi_file / runtime_bytecode_file bypass test plus example fast-path check"
    )]
    async fn compile_cache_bypasses_live_abi_file_and_reflects_disk_creation_and_edits() {
        let token = "unit-live-file-bypass-token-0123456789abcdef0123456789abcdef";
        let session = format!("{token}:deadbeef00000001");
        let tmp = tempfile::tempdir().expect("tempdir");
        let contracts_dir = tmp.path().join("contracts");
        let protocols_dir = tmp.path().join("protocols");
        std::fs::create_dir_all(&contracts_dir).expect("mkdir contracts");
        std::fs::create_dir_all(&protocols_dir).expect("mkdir protocols");
        std::fs::write(
            protocols_dir.join("manifest.toml"),
            "schema_version = \"1.0.0\"\nhash_algorithm = \"sha256\"\nmodules = []\n",
        )
        .expect("write protocols manifest");

        let repo_root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crates dir")
            .parent()
            .expect("workspace root")
            .to_path_buf();
        let contract_registry =
            Arc::new(ContractRegistry::load_from_dir(&repo_root.join("contracts")).expect("reg"));
        let protocol_modules =
            hpm_protocols::ProtocolModuleRegistry::load_from_workspace(tmp.path())
                .expect("temp protocol registry");
        let rt_cfg =
            hpm_runtime::RuntimeConfig::strict_defaults(crate::default_base_usdc()).expect("rt");
        let runtime = HpmRuntime::new(rt_cfg, contract_registry);
        let cfg = crate::ApiConfig {
            session_auth_mode: crate::SessionAuthMode::Required,
            session_token: String::from(token),
            ..crate::ApiConfig::default()
        };
        let state = ApiState::new(cfg, runtime, protocol_modules);
        let app = crate::build_router(state.share());

        let live_abi_hcl = r#"
workspace "live_abi_test" {
  schema_version  = "1.0.0"
  default_backend = "multicall3"
  async_strategy  = "parallel_pre_async"
  base_currency   = asset.usdc_base
  owner           = "0x7A93c4e28B1F6D045E39A7c12D84F06b91e52A38"
}
asset "eth_base" {
  chain    = "base"
  native   = true
  decimals = 18
}
asset "usdc_base" {
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
}
contract "live_vault" {
  chain    = "base"
  address  = "0x1111111111111111111111111111111111111111"
  abi_file = "live_vault.json"
}
call "do_deposit" {
  chain = "base"
  call  = live_vault::deposit()
  value = 1000
}
"#;
        let payload = serde_json::json!({
            "source": live_abi_hcl,
            "path": "live_abi.hcl",
            "render_miette": false
        });

        // 1. Missing ABI file: fails compilation AND must NOT populate compile cache.
        let (st1, body1) =
            post_authed_raw(app.clone(), &session, "/v1/compile", payload.clone()).await;
        assert_eq!(st1, StatusCode::OK);
        let resp1: CompileResponse = serde_json::from_slice(&body1).expect("resp1");
        assert!(!resp1.success, "missing abi_file must fail compile");
        assert_eq!(
            state.compile_cache_stats().0,
            0,
            "abi_file compile error must bypass cache"
        );

        // 2. Create valid ABI file with payable `deposit()`: identical request immediately succeeds!
        let abi_v1 = r#"[{"type":"function","name":"deposit","inputs":[],"outputs":[],"stateMutability":"payable"}]"#;
        let abi_path = contracts_dir.join("live_vault.json");
        std::fs::write(&abi_path, abi_v1).expect("write live_vault.json v1");
        let (st2, body2) =
            post_authed_raw(app.clone(), &session, "/v1/compile", payload.clone()).await;
        assert_eq!(st2, StatusCode::OK);
        let resp2: CompileResponse = serde_json::from_slice(&body2).expect("resp2");
        assert!(resp2.success, "valid live_vault.json must compile cleanly");
        assert_eq!(resp2.contract_calls.len(), 1);
        assert_eq!(
            resp2
                .contract_calls
                .first()
                .and_then(|c| c.method_name.as_deref()),
            Some("deposit")
        );
        assert_eq!(
            state.compile_cache_stats().0,
            0,
            "successful abi_file compile must also bypass cache"
        );

        // 3. Update ABI file on disk (add `ping()`, changing abi_sha256 -> new ProgramId):
        //    identical request immediately observes the updated ABI!
        let abi_v2 = r#"[{"type":"function","name":"deposit","inputs":[],"outputs":[],"stateMutability":"payable"},{"type":"function","name":"ping","inputs":[],"outputs":[],"stateMutability":"view"}]"#;
        std::fs::write(&abi_path, abi_v2).expect("write live_vault.json v2");
        let (st3, body3) =
            post_authed_raw(app.clone(), &session, "/v1/compile", payload.clone()).await;
        assert_eq!(st3, StatusCode::OK);
        let resp3: CompileResponse = serde_json::from_slice(&body3).expect("resp3");
        assert!(resp3.success, "updated live_vault.json v2 must succeed");
        assert_ne!(
            resp2.program_id, resp3.program_id,
            "edited ABI file must produce a new ProgramId rather than returning cached v1"
        );
        assert_eq!(state.compile_cache_stats().0, 0);

        // A plan with a compiler warning must also see the change on simulation by ID.
        let warning_source = format!("{live_abi_hcl}\ninput \"price\" {{ type = \"uint256\" }}\n");
        let plan: PlanApiResponse = post_authed_json(
            app.clone(),
            &session,
            "/v1/plan",
            serde_json::json!({"source": warning_source}),
        )
        .await;
        assert_eq!(plan.diagnostics.warning_count, 1);

        // 4. Replace ABI file removing `deposit()`: identical request immediately fails!
        let abi_v3 = r#"[{"type":"function","name":"ping","inputs":[],"outputs":[],"stateMutability":"view"}]"#;
        std::fs::write(&abi_path, abi_v3).expect("write live_vault.json v3");
        let (st4, body4) = post_authed_raw(app.clone(), &session, "/v1/compile", payload).await;
        assert_eq!(st4, StatusCode::OK);
        let resp4: CompileResponse = serde_json::from_slice(&body4).expect("resp4");
        assert!(
            !resp4.success,
            "removing deposit() from live_vault.json must immediately fail compilation"
        );
        let (status, body) = post_authed_raw(
            app.clone(),
            &session,
            "/v1/simulate",
            serde_json::json!({"plan_id": plan.plan_id, "chain": "base"}),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        let error: ProblemDetailsDto = serde_json::from_slice(&body).expect("compile failure");
        assert_eq!(error.title, "HCL Compilation Failed Before Simulation");
        assert_eq!(state.compile_cache_stats().0, 0);

        // 5. `runtime_bytecode_file` also bypasses cache cleanly.
        let live_bc_hcl = r#"
workspace "live_bc_test" {
  schema_version  = "1.0.0"
  default_backend = "multicall3"
  async_strategy  = "parallel_pre_async"
  base_currency   = asset.usdc_base
  owner           = "0x7A93c4e28B1F6D045E39A7c12D84F06b91e52A38"
}
asset "usdc_base" {
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
}
contract "live_bc" {
  chain                 = "base"
  address               = "0x1111111111111111111111111111111111111111"
  runtime_bytecode_file = "missing_bc.hex"
  allow_raw_calldata    = true
}
"#;
        let (st5, _) = post_authed_raw(
            app,
            &session,
            "/v1/compile",
            serde_json::json!({ "source": live_bc_hcl, "path": "live_bc.hcl" }),
        )
        .await;
        assert_eq!(st5, StatusCode::OK);
        assert_eq!(
            state.compile_cache_stats().0,
            0,
            "runtime_bytecode_file must bypass compile cache"
        );

        // 6. Standard Mode-C workspace examples (ex06, ex13, ex14) MUST stay on the fast cache path.
        let prod_state = build_compile_cache_test_state(token);
        let prod_app = crate::build_router(prod_state.share());
        for rel in [
            "examples/06-base-weth-concrete-revm-call.hcl",
            "examples/13-multichain-4chain-institutional-treasury.hcl",
            "examples/14-mainnet-wbtc-eth-uniswap-v4-delta-hedged.hcl",
        ] {
            let src = std::fs::read_to_string(repo_root.join(rel)).expect("read example");
            let (st, body) = post_authed_raw(
                prod_app.clone(),
                &session,
                "/v1/compile",
                serde_json::json!({ "source": src, "path": rel }),
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            let resp: CompileResponse = serde_json::from_slice(&body).expect("example resp");
            assert!(resp.success, "example {rel} must compile cleanly");
        }
        assert_eq!(
            prod_state.compile_cache_stats().0,
            3,
            "normal examples (ex06, ex13, ex14) must remain on the Stage-1 compile cache fast path"
        );
    }

    fn chained_read_source(base: &str) -> String {
        use std::fmt::Write as _;

        let mut reads = String::from(
            r#"
position "wrap" {
  chain = "base"
  protocol = "weth"
  receipt_asset = asset.weth_base
}
contract "oracle" {
  chain = "base"
  address = "0x3333333333333333333333333333333333333333"
  runtime_bytecode = "0x608060405200"
  signatures = ["preview(uint256 amount) view returns (uint256)"]
}
"#,
        );
        let mut amount = String::from("1");
        for i in 0..320 {
            writeln!(
                reads,
                r#"read "r{i}" {{
  chain = "base"
  call = oracle::preview({amount})
}}"#
            )
            .expect("read");
            amount = format!("read.r{i}.value");
        }

        format!("{base}{reads}")
    }

    #[tokio::test]
    async fn compile_cache_reuses_compact_diff_and_live_plan_when_provenance_exceeds_budget() {
        let token = "unit-read-cache-token-0123456789abcdef0123456789abcdef";
        let session = format!("{token}:0123456789abcdef");
        let session_key = AuthenticatedSession::from_token(&session).session_key;
        let path = "reads.hcl";
        for base in [TEST_CACHED_PLAN_WETH_HCL, TEST_WARNING_UNBOUND_INPUT_HCL] {
            let state = build_compile_cache_test_state(token);
            let app = crate::build_router(state.share());
            let source = chained_read_source(base);
            let key = state.compile_cache_key(
                &session_key,
                path,
                &source,
                &BTreeMap::new(),
                CompileMode::Check,
            );
            let request = serde_json::json!({"source": source, "path": path});
            let (status, body) =
                post_authed_raw(app.clone(), &session, "/v1/compile", request.clone()).await;
            assert_eq!(status, StatusCode::OK);
            let reply: CompileResponse = serde_json::from_slice(&body).expect("compile");
            assert!(reply.success, "{:?}", reply.diagnostics);
            let warned = base == TEST_WARNING_UNBOUND_INPUT_HCL;
            assert_eq!(reply.diagnostics.warning_count > 0, warned);
            let cached = state.get_cached_compile(&key).expect("wire reply");
            assert!(cached.program.is_none() && cached.plan_program().is_none());
            assert!(
                cached
                    .diff_response
                    .as_ref()
                    .expect("diff")
                    .compact
                    .is_some()
            );
            assert_eq!(cached.response_no_miette_json.as_ref(), body);
            let (entries, compact_charge) = state.compile_cache_stats();
            assert_eq!(entries, 1);
            assert!(compact_charge >= source.len() + body.len() && compact_charge < 2 * body.len());

            // The desired side stays fixed, while a new observation changes the diff.
            for amount in ["7", "11"] {
                let observed = serde_json::json!({"source": source, "path": path, "observed_positions": [{
                    "position_id":"wrap", "chain":"base", "protocol":"weth",
                    "receipt_asset":"8453:0x4200000000000000000000000000000000000006",
                    "receipt_amount_raw":amount
                }]});
                let diff: DiffResponse =
                    post_authed_json(app.clone(), &session, "/v1/diff", observed).await;
                let entry = diff.entries.first().expect("wrap");
                assert_eq!(entry.observed_raw, amount);
                assert_eq!(entry.desired_raw, "100000000000000000");
                assert_eq!(diff.diagnostics, reply.diagnostics);
            }

            // Lazy diagnostics must survive typed misses.
            let render = serde_json::json!({"source": source, "path": path, "render_miette": true});
            let (_, rendered) = post_authed_raw(app.clone(), &session, "/v1/compile", render).await;
            assert_eq!(
                cached.miette_json_bytes().expect("rendered").as_ref(),
                rendered
            );
            let charged = compact_charge + if warned { rendered.len() } else { 0 };
            // Exercise plan and diff both as first writers and after a compact hit.
            for route in ["/v1/diff", "/v1/plan"] {
                let fresh = crate::build_router(build_compile_cache_test_state(token));
                let cold = post_authed_raw(fresh, &session, route, request.clone()).await;
                assert_eq!(cold.0, StatusCode::OK);
                let warm = post_authed_raw(app.clone(), &session, route, request.clone()).await;
                assert_eq!(warm, cold);
                if route == "/v1/plan" {
                    let plan: PlanApiResponse = serde_json::from_slice(&warm.1).expect("plan");
                    let saved = state
                        .get_plan(&session_key, &plan.plan_id)
                        .expect("cached plan");
                    assert_eq!(saved.program.is_some(), !warned);
                    assert_eq!(cached.plan_program().is_some(), !warned);
                    if let Some(program) = &saved.program {
                        assert!(Arc::ptr_eq(
                            program,
                            &cached.plan_program().expect("live program")
                        ));
                    }
                }
                assert!(Arc::ptr_eq(
                    &cached,
                    &state.get_cached_compile(&key).expect("still cached")
                ));
                assert_eq!(state.compile_cache_stats(), (1, charged));
            }
        }
    }

    #[tokio::test]
    async fn compile_cache_never_uses_a_publicly_replaced_plan_as_compiler_output() {
        let token = "unit-read-cache-token-0123456789abcdef0123456789abcdef";
        let state = build_compile_cache_test_state(token);
        let app = crate::build_router(state.share());
        let session = format!("{token}:0123456789abcdef");
        let session_key = AuthenticatedSession::from_token(&session).session_key;
        let source = chained_read_source(TEST_CACHED_PLAN_WETH_HCL);
        let key = state.compile_cache_key(
            &session_key,
            "strategy.hcl",
            &source,
            &BTreeMap::new(),
            CompileMode::Check,
        );
        let payload = serde_json::json!({"source": source});
        let cold = post_authed_raw(app.clone(), &session, "/v1/plan", payload.clone()).await;
        let plan: PlanApiResponse = serde_json::from_slice(&cold.1).expect("cold plan");
        let cached = state.get_cached_compile(&key).expect("compact entry");
        let first = cached.plan_program().expect("owned by first plan");
        let warm = post_authed_raw(app.clone(), &session, "/v1/plan", payload.clone()).await;
        assert_eq!(warm, cold);
        let saved = state
            .get_plan(&session_key, &plan.plan_id)
            .expect("second plan");
        assert!(Arc::ptr_eq(
            saved.program.as_ref().expect("second program"),
            &first
        ));

        // Same key and source, different program supplied through the public cache API.
        let other = compile_str(
            "other.hcl",
            TEST_CACHED_PLAN_WETH_HCL,
            Some(state.runtime().registry()),
            state.base_compile_options(CompileMode::Check),
        )
        .program
        .expect("other program");
        assert_ne!(other.program_id, first.program_id);
        state.cache_plan(
            &session_key,
            &plan.plan_id,
            CachedPlan {
                program: Some(Arc::new(other)),
                path: String::from("strategy.hcl"),
                source,
                input_bindings: BTreeMap::new(),
                sender: saved.sender,
                executor: saved.executor,
                backend: saved.backend,
                async_strategy: saved.async_strategy,
                base_currency: saved.base_currency,
                program_id: saved.program_id,
            },
        );
        drop(first);
        drop(saved);
        assert!(
            cached.plan_program().is_none(),
            "Stage 1 cannot keep the IR alive"
        );
        let refreshed = post_authed_raw(app, &session, "/v1/plan", payload).await;
        assert_eq!(refreshed, cold);
        assert!(cached.plan_program().is_some());
    }

    #[tokio::test]
    async fn compile_cache_accounts_for_large_retained_output_memory_and_bypasses_budget() {
        let token = "unit-output-budget-token-0123456789abcdef0123456789abcdef";
        let state = build_compile_cache_test_state(token);
        let app = crate::build_router(state.share());
        let session = format!("{token}:cafe000000000001");

        // Tiny source (~650 B) whose 10 outputs each retain `input.chunk` inside
        // `CompiledProgram.outputs` without appearing in the serialized `CompileResponse` JSON!
        let multi_output_hcl = r#"
workspace "retained_output_budget" {
  schema_version  = "1.0.0"
  default_backend = "multicall3"
  async_strategy  = "parallel_pre_async"
  base_currency   = asset.usdc_base
  owner           = "0x7A93c4e28B1F6D045E39A7c12D84F06b91e52A38"
}
input "chunk" {
  type = "string"
}
asset "usdc_base" {
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
}
output "o0" { value = input.chunk }
output "o1" { value = input.chunk }
output "o2" { value = input.chunk }
output "o3" { value = input.chunk }
output "o4" { value = input.chunk }
output "o5" { value = input.chunk }
output "o6" { value = input.chunk }
output "o7" { value = input.chunk }
output "o8" { value = input.chunk }
output "o9" { value = input.chunk }
"#;

        // 1. A 250 KiB binding keeps `source + bindings` well under 2 MiB and `CompileResponse`
        //    JSON under 2 KiB, yet expands to ~2.5 MiB retained inside `CompiledProgram.outputs`!
        //    The cache MUST account for `program.outputs` and bypass insertion.
        let big_chunk = String::from_utf8(vec![b'a'; 250_000]).expect("ascii");
        let (st_big, body_big) = post_authed_raw(
            app.clone(),
            &session,
            "/v1/compile",
            serde_json::json!({
                "source": multi_output_hcl,
                "path": "retained.hcl",
                "input_bindings": { "chunk": big_chunk }
            }),
        )
        .await;
        assert_eq!(st_big, StatusCode::OK);
        assert!(
            body_big.len() < 4_096,
            "CompileResponse JSON omits outputs and stays tiny (got {} B)",
            body_big.len()
        );
        let resp_big: CompileResponse = serde_json::from_slice(&body_big).expect("resp_big");
        assert!(resp_big.success, "large output compile must still succeed");
        assert_eq!(
            state.compile_cache_stats(),
            (0, 0),
            "entry whose retained CompiledProgram.outputs exceeds 2 MiB must bypass cache"
        );

        // 2. A smaller 80 KiB binding (~800 KiB retained in `outputs` + 80 KiB binding < 2 MiB)
        //    caches cleanly AND charges the retained output bytes against `total_bytes`.
        let med_chunk = String::from_utf8(vec![b'b'; 80_000]).expect("ascii");
        let (st_med, body_med) = post_authed_raw(
            app,
            &session,
            "/v1/compile",
            serde_json::json!({
                "source": multi_output_hcl,
                "path": "retained.hcl",
                "input_bindings": { "chunk": med_chunk }
            }),
        )
        .await;
        assert_eq!(st_med, StatusCode::OK);
        assert!(body_med.len() < 4_096);
        let resp_med: CompileResponse = serde_json::from_slice(&body_med).expect("resp_med");
        assert!(resp_med.success);
        let (entries, accounted_bytes) = state.compile_cache_stats();
        assert_eq!(entries, 1, "sub-2 MiB entry should cache");
        assert!(
            accounted_bytes >= 880_000,
            "cache byte budget must charge retained CompiledProgram.outputs + bindings (>= 880 KB, got {accounted_bytes} B)"
        );
        assert!(accounted_bytes <= MAX_COMPILE_CACHE_ENTRY_BYTES);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[expect(
        clippy::too_many_lines,
        reason = "differential parity test comparing parallel pre-seeded live-fork certification against the sequential unseeded path bit-for-bit"
    )]
    async fn parallel_preseeded_live_fork_matches_sequential_unseeded_certificate_and_digest_bit_for_bit()
     {
        use axum::Json;
        use axum::routing::post;

        let mc3_bytes = decode_embedded_local_sim_bytecodes("/test", "parity")
            .expect("embedded bytecodes")
            .multicall3;
        let weth_bytes = decode_embedded_local_sim_bytecodes("/test", "parity")
            .expect("embedded bytecodes")
            .weth9;
        let guard_addr = address!("0x5c84d2a93f17e6b084a29c51d7f30e68b421a9c7");
        let sender_addr = address!("0x7A93c4e28B1F6D045E39A7c12D84F06b91e52A38");
        let base_weth = canonical_weth_for_chain(Chain::Base);
        let mc3_lower = format!("{CANONICAL_MULTICALL3:#x}").to_ascii_lowercase();
        let weth_lower = format!("{base_weth:#x}").to_ascii_lowercase();
        let guard_lower = format!("{guard_addr:#x}").to_ascii_lowercase();
        let sender_lower = format!("{sender_addr:#x}").to_ascii_lowercase();
        let mc3_hex = format!("0x{}", hex::encode(&mc3_bytes));
        let weth_hex = format!("0x{}", hex::encode(&weth_bytes));
        let guard_hex = format!("0x{}", hex::encode(HPM_POST_CONDITION_GUARD_RUNTIME_CODE));
        let block_hash = format!(
            "{:#x}",
            B256::from_slice(blake3::hash(b"strategy.parity.block.54218400").as_bytes())
        );
        let parent_hash = format!(
            "{:#x}",
            B256::from_slice(blake3::hash(b"strategy.parity.block.54218399").as_bytes())
        );
        let state_root = format!(
            "{:#x}",
            B256::from_slice(blake3::hash(b"strategy.parity.state.54218400").as_bytes())
        );
        let mix_hash = format!(
            "{:#x}",
            B256::from_slice(blake3::hash(b"strategy.parity.mix.54218400").as_bytes())
        );

        let handle_one = Arc::new(move |req_v: &serde_json::Value| -> serde_json::Value {
            let id = req_v
                .get("id")
                .cloned()
                .unwrap_or_else(|| serde_json::json!(1));
            let method = req_v
                .get("method")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let param_addr = req_v
                .get("params")
                .and_then(|p| p.get(0))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            let result = match method {
                "eth_getBlockByNumber" | "eth_getBlockByHash" => serde_json::json!({
                    "number": "0x33b56c0",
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
                    "timestamp": "0x6b0977a8",
                    "baseFeePerGas": "0x3b9aca00",
                    "excessBlobGas": "0x0",
                    "transactions": [],
                    "uncles": []
                }),
                "eth_maxPriorityFeePerGas" => serde_json::json!("0x989680"),
                "eth_getTransactionCount" => {
                    if param_addr == sender_lower {
                        serde_json::json!("0x9")
                    } else if param_addr == mc3_lower
                        || param_addr == weth_lower
                        || param_addr == guard_lower
                    {
                        serde_json::json!("0x1")
                    } else {
                        serde_json::json!("0x0")
                    }
                }
                "eth_getBalance" => {
                    if param_addr == sender_lower {
                        serde_json::json!("0x56bc75e2d63100000")
                    } else {
                        serde_json::json!("0x0")
                    }
                }
                "eth_getCode" => {
                    if param_addr == mc3_lower {
                        serde_json::json!(mc3_hex)
                    } else if param_addr == weth_lower {
                        serde_json::json!(weth_hex)
                    } else if param_addr == guard_lower {
                        serde_json::json!(guard_hex)
                    } else {
                        serde_json::json!("0x")
                    }
                }
                "eth_call" => {
                    let tx_obj = req_v.get("params").and_then(|p| p.get(0));
                    let data_hex = tx_obj
                        .and_then(|t| t.get("input").or_else(|| t.get("data")))
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("0x");
                    let raw = hex::decode(data_hex.trim_start_matches("0x")).unwrap_or_default();
                    if raw.get(..4) == Some(&[0x82, 0xad, 0x56, 0xcb]) && raw.len() >= 68 {
                        let count =
                            usize::try_from(U256::from_be_slice(raw.get(36..68).unwrap_or(&[])))
                                .unwrap_or(0);
                        let mut results: Vec<(bool, [u8; 32])> = Vec::with_capacity(count);
                        for i in 0..count {
                            let off_pos = 68 + i * 32;
                            let Some(off_slice) = raw.get(off_pos..off_pos + 32) else {
                                break;
                            };
                            let elem_off =
                                usize::try_from(U256::from_be_slice(off_slice)).unwrap_or(0);
                            let elem_start = 68 + elem_off;
                            let inner: &[u8] = raw
                                .get(elem_start + 64..elem_start + 96)
                                .and_then(|s| usize::try_from(U256::from_be_slice(s)).ok())
                                .and_then(|rel| {
                                    let pos = elem_start + rel;
                                    let len = usize::try_from(U256::from_be_slice(
                                        raw.get(pos..pos + 32)?,
                                    ))
                                    .ok()?;
                                    raw.get(pos + 32..pos + 32 + len)
                                })
                                .unwrap_or(&[]);
                            let fee_word = [
                                ("l1BaseFee()", 2_000_000_000_u64),
                                ("blobBaseFee()", 1_000_000),
                                ("baseFeeScalar()", 2_269),
                                ("blobBaseFeeScalar()", 1_055_762),
                                ("isFjord()", 1),
                                ("operatorFeeScalar()", 2),
                                ("operatorFeeConstant()", 1_000),
                            ]
                            .into_iter()
                            .find_map(|(sig, val)| {
                                (inner == hpm_lowering::swap_batch::selector_of(sig))
                                    .then_some(U256::from(val).to_be_bytes())
                            });
                            if let Some(word) = fee_word {
                                results.push((true, word));
                            } else if inner.get(..4) == Some(&[0xb3, 0x59, 0x6f, 0x07])
                                && let Some(tok) = inner.get(16..36)
                            {
                                let token_hex = format!("0x{}", hex::encode(tok));
                                if token_hex.eq_ignore_ascii_case(&weth_lower) {
                                    results.push((
                                        true,
                                        U256::from(320_000_000_000_u64).to_be_bytes(),
                                    ));
                                } else if token_hex.eq_ignore_ascii_case(
                                    "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
                                ) {
                                    results.push((true, U256::from(100_000_000_u64).to_be_bytes()));
                                } else {
                                    results.push((false, [0_u8; 32]));
                                }
                            } else {
                                results.push((false, [0_u8; 32]));
                            }
                        }
                        let n = results.len();
                        let mut out = Vec::with_capacity(64 + n * 160);
                        out.extend_from_slice(&U256::from(32_u64).to_be_bytes::<32>());
                        out.extend_from_slice(&U256::from(n).to_be_bytes::<32>());
                        for i in 0..n {
                            out.extend_from_slice(
                                &U256::from(n * 32 + i * 128).to_be_bytes::<32>(),
                            );
                        }
                        for (ok, word) in results {
                            out.extend_from_slice(&U256::from(u64::from(ok)).to_be_bytes::<32>());
                            out.extend_from_slice(&U256::from(64_u64).to_be_bytes::<32>());
                            out.extend_from_slice(&U256::from(32_u64).to_be_bytes::<32>());
                            out.extend_from_slice(&word);
                        }
                        serde_json::json!(format!("0x{}", hex::encode(out)))
                    } else {
                        serde_json::json!("0x")
                    }
                }
                "eth_getStorageAt" => serde_json::json!(
                    "0x0000000000000000000000000000000000000000000000000000000000000000"
                ),
                _ => serde_json::json!("0x"),
            };
            serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": result })
        });

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let handler = Arc::clone(&handle_one);
        let mock_app = axum::Router::new().route(
            "/",
            post(move |Json(req_v): Json<serde_json::Value>| {
                let h = Arc::clone(&handler);
                async move {
                    match req_v {
                        serde_json::Value::Array(items) => Json(serde_json::Value::Array(
                            items.iter().map(|i| h(i)).collect(),
                        )),
                        single => Json(h(&single)),
                    }
                }
            }),
        );
        tokio::spawn(async move {
            let _ = axum::serve(listener, mock_app).await;
        });
        let rpc_url_str = format!("http://127.0.0.1:{port}");
        let rpc_url = Url::parse(&rpc_url_str).expect("url");

        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crates dir")
            .parent()
            .expect("workspace root")
            .to_path_buf();
        let token = "unit-seq-par-parity-token-0123456789abcdef0123456789abcd";
        let cfg = crate::ApiConfig {
            session_auth_mode: crate::SessionAuthMode::Required,
            session_token: String::from(token),
            rpc_override_policy: RpcOverridePolicy::AllowLoopbackOverride,
            ..crate::ApiConfig::default()
        };
        let rt_cfg =
            hpm_runtime::RuntimeConfig::strict_defaults(crate::default_base_usdc()).expect("rt");
        let state = ApiState::from_workspace(&root, cfg, rt_cfg).expect("ApiState");
        let now_secs = 1_795_876_210_u64;
        state.set_clock_override_for_testing(Some(now_secs));

        // 1. Parallel pre-seeded `/v1/simulate` endpoint path.
        let app = crate::build_router(state.share());
        let parallel_sim: SimulateResponse = post_authed_json(
            app,
            token,
            "/v1/simulate",
            serde_json::json!({
                "source": TEST_CACHED_PLAN_WETH_HCL,
                "chain": "base",
                "rpc_url": rpc_url_str,
                "guard_address": guard_addr.to_checksum(None),
                "validity_secs": 300
            }),
        )
        .await;
        assert_eq!(parallel_sim.simulation_mode, "live_fork");
        assert!(parallel_sim.signable);
        let parallel_cert_dto = parallel_sim
            .certificate
            .clone()
            .expect("parallel path must mint certificate");

        // 2. Pure sequential unseeded reference path (pre-#46 order, ZERO ErpcForkDb pre-seeding).
        let prep_req: SimulateRequest = serde_json::from_value(serde_json::json!({
            "source": TEST_CACHED_PLAN_WETH_HCL,
            "chain": "base",
            "rpc_url": rpc_url_str,
            "guard_address": guard_addr.to_checksum(None),
            "validity_secs": 300
        }))
        .expect("simulate request");
        let mut prep = prepare_simulation_plan_blocking(
            &state,
            &AuthenticatedSession::from_token(token).session_key,
            prep_req,
            None,
            String::from("/v1/simulate"),
            String::from("seq-ref"),
        )
        .expect("plan blocking");
        let erpc_cfg =
            build_loopback_sim_erpc_config(&rpc_url, prep.sim_chain, "/v1/simulate", "seq-ref")
                .expect("erpc cfg");
        let seq_erpc = ErpcClient::new(erpc_cfg).expect("seq erpc");
        let seq_header = seq_erpc
            .fetch_snapshot_header(prep.sim_chain, BlockNumberOrTag::Latest)
            .await
            .expect("header");
        let seq_nonce = seq_erpc
            .get_transaction_count_pinned(&seq_header, prep.sender)
            .await
            .expect("nonce");
        let seq_mc3 = seq_erpc
            .get_code_pinned(&seq_header, CANONICAL_MULTICALL3)
            .await
            .expect("mc3");
        let seq_guard = seq_erpc
            .get_code_pinned(&seq_header, prep.guard_address)
            .await
            .expect("guard");
        assert_eq!(
            keccak256(seq_guard.as_ref()),
            CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH
        );
        let mut verified_codehashes = BTreeMap::new();
        let mut sealed_code_pins = Vec::new();
        let mc3_hash = keccak256(seq_mc3.as_ref());
        verified_codehashes.insert(CANONICAL_MULTICALL3, mc3_hash);
        sealed_code_pins.push(SealedCodePin {
            address: CANONICAL_MULTICALL3,
            expected_runtime_codehash: mc3_hash,
            invoked_selectors: Vec::new(),
            proxy: SealedProxyExpectation::None,
        });
        verified_codehashes.insert(
            prep.guard_address,
            CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH,
        );
        let mut guard_code_checks = Vec::new();
        for (&target_addr, selectors) in &prep.target_selectors {
            let code = seq_erpc
                .get_code_pinned(&seq_header, target_addr)
                .await
                .expect("target code");
            let hash = keccak256(code.as_ref());
            verified_codehashes.insert(target_addr, hash);
            sealed_code_pins.push(SealedCodePin {
                address: target_addr,
                expected_runtime_codehash: hash,
                invoked_selectors: Vec::from(selectors.as_slice()),
                proxy: SealedProxyExpectation::None,
            });
            guard_code_checks.push(CodehashCheck {
                target: target_addr,
                expectedHash: hash,
            });
        }
        let seq_prices = fetch_pinned_block_asset_prices(
            &seq_erpc,
            state.runtime().registry(),
            seq_header,
            prep.base_currency,
            prep.base_decimals,
        )
        .await;
        let has_base_oracle = seq_erpc
            .get_code_pinned(&seq_header, BASE_GAS_PRICE_ORACLE)
            .await
            .is_ok_and(|c| !c.is_empty());
        let seq_gas_quote = seq_erpc
            .fetch_pinned_gas_quote(&seq_header)
            .await
            .expect("gas quote");

        // Fresh, UNSEEDED `ErpcForkDb` with dedicated ErpcClient.
        let dedicated_cfg =
            build_loopback_sim_erpc_config(&rpc_url, prep.sim_chain, "/v1/simulate", "seq-ref")
                .expect("dedicated cfg");
        let dedicated_erpc = ErpcClient::new(dedicated_cfg).expect("dedicated erpc");
        let unseeded_fork = ErpcForkDb::new(Arc::new(dedicated_erpc), seq_header, BTreeMap::new())
            .expect("unseeded fork db");

        let expires_at = seq_header.timestamp.max(now_secs).saturating_add(300);
        let max_priority = seq_gas_quote.priority_fee_wei;
        let max_fee = seq_header
            .base_fee_per_gas
            .saturating_mul(2)
            .saturating_add(max_priority);
        let mut asset_prices = seq_prices;
        asset_prices.insert(prep.base_currency, AssetBasePrice::one());
        let mut allowed_recipients = BTreeSet::new();
        allowed_recipients.insert(prep.sender);
        allowed_recipients.insert(prep.executor);
        allowed_recipients.insert(prep.guard_address);
        let mut tracked_balances = Vec::new();
        for &addr in verified_codehashes.keys() {
            allowed_recipients.insert(addr);
            if addr != CANONICAL_MULTICALL3
                && addr != prep.guard_address
                && addr != prep.executor
                && addr != prep.target_address
            {
                tracked_balances.push(TrackedBalanceQuery {
                    account: prep.sender,
                    token: addr,
                });
                tracked_balances.push(TrackedBalanceQuery {
                    account: prep.executor,
                    token: addr,
                });
            }
        }
        let guard_bundle = PostConditionBundle {
            deadline: U256::from(expires_at),
            codeChecks: guard_code_checks,
            balanceFloors: Vec::new(),
            ..PostConditionBundle::default()
        };
        let lowering_req = LoweringRequest {
            bundle_id: prep.bundle_id,
            program_id: prep.planned.plan.program_id,
            wave: prep.bundle_wave,
            required_boundaries: prep.required_boundaries,
            chain: prep.sim_chain,
            target: prep.effective_target,
            sender: prep.sender,
            executor: prep.executor,
            target_address: prep.target_address,
            native_value: prep.total_native_value,
            nonce: seq_nonce,
            max_fee_per_gas: max_fee,
            max_priority_fee_per_gas: max_priority,
            gas_limit: estimate_bundle_gas_limit(&prep.lowering_calls),
            block_ref: seq_header.to_block_ref(),
            verified_codehashes,
            verified_impl_codehashes: BTreeMap::new(),
            sealed_code_pins,
            mandate_hash: prep.mandate.canonical_hash(),
            expires_at_unix_secs: expires_at,
            atomicity: AtomicityRequirement::AtomicSingleTx,
            calls: prep.lowering_calls,
            post_condition_guard: Some(build_post_condition_guard_spec(
                prep.guard_address,
                &guard_bundle,
            )),
            makina: prep.makina,
        };
        let lowering_policy = LoweringPolicy {
            erc20_return_policy: SafeErc20ReturnPolicy::RecordManifestForPostVerification,
            post_condition_guard_policy:
                hpm_lowering::PostConditionGuardPolicy::MandatoryForStateChanges,
            ..LoweringPolicy::default()
        };
        let sim_context = SimulationContextInput {
            plan_id: prep.plan_id,
            header: seq_header,
            block_mode: SimulationBlockMode::HistoricalReplay,
            beneficiary: DEFAULT_SIM_COINBASE,
            prevrandao: seq_header.prevrandao.unwrap_or(b256!(
                "0x5e1a9d74b2c8f6039a5e1d74c2b8f3067d4a9e15b2c8603f5e9d4a1b2c7086f3"
            )),
            base_l1_fee_config: if has_base_oracle {
                BaseL1FeeConfig::LoadFromPredeploy
            } else {
                BaseL1FeeConfig::realistic_offline_post_jovian(seq_header.block_number)
            },
            mandate: prep.mandate,
            base_currency: Some(prep.base_currency),
            postcondition_enforcement: Some(PostConditionEnforcement::MandatoryForStateChanging),
            registry_enforcement: Some(RegistryEnforcement::RequireManifestForCertification),
            contract_checks: Vec::new(),
            tracked_balances,
            tracked_allowances: Vec::new(),
            allowed_spenders: BTreeSet::new(),
            allowed_recipients,
            managed_accounts: BTreeSet::new(),
            void_return_erc20_allowlist: hpm_sim::default_void_return_erc20_allowlist(
                prep.sim_chain,
            ),
            expected_safe_module: None,
            asset_prices,
            realizable_unwind_override_base: None,
            health_readings: Vec::new(),
            health_probes: Vec::new(),
            expected_outputs: Vec::new(),
            max_call_frames: None,
        };
        let seq_state = state.share();
        let seq_out = tokio::task::spawn_blocking(move || {
            seq_state
                .runtime()
                .lower_and_simulate_with_gas_quote(
                    LowerAndSimulateRequest {
                        lowering_request: &lowering_req,
                        lowering_policy: Some(&lowering_policy),
                        backend: SimBackendDb::ErpcFork(unseeded_fork),
                        sim_context,
                        accounting: None,
                        plan_output: Some(&mut prep.planned.plan),
                        expected_approval_digest: None,
                        now_unix_secs: now_secs,
                    },
                    Some(seq_gas_quote),
                )
                .map_err(Box::new)
        })
        .await
        .expect("join")
        .expect("sequential unseeded simulation");

        let seq_cert = seq_out
            .simulation
            .report
            .certificate
            .as_ref()
            .expect("sequential path must mint certificate");
        let seq_cert_dto = SimulationCertificateDto::from_domain(seq_cert);
        let seq_report_dto = SimulationReportDto::from_domain(&seq_out.simulation.report);
        assert_eq!(
            parallel_cert_dto, seq_cert_dto,
            "parallel pre-seeded SimulationCertificate MUST equal sequential unseeded SimulationCertificate bit-for-bit"
        );
        assert_eq!(
            parallel_sim.report, seq_report_dto,
            "parallel pre-seeded SimulationReport MUST equal sequential unseeded SimulationReport bit-for-bit"
        );
        assert_eq!(
            parallel_sim.report.approval_digest,
            format!("{:#x}", seq_out.simulation.report.approval_digest),
            "parallel pre-seeded approval_digest MUST equal sequential unseeded approval_digest bit-for-bit"
        );
        assert_eq!(
            parallel_sim.execution_id,
            format!("{:#x}", seq_out.sealed.execution_id.0),
            "parallel pre-seeded execution_id MUST equal sequential unseeded execution_id"
        );

        // 3. Direct fail-closed boundary check: `assemble_live_fork_env` MUST reject partial pin
        //    state (missing Multicall3, missing guard, or missing target) rather than sealing
        //    KECCAK256_EMPTY.
        let mut targets = BTreeMap::new();
        targets.insert(base_weth, vec![[0xd0, 0xe3, 0x0d, 0xb0]]);
        let env_params = SimEnvParams {
            chain: Chain::Base,
            sender: sender_addr,
            nonce_override: None,
            guard_address: guard_addr,
            needs_guard: true,
            use_multicall: true,
            guard_bytes: HPM_POST_CONDITION_GUARD_RUNTIME_CODE,
            guard_hash: CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH,
            multicall3_bytes: &mc3_bytes,
            weth9_bytes: &weth_bytes,
            target_selectors: &targets,
            now_secs,
            instance: "/v1/simulate",
            trace_id: "partial-pin",
        };
        let empty_set = BTreeSet::new();
        let res = assemble_live_fork_env(
            LiveForkBuilder::CustomLoopbackUrl {
                state: &state,
                url: &rpc_url,
            },
            &env_params,
            seq_header,
            seq_nonce,
            BTreeMap::new(),
            BTreeMap::new(),
            &empty_set,
            BaseL1FeeConfig::realistic_offline_post_jovian(seq_header.block_number),
            BTreeMap::new(),
            None,
        );
        assert!(
            res.is_err(),
            "assemble_live_fork_env MUST fail closed on partial/missing core_accounts pins"
        );

        state.set_clock_override_for_testing(None);
    }
}
