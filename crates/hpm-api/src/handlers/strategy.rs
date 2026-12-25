//! Strategy lifecycle endpoints (`SPEC-09`):
//! - `POST /v1/compile` (Stage-1 HCL compile via `ProtocolModuleRegistry` + `hpm-hcl`)
//! - `POST /v1/plan` (Flow DAG 5-pass planner + optional convex router via `HpmRuntime::plan_and_route`)
//! - `POST /v1/simulate` (concrete lowering + local REVM 43 certification via `HpmRuntime::lower_and_simulate`)
//! - `POST /v1/diff` (Terraform-style live vs target position diff via `hpm_flow::reconcile_positions`)
//! - `POST /v1/execute` (**STRICTLY ZERO KEY CUSTODY `INV-CLI-06`**: validates `execution_id`,
//!   `approval_digest`, and unexpired `SimulationCertificate`; rejects ANY private key/mnemonic/
//!   passphrase fields; returns strictly **unsigned EIP-1559 transaction payloads**!).

use std::collections::{BTreeMap, BTreeSet};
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
    LatestReviewResponse, PlanApiResponse, PlanRequest, PositionDiffEntryDto, SimulateRequest,
    SimulateResponse, SimulationCertificateDto, SimulationReportDto, UnsignedEip1559TxDto,
    parse_chain_param, parse_execution_target_label,
};
use crate::error::{
    ApiError, CustodyScanOutcome, ProblemDetailsDto, has_json_content_type, map_runtime_error,
    scan_json_bytes_for_forbidden_custody_field,
};
use crate::handlers::portfolio::is_strictly_loopback_url;
use crate::handlers::{extract_trace_id, parse_b256_hex, parse_evm_address};
use crate::metrics::SimGuardOutcome;
use crate::state::{ApiState, CachedExecution, CachedPlan, LatestReviewRecord};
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

/// Stage-1 HCL compilation endpoint (`POST /v1/compile`).
///
/// Compiles strategy HCL via the verified `ADR-025` `ProtocolModuleRegistry` + `hpm-hcl`,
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
    Json(req): Json<CompileRequest>,
) -> Result<Json<CompileResponse>, ApiError> {
    let started = Instant::now();
    let trace_id = extract_trace_id(ext.as_ref());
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
    let compiled = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let path = req.path.as_deref().unwrap_or("strategy.hcl");
        let outcome = if req.input_bindings.is_empty() {
            compile_str(
                path,
                req.source.as_str(),
                Some(worker_state.runtime().registry()),
                worker_state.base_compile_options(mode),
            )
        } else {
            let opts = worker_state.compile_options_with_bindings(mode, req.input_bindings);
            compile_str(
                path,
                req.source.as_str(),
                Some(worker_state.runtime().registry()),
                &opts,
            )
        };
        let rendered = if req.render_miette && !outcome.diagnostics.diagnostics.is_empty() {
            SourceFile::new(FileId(0), path, req.source.as_str())
                .ok()
                .map(|sf| render_envelope(&outcome.diagnostics, &sf, RenderTheme::UnicodeNoColor))
        } else {
            None
        };
        CompileResponse::from_outcome(&outcome, req.source.as_str(), rendered)
    })
    .await
    .map_err(|err| ApiError::Internal {
        diag_code: DiagCode::E8001,
        detail: format!("HCL compilation worker failed: {err}"),
        instance,
        trace_id,
    })?;

    let elapsed_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
    state.metrics().record_hcl_compile(elapsed_us);

    Ok(Json(compiled))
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
                return Err(ApiError::Unprocessable {
                    diag_code: outcome
                        .diagnostics
                        .diagnostics
                        .first()
                        .map_or(DiagCode::E0001, |d| d.code),
                    title: "HCL Compilation Failed During Planning",
                    detail: format!(
                        "strategy failed compilation with {} diagnostic(s)",
                        outcome.diagnostics.diagnostics.len()
                    ),
                    instance,
                    trace_id,
                    diagnostics: outcome.diagnostics.diagnostics,
                });
            }
            let Some(program) = outcome.program else {
                return Err(ApiError::Unprocessable {
                    diag_code: DiagCode::E0001,
                    title: "HCL Compilation Produced No Program",
                    detail: String::from("compiler returned no CompiledProgram"),
                    instance,
                    trace_id,
                    diagnostics: outcome.diagnostics.diagnostics,
                });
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
                Some(parsed)
            } else {
                Some(program.workspace.default_backend)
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
            let executor = if target == Some(ExecutionTarget::RawCalldata) {
                sender
            } else if let Some(raw_exec) = req.executor.as_deref() {
                parse_evm_address(raw_exec, "executor", &instance, &trace_id)?
            } else if target == Some(ExecutionTarget::Multicall3)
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

            let planned = state
                .runtime()
                .plan_and_route(PlanAndRouteRequest {
                    input: PlanInput::for_backend(
                        &program,
                        target.unwrap_or(program.workspace.default_backend),
                        sender,
                        executor,
                    )
                    .map_err(|e| {
                        map_runtime_error(
                            e,
                            String::from(instance.as_str()),
                            String::from(trace_id.as_str()),
                        )
                    })?,
                    planner_config: Some(planner_cfg),
                    initial_diagnostics: outcome.diagnostics.diagnostics,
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
                    backend: target.unwrap_or(program.workspace.default_backend),
                    async_strategy,
                    base_currency,
                    response: Arc::clone(&response),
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
    program: CompiledProgram,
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

#[expect(
    clippy::too_many_lines,
    reason = "synchronous CPU-bound compile, mandate resolution, FlowPlanner 5-pass DAG planning, and bundle translation executed on blocking pool"
)]
fn prepare_simulation_plan_blocking(
    state: &ApiState,
    req: SimulateRequest,
    cached_plan: Option<Arc<CachedPlan>>,
    instance: String,
    trace_id: String,
) -> Result<PreparedSimPlan, ApiError> {
    let SimulateRequest {
        source: raw_source,
        path: req_path,
        input_bindings,
        plan_id: _plan_id,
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
    let Some(program) = outcome.program else {
        return Err(ApiError::Unprocessable {
            diag_code: DiagCode::E0001,
            title: "HCL Compilation Produced No Program",
            detail: String::from("compiler returned no CompiledProgram"),
            instance,
            trace_id,
            diagnostics: outcome.diagnostics.diagnostics,
        });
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
            initial_diagnostics: outcome.diagnostics.diagnostics,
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
        let client = build_sim_erpc_for_url(&parsed, sim_chain, &instance, &trace_id)?;
        Some((parsed, Arc::new(client)))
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
            return Err(ApiError::NotFound {
                detail: format!("plan `{plan_id}` not found in server plan cache"),
                instance,
                trace_id,
            });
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
    let prep = tokio::task::spawn_blocking(move || {
        let _permit = plan_permit;
        prepare_simulation_plan_blocking(
            &plan_state,
            req,
            cached_plan,
            plan_instance,
            plan_trace_id,
        )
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
                LiveForkBuilder::CustomLoopbackUrl(parsed_url)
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
        let _ = state.publish_session_event(
            session_key.as_str(),
            "simulation.completed",
            Some(format!("{:#x}", plan_id.0)),
            Some(String::from(execution_id_hex.as_str())),
            serde_json::json!({
                "execution_id": execution_id_hex,
                "approval_digest": approval_digest_hex,
                "confirmation_tier": confirmation_tier,
                "simulation_mode": simulation_mode,
                "guard_verified_onchain": guard_verified_onchain,
                "can_approve": !blocked,
                "signable": signable,
                "inefficiency_gap_bps": spread_bps
            }),
        );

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
            session_key,
            LatestReviewRecord {
                plan: Arc::clone(&plan_arc),
                simulation: Arc::clone(&sim_response),
                simulation_mode: String::from(simulation_mode),
                guard_verified_onchain,
                passed: !blocked,
                recorded_at_unix_ms: now_unix_ms(),
            },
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
    reason = "compiles desired HCL positions, resolves observed state, runs hpm_flow::reconcile_positions, and formats Terraform-style deltas"
)]
pub async fn post_diff(
    State(state): State<ApiState>,
    ext: Option<Extension<TraceContext>>,
    Json(req): Json<DiffRequest>,
) -> Result<Json<DiffResponse>, ApiError> {
    let trace_id = extract_trace_id(ext.as_ref());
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
    let response = tokio::task::spawn_blocking(move || -> Result<DiffResponse, ApiError> {
        let _permit = permit;
        let state = worker_state;
        let path = req.path.as_deref().unwrap_or("strategy.hcl");
        let outcome = if req.input_bindings.is_empty() {
            compile_str(
                path,
                req.source.as_str(),
                Some(state.runtime().registry()),
                state.base_compile_options(CompileMode::Check),
            )
        } else {
            let opts = state.compile_options_with_bindings(CompileMode::Check, req.input_bindings);
            compile_str(
                path,
                req.source.as_str(),
                Some(state.runtime().registry()),
                &opts,
            )
        };
        if outcome.diagnostics.has_errors() {
            return Err(ApiError::Unprocessable {
                diag_code: outcome
                    .diagnostics
                    .diagnostics
                    .first()
                    .map_or(DiagCode::E0001, |d| d.code),
                title: "HCL Compilation Failed During Diff",
                detail: format!(
                    "target strategy failed compilation with {} diagnostic(s)",
                    outcome.diagnostics.diagnostics.len()
                ),
                instance,
                trace_id,
                diagnostics: outcome.diagnostics.diagnostics,
            });
        }
        let Some(program) = outcome.program else {
            return Err(ApiError::Unprocessable {
                diag_code: DiagCode::E0001,
                title: "HCL Compilation Produced No Program",
                detail: String::from("compiler returned no CompiledProgram"),
                instance,
                trace_id,
                diagnostics: outcome.diagnostics.diagnostics,
            });
        };

        // Build observed lookup map from explicit input OR server's active PortfolioSnapshot.
        let mut observed_specs: Vec<ObservedPositionState> = Vec::new();
        let mut observed_meta: BTreeMap<String, (String, String, String, U256)> = BTreeMap::new();

        if let Some(explicit) = &req.observed_positions {
            for item in explicit {
                let Ok(pos_id) = PositionId::new(item.position_id.as_str()) else {
                    continue;
                };
                let amount =
                    U256::from_str_radix(item.receipt_amount_raw.trim(), 10).unwrap_or(U256::ZERO);
                let _ = observed_meta.insert(
                    String::from(item.position_id.as_str()),
                    (
                        String::from(item.chain.as_str()),
                        String::from(item.protocol.as_str()),
                        String::from(item.receipt_asset.as_str()),
                        amount,
                    ),
                );
                observed_specs.push(ObservedPositionState {
                    position_id: pos_id,
                    observed_amount: Known::Known(amount),
                    params_hash: B256::ZERO,
                });
            }
        } else {
            let portfolio = state.portfolio();
            for pos in &portfolio.positions {
                let Ok(pos_id) = PositionId::new(pos.position_id.as_str()) else {
                    continue;
                };
                let amount =
                    U256::from_str_radix(pos.receipt_quantity_raw.trim(), 10).unwrap_or(U256::ZERO);
                let _ = observed_meta.insert(
                    String::from(pos.position_id.as_str()),
                    (
                        String::from(pos.chain.as_str()),
                        String::from(pos.protocol.as_str()),
                        String::from(pos.receipt_asset.as_str()),
                        amount,
                    ),
                );
                observed_specs.push(ObservedPositionState {
                    position_id: pos_id,
                    observed_amount: Known::Known(amount),
                    params_hash: B256::ZERO,
                });
            }
        }

        let desired_targets = derive_desired_position_targets(&program);
        let mut desired_specs: Vec<DesiredPositionSpec> =
            Vec::with_capacity(program.positions.len());
        let mut desired_ids: BTreeSet<String> = BTreeSet::new();
        let mut desired_meta: BTreeMap<String, (String, String)> = BTreeMap::new();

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
            let _ = desired_ids.insert(String::from(pos.id.as_str()));
            let _ = desired_meta.insert(
                String::from(pos.id.as_str()),
                (proto_label, format!("{}", pos.receipt_asset)),
            );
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

        let report = reconcile_positions(&desired_specs, &observed_specs, 0);
        let mut entries =
            Vec::with_capacity(report.diffs.len().saturating_add(observed_meta.len()));
        let mut to_create = 0usize;
        let mut to_update = 0usize;
        let mut to_destroy = 0usize;
        let mut unchanged = 0usize;

        for diff in &report.diffs {
            let obs_val = diff.observed_amount.unwrap_or(U256::ZERO);
            let des_val = diff.target_amount;
            let delta_raw_signed = if des_val >= obs_val {
                format!("+{}", des_val.saturating_sub(obs_val))
            } else {
                format!("-{}", obs_val.saturating_sub(des_val))
            };
            let (symbol, kind) = match diff.change {
                PositionChangeKind::Create => {
                    to_create = to_create.saturating_add(1);
                    ("+", "create")
                }
                PositionChangeKind::Increase => {
                    to_update = to_update.saturating_add(1);
                    ("~", "increase")
                }
                PositionChangeKind::Decrease => {
                    to_update = to_update.saturating_add(1);
                    ("~", "decrease")
                }
                PositionChangeKind::UpdateInPlace => {
                    to_update = to_update.saturating_add(1);
                    ("~", "update_in_place")
                }
                PositionChangeKind::Destroy => {
                    to_destroy = to_destroy.saturating_add(1);
                    ("-", "destroy")
                }
                PositionChangeKind::NoOp => {
                    unchanged = unchanged.saturating_add(1);
                    ("=", "unchanged")
                }
            };
            let (proto_label, asset_label) =
                desired_meta.get(diff.position_id.as_str()).map_or_else(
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

        // Any observed position no longer present in desired HCL is classified as `-` destroy.
        for (obs_id, (chain, proto, asset, obs_val)) in &observed_meta {
            if !desired_ids.contains(obs_id.as_str()) && !obs_val.is_zero() {
                to_destroy = to_destroy.saturating_add(1);
                entries.push(PositionDiffEntryDto {
                    position_id: String::from(obs_id.as_str()),
                    symbol: String::from("-"),
                    change_kind: String::from("destroy"),
                    chain: String::from(chain.as_str()),
                    protocol: String::from(proto.as_str()),
                    receipt_asset: String::from(asset.as_str()),
                    observed_raw: format!("{obs_val}"),
                    desired_raw: String::from("0"),
                    delta_raw_signed: format!("-{obs_val}"),
                });
            }
        }

        Ok(DiffResponse {
            schema_version: String::from(SCHEMA_VERSION),
            program_id: format!("{:#x}", program.program_id.0),
            to_create,
            to_update,
            to_destroy,
            unchanged,
            entries,
            diagnostics: DiagnosticEnvelopeDto::from_domain(
                &outcome.diagnostics,
                Some(req.source.as_str()),
            ),
        })
    })
    .await
    .map_err(|err| ApiError::Internal {
        diag_code: DiagCode::E8001,
        detail: format!("strategy diff worker failed: {err}"),
        instance: err_instance,
        trace_id: err_trace_id,
    })??;

    Ok(Json(response))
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

fn build_sim_erpc_for_url(
    url: &Url,
    chain: Chain,
    instance: &str,
    trace_id: &str,
) -> Result<ErpcClient, ApiError> {
    let parsed_copy = Url::parse(url.as_str()).map_err(|err| ApiError::BadRequest {
        diag_code: DiagCode::E1003,
        title: "Invalid rpc_url",
        detail: format!("failed parsing `rpc_url`: {err}"),
        instance: String::from(instance),
        trace_id: String::from(trace_id),
    })?;
    let mut endpoints = BTreeMap::new();
    let _ = endpoints.insert(chain, parsed_copy);
    let cfg = ErpcConfig::from_endpoints(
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
    })?;
    ErpcClient::new(cfg).map_err(|err| ApiError::ServiceUnavailable {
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
    CustomLoopbackUrl(&'a Url),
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
) {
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
        let _ = fork_db.try_seed_account(addr, info);
    }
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

    let live_nonce = params.nonce_override.unwrap_or_else(|| {
        core_accounts
            .get(&params.sender)
            .map_or(0, |acct| acct.nonce)
    });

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

/// Derives per-position target quantities strictly from compiled HCL IR actions (`Deposit`,
/// `Withdraw`, `Swap`, `Bridge`) and concrete `CompiledContractCall` amounts instead of a
/// hardcoded `1e18` stub (`#588` P0 #3).
fn derive_desired_position_targets(program: &CompiledProgram) -> BTreeMap<String, U256> {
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

        // 1. Accumulate explicit IR action amounts (`Deposit`/`Swap`/`Bridge` add, `Withdraw` subtracts).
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

        // 2. If no IR high-level action matched, derive directly from concrete compiled `call`s.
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
    reason = "assembles pre-seeded live fork REVM backend, code pins, L1 fee config, gas quote, and canonical AaveV3Oracle prices at pinned SnapshotHeader"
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
            .map_or(&[][..], |acct| acct.code.as_ref());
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
        let _ = verified_codehashes.insert(params.guard_address, params.guard_hash);
    }
    let mut guard_code_checks = Vec::with_capacity(params.target_selectors.len());

    for (&target_addr, selectors) in params.target_selectors {
        let code_bytes = core_accounts
            .get(&target_addr)
            .map_or(&[][..], |acct| acct.code.as_ref());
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
        LiveForkBuilder::CustomLoopbackUrl(url) => {
            // Dedicated ErpcClient owns its own reqwest pool inside ErpcForkDb's OS thread.
            let dedicated =
                build_sim_erpc_for_url(url, params.chain, params.instance, params.trace_id)?;
            let fork_db = ErpcForkDb::new(Arc::new(dedicated), live_header, BTreeMap::new())
                .map_err(|err| ApiError::Internal {
                    diag_code: DiagCode::E7002,
                    detail: format!("failed spawning live ErpcForkDb bridge: {err}"),
                    instance: String::from(params.instance),
                    trace_id: String::from(params.trace_id),
                })?;
            SimBackendDb::ErpcFork(fork_db)
        }
    };

    if let SimBackendDb::ErpcFork(ref fork_db) = backend {
        seed_fork_db_accounts(fork_db, core_accounts, fee_settlement_addrs);
        seed_fork_db_accounts(fork_db, prefetch_accounts, fee_settlement_addrs);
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
    let mc3_hash = keccak256(params.multicall3_bytes);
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
        let code_hash = keccak256(params.weth9_bytes);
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

struct LocalSimBytecodes {
    multicall3: Vec<u8>,
    weth9: Vec<u8>,
}

fn decode_embedded_local_sim_bytecodes(
    instance: &str,
    trace_id: &str,
) -> Result<LocalSimBytecodes, ApiError> {
    let multicall3 =
        hex::decode(PROOF_MULTICALL3_RUNTIME_HEX).map_err(|err| ApiError::Internal {
            diag_code: DiagCode::E7002,
            detail: format!("failed decoding Multicall3 witness bytecode: {err}"),
            instance: String::from(instance),
            trace_id: String::from(trace_id),
        })?;
    let weth9 = hex::decode(WETH9_RUNTIME_HEX).map_err(|err| ApiError::Internal {
        diag_code: DiagCode::E7002,
        detail: format!("failed decoding WETH9 witness bytecode: {err}"),
        instance: String::from(instance),
        trace_id: String::from(trace_id),
    })?;
    Ok(LocalSimBytecodes { multicall3, weth9 })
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
}
