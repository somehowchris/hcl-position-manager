//! Strategy lifecycle endpoints (`SPEC-09`):
//! - `POST /v1/compile` (Stage-1 HCL compile via `ProtocolModuleRegistry` + `hpm-hcl`)
//! - `POST /v1/plan` (Flow DAG 5-pass planner + optional convex router via `HpmRuntime::plan_and_route`)
//! - `POST /v1/simulate` (concrete lowering + local REVM 42 certification via `HpmRuntime::lower_and_simulate`)
//! - `POST /v1/diff` (Terraform-style live vs target position diff via `hpm_flow::reconcile_positions`)
//! - `POST /v1/execute` (**STRICTLY ZERO KEY CUSTODY `INV-CLI-06`**: validates `execution_id`,
//!   `approval_digest`, and unexpired `SimulationCertificate`; rejects ANY private key/mnemonic/
//!   passphrase fields; returns strictly **unsigned EIP-1559 transaction payloads**!).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Instant;

use alloy_eips::BlockNumberOrTag;
use alloy_primitives::{Address, B256, U256, address, b256, keccak256};
use axum::Json;
use axum::extract::{Extension, State};
use hpm_domain::{
    AssetId, AsyncExecutionStrategy, BlockRef, BorrowAuthority, Bps, Chain, DiagCode, DomainError,
    DualValuation, ExecutionTarget, FileId, FrictionBreakdown, HealthBand, InefficiencyStatus,
    Known, MandateMode, MetamorphicPolicy, PositionId, ProtocolId, RawCalldataPolicy, RiskMandate,
    SCHEMA_VERSION, SimulationCertificate, SourceFile, ValuationCompleteness, ValuationOutcome,
};
use hpm_execution_ir::{SealedCodePin, SealedProxyExpectation};
use hpm_flow::{
    DesiredPositionSpec, FlowPlannerConfig, ObservedPositionState, PositionChangeKind,
    reconcile_positions,
};
use hpm_hcl::{
    CompileMode, CompiledCallArgValue, CompiledProgram, RenderTheme, compile_str, render_envelope,
};
use hpm_indexer::history::fetch_canonical_block_pricing;
use hpm_lowering::{
    ArgMutability, AtomicityRequirement, BalanceFloorCheck, CallArg, CallArgRole, CallFailureMode,
    CallKind, CallerContextRequirement, CodehashCheck, LoweringCall, LoweringPolicy,
    LoweringRequest, PostConditionBundle, ReturnCaptureMode, SafeErc20ReturnPolicy,
    build_post_condition_guard_spec,
};
use hpm_registry::ContractRegistry;
use hpm_rpc::{ErpcClient, ErpcConfig, ErpcEndpointPolicy, PathValidationMode, SnapshotHeader};
use hpm_runtime::{
    HpmRuntime, LowerAndSimulateRequest, PlanAndRouteRequest, PlanInput, SimulationContextInput,
};
use hpm_sim::{
    AssetBasePrice, BASE_BERYL_TIMESTAMP, BaseL1FeeConfig,
    CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH, ErpcForkDb, MAINNET_BPO2_TIMESTAMP,
    OfflineWitnessDb, OfflineWitnessSnapshot, PostConditionEnforcement, RegistryEnforcement,
    SimBackendDb, SimulationBlockMode, TrackedBalanceQuery, WitnessMissPolicy,
};
use url::Url;

use crate::config::RpcOverridePolicy;
use crate::dto::{
    ApprovalVerificationMetadataDto, ClaimGraphSummaryDto, CompileRequest, CompileResponse,
    DiagnosticEnvelopeDto, DiffRequest, DiffResponse, DualValuationDto, ExecuteRequest,
    ExecuteUnsignedResponse, GuardPinReceiptDto, LatestReviewResponse, PlanApiResponse,
    PlanRequest, PositionDiffEntryDto, SimulateRequest, SimulateResponse, SimulationCertificateDto,
    SimulationReportDto, UnsignedEip1559TxDto, parse_chain_param, parse_execution_target_label,
};
use crate::error::{ApiError, ProblemDetailsDto, find_forbidden_custody_field, map_runtime_error};
use crate::handlers::portfolio::is_strictly_loopback_url;
use crate::handlers::{extract_trace_id, parse_b256_hex, parse_evm_address};
use crate::metrics::SimGuardOutcome;
use crate::state::{ApiState, CachedExecution, CachedPlan, LatestReviewRecord};
use crate::telemetry::{AuthenticatedSession, TraceContext, now_unix_ms};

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
    let path = req.path.as_deref().unwrap_or("strategy.hcl");
    let mut opts = state.protocol_modules().build_compile_options(mode);
    for (k, v) in &req.input_bindings {
        let _ = opts
            .input_bindings
            .insert(String::from(k.as_str()), String::from(v.as_str()));
    }

    let outcome = compile_str(
        path,
        req.source.as_str(),
        Some(state.runtime().registry()),
        &opts,
    );
    let rendered = if req.render_miette && !outcome.diagnostics.diagnostics.is_empty() {
        SourceFile::new(FileId(0), path, req.source.as_str())
            .ok()
            .map(|sf| render_envelope(&outcome.diagnostics, &sf, RenderTheme::UnicodeNoColor))
    } else {
        None
    };

    let elapsed_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
    state.metrics().record_hcl_compile(elapsed_us);

    Ok(Json(CompileResponse::from_outcome(
        &outcome,
        req.source.as_str(),
        rendered,
    )))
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

    let path = req.path.as_deref().unwrap_or("strategy.hcl");
    let mut opts = state
        .protocol_modules()
        .build_compile_options(CompileMode::Check);
    for (k, v) in &req.input_bindings {
        let _ = opts
            .input_bindings
            .insert(String::from(k.as_str()), String::from(v.as_str()));
    }

    let outcome = compile_str(
        path,
        req.source.as_str(),
        Some(state.runtime().registry()),
        &opts,
    );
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
    let executor = if let Some(raw_exec) = req.executor.as_deref() {
        parse_evm_address(raw_exec, "executor", &instance, &trace_id)?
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
            input: PlanInput::Compiled {
                program: &program,
                default_target: target,
                default_sender: sender,
                default_executor: executor,
            },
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
            input_bindings: req.input_bindings,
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

    Ok(Json(response))
}

/// Concrete lowering & local REVM 42 certification endpoint (`POST /v1/simulate`).
///
/// Lowers a strategy into concrete executable bytes with a mandatory terminal
/// `HpmPostConditionGuard` (`FC-10`), executes 100% local REVM 42 via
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
        (status = 200, description = "Local REVM 42 SimulationReport, SimulationCertificate, ClaimGraph, DualValuation, and guard pin receipts", body = SimulateResponse),
        (status = 400, description = "Invalid simulation request", body = ProblemDetailsDto),
        (status = 404, description = "Referenced plan_id not found", body = ProblemDetailsDto),
        (status = 422, description = "Compilation, lowering, or simulation failure", body = ProblemDetailsDto)
    )
)]
#[expect(
    clippy::too_many_lines,
    reason = "orchestrates full compile -> plan -> lower with HpmPostConditionGuard -> local REVM 42 -> ClaimGraph -> cache unsigned EIP-1559 payload"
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

    // 1. Honor explicit lowering backend override strictly (never silently substitute Multicall3!).
    let effective_target = if let Some(raw_backend) = req.backend.as_deref() {
        match parse_execution_target_label(raw_backend) {
            Some(ExecutionTarget::Multicall3) => ExecutionTarget::Multicall3,
            Some(other) => {
                return Err(ApiError::BadRequest {
                    diag_code: DiagCode::E1003,
                    title: "Unsupported Concrete Lowering Backend",
                    detail: format!(
                        "POST /v1/simulate concrete lowering currently supports `multicall3`; requested `{other:?}`"
                    ),
                    instance,
                    trace_id,
                });
            }
            None => {
                return Err(ApiError::BadRequest {
                    diag_code: DiagCode::E1003,
                    title: "Unrecognized Execution Backend",
                    detail: format!("unrecognized backend `{raw_backend}`"),
                    instance,
                    trace_id,
                });
            }
        }
    } else {
        ExecutionTarget::Multicall3
    };

    let (path_owned, source_owned, effective_bindings) = if let Some(src) = req.source.as_deref() {
        if src.trim().is_empty() {
            return Err(ApiError::BadRequest {
                diag_code: DiagCode::E0001,
                title: "Empty HCL Source",
                detail: String::from("`source` must not be empty"),
                instance,
                trace_id,
            });
        }
        (
            String::from(req.path.as_deref().unwrap_or("strategy.hcl")),
            String::from(src),
            req.input_bindings,
        )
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
        let mut restored_bindings = BTreeMap::new();
        for (k, v) in &cached.input_bindings {
            let _ = restored_bindings.insert(String::from(k.as_str()), String::from(v.as_str()));
        }
        (
            String::from(cached.path.as_str()),
            String::from(cached.source.as_str()),
            restored_bindings,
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

    let mut opts = state
        .protocol_modules()
        .build_compile_options(CompileMode::Check);
    for (k, v) in effective_bindings {
        let _ = opts.input_bindings.insert(k, v);
    }
    let outcome = compile_str(
        path_owned.as_str(),
        source_owned.as_str(),
        Some(state.runtime().registry()),
        &opts,
    );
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

    let target_chain = if let Some(raw_chain) = req.chain.as_deref() {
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
            .or_else(|| program.positions.first().map(|p| p.chain))
            .unwrap_or(Chain::EthereumMainnet)
    };
    if !matches!(target_chain, Chain::EthereumMainnet | Chain::Base) {
        return Err(ApiError::BadRequest {
            diag_code: DiagCode::E1003,
            title: "Unsupported Local REVM Chain Rules",
            detail: format!(
                "local REVM 42 chain rules currently support `mainnet` and `base`, got `{}`",
                target_chain.slug()
            ),
            instance,
            trace_id,
        });
    }
    let sim_chain = target_chain;

    // Resolve and validate governing risk mandate (runtime config intersected with compiled HCL
    // `risk_mandate` blocks plus optional tighter request caps) fail-closed before planning or RPC.
    let mandate = resolve_simulation_mandate(
        &state.runtime().config().mandate,
        &program,
        sim_chain,
        MandateCapOverrides {
            max_slippage_bps: req.max_slippage_bps,
            max_drain_bps: req.max_drain_bps,
        },
        instance.as_str(),
        trace_id.as_str(),
    )?;

    let sender = if let Some(raw_sender) = req.sender.as_deref() {
        parse_evm_address(raw_sender, "sender", &instance, &trace_id)?
    } else {
        program
            .workspace
            .default_owner
            .unwrap_or(DEFAULT_SIM_SENDER)
    };
    let base_currency = AssetId::native(sim_chain);

    // Translate ACTUAL compiled strategy `call` blocks 1:1 into LoweringCalls (`Blocker 1`):
    // fails closed on empty call lists, cross-chain calls, missing selectors, or dynamic SSA args!
    let translated = translate_compiled_calls(&program, sim_chain, &instance, &trace_id)?;
    let lowering_calls = translated.calls;
    let target_selectors = translated.target_selectors;
    let total_native_value = translated.total_native_value;

    // Plan via HpmRuntime::plan_and_route to obtain a canonical content-addressed PlanId.
    let mut planner_cfg = FlowPlannerConfig::new(base_currency);
    for c in Chain::ALL {
        let _ = planner_cfg
            .observed_balances
            .insert((c, sender, AssetId::native(c)), u128::MAX / 4);
    }
    for asset_def in program.assets.values() {
        let _ = planner_cfg.observed_balances.insert(
            (asset_def.asset_id.chain, sender, asset_def.asset_id),
            u128::MAX / 4,
        );
    }
    let mut planned = state
        .runtime()
        .plan_and_route(PlanAndRouteRequest {
            input: PlanInput::Compiled {
                program: &program,
                default_target: Some(effective_target),
                default_sender: sender,
                default_executor: CANONICAL_MULTICALL3,
            },
            planner_config: Some(planner_cfg),
            initial_diagnostics: Vec::new(),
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

    let bundle_id = planned
        .plan
        .response
        .dag
        .atomic_bundles
        .first()
        .map_or(0, |b| b.bundle_id);
    let plan_id = planned.plan.response.plan_id;

    let explicit_guard_addr = if let Some(raw_guard) = req.guard_address.as_deref() {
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

    let now_secs = state.current_unix_secs();
    let validity_secs = req.validity_secs.unwrap_or(120).clamp(15, 600);
    let bytecodes = decode_embedded_local_sim_bytecodes(&instance, &trace_id)?;
    let guard_bytes = bytecodes.guard;
    let guard_hash = keccak256(&guard_bytes);

    // Resolve optional live RPC client (explicit loopback override gated by RpcOverridePolicy +
    // SSRF guard, or server-configured eRPC endpoint for `sim_chain`).
    let custom_rpc_url = if let Some(raw_rpc) = req.rpc_url.as_deref() {
        Some(parse_and_validate_loopback_sim_rpc(
            &state, raw_rpc, &instance, &trace_id,
        )?)
    } else {
        None
    };
    let server_erpc = state
        .runtime()
        .erpc()
        .filter(|e| e.config().endpoints().contains_key(&sim_chain));

    let env_params = SimEnvParams {
        chain: sim_chain,
        sender,
        base_currency,
        registry: state.runtime().registry(),
        nonce_override: req.nonce,
        guard_address,
        explicit_guard: explicit_guard_addr.is_some(),
        guard_bytes: &guard_bytes,
        guard_hash,
        multicall3_bytes: &bytecodes.multicall3,
        weth9_bytes: &bytecodes.weth9,
        target_selectors: &target_selectors,
        now_secs,
        instance: &instance,
        trace_id: &trace_id,
    };

    let sim_env = if let Some(ref parsed_url) = custom_rpc_url {
        let erpc_client = build_sim_erpc_for_url(parsed_url, sim_chain, &instance, &trace_id)?;
        prepare_live_or_offline_sim_env(
            &erpc_client,
            LiveForkBuilder::CustomLoopbackUrl(parsed_url),
            &env_params,
        )
        .await?
    } else if let Some(erpc_arc) = server_erpc {
        prepare_live_or_offline_sim_env(
            erpc_arc.as_ref(),
            LiveForkBuilder::ServerRuntime(state.runtime()),
            &env_params,
        )
        .await?
    } else {
        prepare_offline_witness_env(&env_params)?
    };

    let header = sim_env.header;
    let expires_at = header.timestamp.max(now_secs).saturating_add(validity_secs);
    let simulation_mode = sim_env.simulation_mode;
    let guard_verified_onchain = sim_env.guard_verified_onchain;

    let weth_for_chain = canonical_weth_for_chain(sim_chain);
    let balance_floors = if total_native_value > U256::ZERO
        && sim_env.verified_codehashes.contains_key(&weth_for_chain)
        && lowering_calls.len() >= 2
    {
        vec![BalanceFloorCheck {
            token: weth_for_chain,
            account: sender,
            minPostBal: total_native_value,
        }]
    } else {
        Vec::new()
    };

    let guard_bundle = PostConditionBundle {
        deadline: U256::from(expires_at),
        codeChecks: sim_env.guard_code_checks,
        balanceFloors: balance_floors,
        ..PostConditionBundle::default()
    };

    let max_fee = header
        .base_fee_per_gas
        .saturating_mul(2)
        .max(if sim_chain == Chain::Base {
            50_000_000
        } else {
            2_000_000_000
        });
    let max_priority = if sim_chain == Chain::Base {
        10_000_000u128.min(max_fee)
    } else {
        1_000_000_000u128.min(max_fee)
    };

    // B1: Insert ONLY the base-currency identity price (`1:1`) plus verified onchain AaveV3Oracle
    // quotes fetched at the pinned block (`sim_env.canonical_prices`). NEVER assign arbitrary
    // tracked ERC-20 targets a raw `1:1` price in native currency; omit unpriced non-base ERC-20s
    // so REVM leaves them honestly unpriced (`Known::Unknown` / `E5010-UNPRICED`).
    let mut asset_prices = sim_env.canonical_prices;
    let _ = asset_prices.insert(base_currency, AssetBasePrice::one());
    let mut allowed_recipients = BTreeSet::new();
    let _ = allowed_recipients.insert(sender);
    let _ = allowed_recipients.insert(CANONICAL_MULTICALL3);
    let _ = allowed_recipients.insert(guard_address);
    let mut tracked_balances = Vec::new();
    for &addr in sim_env.verified_codehashes.keys() {
        let _ = allowed_recipients.insert(addr);
        if addr != CANONICAL_MULTICALL3 && addr != guard_address {
            tracked_balances.push(TrackedBalanceQuery {
                account: sender,
                token: addr,
            });
            tracked_balances.push(TrackedBalanceQuery {
                account: CANONICAL_MULTICALL3,
                token: addr,
            });
        }
    }

    let lowering_req = LoweringRequest {
        bundle_id,
        program_id: planned.plan.program_id,
        wave: 0,
        required_boundaries: Vec::new(),
        chain: sim_chain,
        target: effective_target,
        sender,
        executor: CANONICAL_MULTICALL3,
        target_address: CANONICAL_MULTICALL3,
        native_value: total_native_value,
        nonce: sim_env.nonce,
        max_fee_per_gas: max_fee,
        max_priority_fee_per_gas: max_priority,
        gas_limit: 500_000,
        block_ref: header.to_block_ref(),
        verified_codehashes: sim_env.verified_codehashes,
        verified_impl_codehashes: BTreeMap::new(),
        sealed_code_pins: sim_env.sealed_code_pins,
        mandate_hash: mandate.canonical_hash(),
        expires_at_unix_secs: expires_at,
        atomicity: AtomicityRequirement::AtomicSingleTx,
        calls: lowering_calls,
        post_condition_guard: Some(build_post_condition_guard_spec(
            guard_address,
            &guard_bundle,
        )),
        makina: None,
    };

    let lowering_policy = LoweringPolicy {
        erc20_return_policy: SafeErc20ReturnPolicy::RecordManifestForPostVerification,
        ..LoweringPolicy::default()
    };

    let sim_out = state
        .runtime()
        .lower_and_simulate(LowerAndSimulateRequest {
            lowering_request: &lowering_req,
            lowering_policy: Some(&lowering_policy),
            backend: sim_env.backend,
            sim_context: SimulationContextInput {
                plan_id,
                header,
                block_mode: SimulationBlockMode::HistoricalReplay,
                beneficiary: DEFAULT_SIM_COINBASE,
                prevrandao: header.prevrandao.unwrap_or(b256!(
                    "0x5e1a9d74b2c8f6039a5e1d74c2b8f3067d4a9e15b2c8603f5e9d4a1b2c7086f3"
                )),
                base_l1_fee_config: sim_env.base_l1_fee_config,
                mandate,
                base_currency: Some(base_currency),
                postcondition_enforcement: Some(
                    PostConditionEnforcement::MandatoryForStateChanging,
                ),
                registry_enforcement: Some(RegistryEnforcement::RequireManifestForCertification),
                contract_checks: Vec::new(),
                tracked_balances,
                tracked_allowances: Vec::new(),
                allowed_spenders: BTreeSet::new(),
                allowed_recipients,
                managed_accounts: BTreeSet::new(),
                void_return_erc20_allowlist: hpm_sim::default_void_return_erc20_allowlist(
                    sim_chain,
                ),
                expected_safe_module: None,
                asset_prices,
                realizable_unwind_override_base: None,
                health_readings: Vec::new(),
                health_probes: Vec::new(),
                expected_outputs: Vec::new(),
                max_call_frames: None,
            },
            // Authoritative REVM `DualValuation` from real execution (NEVER overwrite with
            // synthetic `1e18` mark or hardcoded spread — matches `hpm-cli` `lowering_bridge.rs`!).
            accounting: None,
            plan_output: Some(&mut planned.plan),
            expected_approval_digest: None,
            now_unix_secs: now_secs,
        })
        .map_err(|e| {
            map_runtime_error(
                e,
                String::from(instance.as_str()),
                String::from(trace_id.as_str()),
            )
        })?;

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
            let observed_realizable = dual_val_dto.swap_realizable_base.as_deref().unwrap_or("0");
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
    // ONLY live-fork simulations with an onchain-verified canonical HpmPostConditionGuard AND zero
    // blocking alerts are signable and cached as executable! Offline witness previews are NEVER
    // signable and NEVER cached in `executions`!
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
        Some(source_owned.as_str()),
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

    let path = req.path.as_deref().unwrap_or("strategy.hcl");
    let mut opts = state
        .protocol_modules()
        .build_compile_options(CompileMode::Check);
    for (k, v) in &req.input_bindings {
        let _ = opts
            .input_bindings
            .insert(String::from(k.as_str()), String::from(v.as_str()));
    }
    let outcome = compile_str(
        path,
        req.source.as_str(),
        Some(state.runtime().registry()),
        &opts,
    );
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

    let mut desired_specs: Vec<DesiredPositionSpec> = Vec::with_capacity(program.positions.len());
    let mut desired_ids: BTreeSet<String> = BTreeSet::new();
    let mut desired_meta: BTreeMap<String, (String, String)> = BTreeMap::new();
    let default_target_qty = U256::from(1_000_000_000_000_000_000u128);

    for pos in &program.positions {
        let proto = pos.protocol.unwrap_or(ProtocolId::Weth);
        let proto_label = pos
            .protocol_slug
            .as_deref()
            .map_or_else(|| format!("{proto}"), String::from);
        let Ok(pid) = PositionId::new(pos.id.as_str()) else {
            continue;
        };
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
            target_amount: default_target_qty,
            hysteresis_amount: U256::ZERO,
            params_hash: B256::ZERO,
        });
    }

    let report = reconcile_positions(&desired_specs, &observed_specs, 0);
    let mut entries = Vec::with_capacity(report.diffs.len().saturating_add(observed_meta.len()));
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

    Ok(Json(DiffResponse {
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
    }))
}

/// Strictly zero-custody unsigned EIP-1559 transaction assembly endpoint (`POST /v1/execute`).
///
/// **INV-CLI-06 HARD ENFORCEMENT:**
/// - Inspects the raw JSON payload BEFORE deserialization and rejects ANY private key, mnemonic,
///   seed phrase, keystore, or passphrase field with HTTP `400` (`HPM-E5005`).
/// - Cryptographically verifies `SimulationCertificate::verify_authenticated_binding(execution_id,
///   approval_digest)` (`FC-01`) and ensures the certificate is NOT expired (`HPM-E7003`).
/// - Verifies byte-identity against the server-cached lowered bundle and returns strictly
///   **unsigned EIP-1559 transaction payloads** for offline, hardware wallet, EIP-1193, or CLI
///   `hpm execute` signing!
///
/// # Errors
///
/// Returns [`ApiError::ZeroCustodyViolation`] (`400`, `HPM-E5005`) if any secret-material key is
/// present, [`ApiError::BadRequest`] on malformed JSON, [`ApiError::NotFound`] if `execution_id`
/// is unknown, or [`ApiError::ApprovalRejected`] (`422`, `HPM-E7003`/`HPM-E8010`) on expired or
/// tampered certificates.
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
    ext: Option<Extension<TraceContext>>,
    session_ext: Option<Extension<AuthenticatedSession>>,
    Json(raw_body): Json<serde_json::Value>,
) -> Result<Json<ExecuteUnsignedResponse>, ApiError> {
    let trace_id = extract_trace_id(ext.as_ref());
    let session_key = session_ext
        .as_ref()
        .map_or("unscoped", |Extension(s)| s.session_key.as_str());
    let instance = String::from("/v1/execute");

    // 1. HARD ZERO-CUSTODY GATE (`INV-CLI-06`): defense-in-depth alongside global POST middleware!
    //    Strictly log ONLY fixed code `HPM-CUSTODY-REJECTED` — NEVER raw rejected key names!
    if find_forbidden_custody_field(&raw_body).is_some() {
        state.metrics().record_zero_custody_rejection();
        tracing::warn!(
            error_code = "HPM-CUSTODY-REJECTED",
            route = "/v1/execute",
            trace_id = %trace_id,
            "zero_custody_guard_rejected_secret_field"
        );
        return Err(ApiError::ZeroCustodyViolation { instance, trace_id });
    }

    let req: ExecuteRequest =
        serde_json::from_value(raw_body).map_err(|err| ApiError::BadRequest {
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

    if cached.certificate != cert || cached.approval_digest != format!("{approval_digest:#x}") {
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
    let unsigned_transactions: Vec<UnsignedEip1559TxDto> = cached
        .unsigned_txs
        .iter()
        .map(|tx| UnsignedEip1559TxDto {
            tx_index: tx.tx_index,
            chain_id: tx.chain_id,
            chain: String::from(tx.chain.as_str()),
            from: String::from(tx.from.as_str()),
            to: String::from(tx.to.as_str()),
            nonce: tx.nonce,
            value_wei: String::from(tx.value_wei.as_str()),
            max_fee_per_gas_wei: String::from(tx.max_fee_per_gas_wei.as_str()),
            max_priority_fee_per_gas_wei: String::from(tx.max_priority_fee_per_gas_wei.as_str()),
            gas_limit: tx.gas_limit,
            data_hex: String::from(tx.data_hex.as_str()),
            calldata_blake3: String::from(tx.calldata_blake3.as_str()),
        })
        .collect();

    let _ = state.publish_session_event(
        session_key,
        "execution.unsigned_ready",
        None,
        Some(String::from(exec_key.as_str())),
        serde_json::json!({
            "execution_id": exec_key,
            "approval_digest": format!("{approval_digest:#x}"),
            "unsigned_tx_count": unsigned_transactions.len(),
            "custody_mode": "unsigned_client_side_only"
        }),
    );

    Ok(Json(ExecuteUnsignedResponse {
        schema_version: String::from(SCHEMA_VERSION),
        verification: ApprovalVerificationMetadataDto {
            verified_binding: true,
            custody_mode: String::from("unsigned_client_side_only"),
            execution_id: exec_key,
            approval_digest: format!("{approval_digest:#x}"),
            certificate_expires_at_unix_secs: cert.expires_at_unix_secs,
            remaining_validity_secs,
            pinned_block_number: cert.block_ref.number,
            pinned_block_hash: format!("{:#x}", cert.block_ref.hash),
        },
        unsigned_transactions,
        signing_instructions: String::from(
            "Sign each unsigned EIP-1559 transaction offline, with a hardware wallet (WalletConnect / EIP-1193 / EIP-712 QR), or via isolated CLI `hpm execute --approve-digest <approval_digest>`. Never transmit private keys over HTTP.",
        ),
    }))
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
            data: bytes::Bytes::copy_from_slice(raw),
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

fn translate_compiled_calls(
    program: &CompiledProgram,
    chain: Chain,
    instance: &str,
    trace_id: &str,
) -> Result<TranslatedCalls, ApiError> {
    if program.contract_calls.is_empty() {
        return Err(ApiError::Unprocessable {
            diag_code: DiagCode::E1003,
            title: "Strategy Contains Zero Lowerable Calls",
            detail: String::from(
                "strategy declares zero concrete `call` blocks; refusing to fabricate synthetic value-moving transactions",
            ),
            instance: String::from(instance),
            trace_id: String::from(trace_id),
            diagnostics: Vec::new(),
        });
    }

    let mut calls = Vec::with_capacity(program.contract_calls.len());
    let mut target_selectors: BTreeMap<Address, Vec<[u8; 4]>> = BTreeMap::new();
    let mut total_value = U256::ZERO;

    for cc in &program.contract_calls {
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

struct SimEnvParams<'a> {
    chain: Chain,
    sender: Address,
    base_currency: AssetId,
    registry: &'a ContractRegistry,
    nonce_override: Option<u64>,
    guard_address: Address,
    explicit_guard: bool,
    guard_bytes: &'a [u8],
    guard_hash: B256,
    multicall3_bytes: &'a [u8],
    weth9_bytes: &'a [u8],
    target_selectors: &'a BTreeMap<Address, Vec<[u8; 4]>>,
    now_secs: u64,
    instance: &'a str,
    trace_id: &'a str,
}

enum LiveForkBuilder<'a> {
    CustomLoopbackUrl(&'a Url),
    ServerRuntime(&'a HpmRuntime),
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
    simulation_mode: &'static str,
    guard_verified_onchain: bool,
}

#[expect(
    clippy::too_many_lines,
    reason = "fetches pinned live RPC header, nonce, guard/target bytecodes, and canonical AaveV3Oracle prices before selecting live fork or offline witness"
)]
async fn prepare_live_or_offline_sim_env(
    erpc: &ErpcClient,
    fork_builder: LiveForkBuilder<'_>,
    params: &SimEnvParams<'_>,
) -> Result<PreparedSimEnv, ApiError> {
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

    let live_nonce = match params.nonce_override {
        Some(n) => n,
        None => erpc
            .get_transaction_count_pinned(&live_header, params.sender)
            .await
            .map_err(|err| ApiError::ServiceUnavailable {
                diag_code: DiagCode::E7002,
                title: "Live RPC Sender Nonce Fetch Failed",
                detail: format!("failed fetching pinned sender nonce: {err}"),
                instance: String::from(params.instance),
                trace_id: String::from(params.trace_id),
            })?,
    };

    let mc3_code = erpc
        .get_code_pinned(&live_header, CANONICAL_MULTICALL3)
        .await
        .map_err(|err| ApiError::ServiceUnavailable {
            diag_code: DiagCode::E7002,
            title: "Live RPC Multicall3 Code Fetch Failed",
            detail: format!("failed fetching Multicall3 bytecode: {err}"),
            instance: String::from(params.instance),
            trace_id: String::from(params.trace_id),
        })?;
    let guard_onchain = erpc
        .get_code_pinned(&live_header, params.guard_address)
        .await
        .map_err(|err| ApiError::ServiceUnavailable {
            diag_code: DiagCode::E7002,
            title: "Live RPC Guard Code Fetch Failed",
            detail: format!("failed fetching HpmPostConditionGuard bytecode: {err}"),
            instance: String::from(params.instance),
            trace_id: String::from(params.trace_id),
        })?;
    let guard_matches_onchain =
        !guard_onchain.is_empty() && keccak256(guard_onchain.as_ref()) == params.guard_hash;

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

    let mut fetched_targets: BTreeMap<Address, Vec<u8>> = BTreeMap::new();
    let mut all_targets_have_live_code = true;
    for &target_addr in params.target_selectors.keys() {
        let code = erpc
            .get_code_pinned(&live_header, target_addr)
            .await
            .map_err(|err| ApiError::ServiceUnavailable {
                diag_code: DiagCode::E7002,
                title: "Live RPC Target Contract Code Fetch Failed",
                detail: format!("failed fetching bytecode for {target_addr:#x}: {err}"),
                instance: String::from(params.instance),
                trace_id: String::from(params.trace_id),
            })?;
        if code.is_empty() {
            all_targets_have_live_code = false;
        }
        let _ = fetched_targets.insert(target_addr, Vec::from(code.as_ref()));
    }

    // Fetch verified canonical-block onchain AaveV3Oracle prices at `live_header` (`B1`).
    // Unpriced tokens are strictly omitted so REVM leaves them honestly `Known::Unknown`.
    let canonical_prices =
        fetch_pinned_block_asset_prices(erpc, params.registry, live_header, params.base_currency)
            .await;

    if guard_matches_onchain && !mc3_code.is_empty() && all_targets_have_live_code {
        assemble_live_fork_env(
            erpc,
            fork_builder,
            params,
            live_header,
            live_nonce,
            mc3_code.as_ref(),
            &fetched_targets,
            canonical_prices,
        )
        .await
    } else {
        assemble_live_fallback_offline_env(
            params,
            live_header,
            live_nonce,
            mc3_code.as_ref(),
            &mut fetched_targets,
            canonical_prices,
        )
    }
}

async fn fetch_pinned_block_asset_prices(
    erpc: &ErpcClient,
    registry: &ContractRegistry,
    header: SnapshotHeader,
    base_currency: AssetId,
) -> BTreeMap<AssetId, AssetBasePrice> {
    let report = fetch_canonical_block_pricing(erpc, registry, &[header], base_currency, 18).await;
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
    prices
}

#[expect(
    clippy::too_many_arguments,
    reason = "assembles live fork REVM backend, code pins, L1 fee config, and canonical AaveV3Oracle prices at pinned SnapshotHeader"
)]
async fn assemble_live_fork_env(
    erpc: &ErpcClient,
    fork_builder: LiveForkBuilder<'_>,
    params: &SimEnvParams<'_>,
    live_header: SnapshotHeader,
    live_nonce: u64,
    mc3_code: &[u8],
    fetched_targets: &BTreeMap<Address, Vec<u8>>,
    canonical_prices: BTreeMap<AssetId, AssetBasePrice>,
) -> Result<PreparedSimEnv, ApiError> {
    let mc3_hash = keccak256(mc3_code);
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
        let code_bytes = fetched_targets
            .get(&target_addr)
            .map_or(&[][..], Vec::as_slice);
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

    let base_l1_fee_config = if params.chain == Chain::Base {
        let has_oracle = erpc
            .get_code_pinned(&live_header, BASE_GAS_PRICE_ORACLE)
            .await
            .is_ok_and(|c| !c.is_empty());
        if has_oracle {
            BaseL1FeeConfig::LoadFromPredeploy
        } else {
            BaseL1FeeConfig::realistic_offline_post_jovian(live_header.block_number)
        }
    } else {
        BaseL1FeeConfig::realistic_offline_post_jovian(live_header.block_number)
    };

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

    Ok(PreparedSimEnv {
        header: live_header,
        backend,
        nonce: live_nonce,
        verified_codehashes,
        sealed_code_pins,
        guard_code_checks,
        base_l1_fee_config,
        canonical_prices,
        simulation_mode: "live_fork",
        guard_verified_onchain: true,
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
    guard: Vec<u8>,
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
    let guard = hex::decode(CANONICAL_GUARD_RUNTIME_HEX).map_err(|err| ApiError::Internal {
        diag_code: DiagCode::E7002,
        detail: format!("failed decoding HpmPostConditionGuard witness bytecode: {err}"),
        instance: String::from(instance),
        trace_id: String::from(trace_id),
    })?;
    if keccak256(&guard) != CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH {
        return Err(ApiError::Internal {
            diag_code: DiagCode::E3031,
            detail: String::from(
                "embedded HpmPostConditionGuard runtime bytecode codehash mismatch",
            ),
            instance: String::from(instance),
            trace_id: String::from(trace_id),
        });
    }
    Ok(LocalSimBytecodes {
        multicall3,
        weth9,
        guard,
    })
}

// Solc-compiled runtime bytecode of HpmPostConditionGuard matching
// `hpm_sim::CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH`.
const CANONICAL_GUARD_RUNTIME_HEX: &str = "608060405234801561000f575f5ffd5b50600436106100a6575f3560e01c806373fd0fbc1161006e57806373fd0fbc1461012457806381047eb414610137578063adb01de91461014a578063b60e950b1461017f578063b6514d5614610192578063f2a0d427146101a5575f5ffd5b8063047aae35146100aa578063121d8c02146100bf57806319e01d43146100d257806329364b22146100fe57806337086faf14610111575b5f5ffd5b6100bd6100b8366004611665565b6101b8565b005b6100bd6100cd36600461172f565b6101de565b6100e063059659e960e41b81565b6040516001600160e01b031990911681526020015b60405180910390f35b6100bd61010c36600461176d565b6101ec565b6100bd61011f36600461181c565b6101f6565b6100bd61013236600461184e565b610200565b6100bd61014536600461172f565b61021e565b6101717fc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a47081565b6040519081526020016100f5565b61017161018d3660046118c2565b610228565b6100bd6101a03660046118f9565b61023c565b6100bd6101b3366004611937565b61031e565b6101c28686610327565b6101cc84846103c8565b6101d682826106c3565b505050505050565b6101e882826108dd565b5050565b6101e88282610aa4565b6101e88282610c97565b61020a8686610d48565b6102148484610f0a565b6101d68282611123565b6101e8828261128e565b5f6102338383611320565b90505b92915050565b61024681356113d4565b61025b610256602083018361194e565b610327565b61027061026b6040830183611993565b6103c8565b61028561028060608301836119d7565b6106c3565b61029a61029560808301836119d7565b61128e565b6102af6102aa60a0830183611a1b565b610c97565b6102c46102bf60c0830183611a60565b610aa4565b6102d96102d460e08301836119d7565b6108dd565b6102ef6102ea610100830183611a1b565b610d48565b610305610300610120830183611a1b565b610f0a565b61031b6103166101408301836119d7565b611123565b50565b61031b816113d4565b805f5b818110156103c2573684848381811061034557610345611aa4565b6040029190910191505f905061035e6020830183611ab8565b6001600160a01b031603610385576040516342bcdf7f60e11b815260040160405180910390fd5b61039f6103956020830183611ab8565b82602001356113fe565b6103b96103af6020830183611ab8565b8260200135611453565b5060010161032a565b50505050565b805f5b818110156103c257368484838181106103e6576103e6611aa4565b60c0029190910191505f90506103ff6020830183611ab8565b6001600160a01b0316148061042b57505f6104206080830160608401611ab8565b6001600160a01b0316145b15610449576040516342bcdf7f60e11b815260040160405180910390fd5b6104596103956020830183611ab8565b61047661046c6080830160608401611ab8565b82608001356113fe565b6104936104896080830160608401611ab8565b8260a001356113fe565b5f6104a46060830160408401611ad3565b6001600160e01b031916036104f4576104c06020820182611ab8565b6104d06060830160408401611ad3565b6040516355b0d6fb60e01b81526004016104eb929190611afa565b60405180910390fd5b6105046103af6020830183611ab8565b5f61052a6105156020840184611ab8565b6105256060850160408601611ad3565b6114d1565b905061053c6080830160608401611ab8565b6001600160a01b0316816001600160a01b0316146105a6576105616020830183611ab8565b6105716080840160608501611ab8565b6040516327c8cd2b60e11b81526001600160a01b039283166004820152908216602482015290821660448201526064016104eb565b6105c36105b96080840160608501611ab8565b8360800135611453565b5f6105d46080840160608501611ab8565b6001600160a01b0316635c60da1b6040518163ffffffff1660e01b8152600401602060405180830381865afa15801561060f573d5f5f3e3d5ffd5b505050506040513d601f19601f820116820180604052508101906106339190611b1d565b9050806001600160a01b03163b5f0361066a5760405163d54797cf60e01b81526001600160a01b03821660048201526024016104eb565b6001600160a01b0381163f60a084013581146106b4576106906080850160608601611ab8565b828560a00135836040516301122a5d60e61b81526004016104eb9493929190611b38565b846001019450505050506103cb565b805f5b818110156103c257368484838181106106e1576106e1611aa4565b6060029190910191505f90506106fa6020830183611ab8565b6001600160a01b031603610721576040516342bcdf7f60e11b815260040160405180910390fd5b61073b6107316020830183611ab8565b82604001356113fe565b6107486020820182611ab8565b6001600160a01b03163b5f0361078a576107656020820182611ab8565b60405163d54797cf60e01b81526001600160a01b0390911660048201526024016104eb565b5f6107986020830183611ab8565b6001600160a01b031663cdffacc66107b66040850160208601611ad3565b6040516001600160e01b031960e084901b81168252919091166004820152602401602060405180830381865afa1580156107f2573d5f5f3e3d5ffd5b505050506040513d601f19601f820116820180604052508101906108169190611b1d565b9050806001600160a01b03163b5f0361084d5760405163d54797cf60e01b81526001600160a01b03821660048201526024016104eb565b6001600160a01b0381163f604083013581146108cf576108706020840184611ab8565b6108806040850160208601611ad3565b60408051630d76350b60e01b81526001600160a01b0393841660048201526001600160e01b0319909216602483015291841660448201529084013560648201526084810182905260a4016104eb565b8360010193505050506106c6565b805f5b818110156103c257368484838181106108fb576108fb611aa4565b6060029190910191505f90506109146020830183611ab8565b6001600160a01b0316148061094057505f6109356040830160208401611ab8565b6001600160a01b0316145b8061096257505f6109576060830160408401611ab8565b6001600160a01b0316145b15610980576040516342bcdf7f60e11b815260040160405180910390fd5b5f61098e6020830183611ab8565b6001600160a01b031663dd62ed3e6109ac6040850160208601611ab8565b6109bc6060860160408701611ab8565b6040516001600160e01b031960e085901b1681526001600160a01b03928316600482015291166024820152604401602060405180830381865afa158015610a05573d5f5f3e3d5ffd5b505050506040513d601f19601f82011682018060405250810190610a299190611b61565b90508015610a9a57610a3e6020830183611ab8565b610a4e6040840160208501611ab8565b610a5e6060850160408601611ab8565b60405163514a9dcb60e11b81526001600160a01b03938416600482015291831660248301529091166044820152606481018290526084016104eb565b50506001016108e0565b805f5b818110156103c25736848483818110610ac257610ac2611aa4565b905060a0020190505f8160600135118015610ae057505f8160800135115b15610b2957610af26020820182611ab8565b610b026040830160208401611ab8565b82606001358360800135604051630459708960e01b81526004016104eb9493929190611b38565b5f610b4f610b3a6020840184611ab8565b610b4a6040850160208601611ab8565b611320565b905081604001358110610bbf575f610b6b604084013583611b78565b90508260600135811015610bb957610b866020840184611ab8565b610b966040850160208601611ab8565b84606001358360405163021aa0ab60e51b81526004016104eb9493929190611b38565b50610c8d565b606082013515610c2e57610bd66020830183611ab8565b610be66040840160208501611ab8565b6040805163e9979eb560e01b81526001600160a01b0393841660048201529290911660248301528301356044820152606481018290526060830135608482015260a4016104eb565b5f610c3d826040850135611b78565b90508260800135811115610c8b57610c586020840184611ab8565b610c686040850160208601611ab8565b8460800135836040516345927ce160e11b81526004016104eb9493929190611b38565b505b5050600101610aa7565b805f5b818110156103c25736848483818110610cb557610cb5611aa4565b6080029190910191505f9050610cd1610b3a6020840184611ab8565b90508160400135811015610d3e575f610cee826040850135611b78565b90508260600135811115610d3c57610d096020840184611ab8565b610d196040850160208601611ab8565b8460600135836040516345927ce160e11b81526004016104eb9493929190611b38565b505b5050600101610c9a565b805f5b818110156103c25736848483818110610d6657610d66611aa4565b6080029190910191505f9050610d7f6020830183611ab8565b6001600160a01b03161480610dab57505f610da06040830160208401611ab8565b6001600160a01b0316145b15610dc9576040516342bcdf7f60e11b815260040160405180910390fd5b5f80610dd86020840184611ab8565b6001600160a01b031663bf92857c610df66040860160208701611ab8565b6040516001600160e01b031960e084901b1681526001600160a01b03909116600482015260240160c060405180830381865afa158015610e38573d5f5f3e3d5ffd5b505050506040513d601f19601f82011682018060405250810190610e5c9190611b97565b95505050509250508260400135811015610eb057610e7d6020840184611ab8565b610e8d6040850160208601611ab8565b84604001358360405163d29bf3c760e01b81526004016104eb9493929190611b38565b8260600135821115610efc57610ec96020840184611ab8565b610ed96040850160208601611ab8565b846060013584604051633de0d94f60e21b81526004016104eb9493929190611b38565b836001019350505050610d4b565b805f5b818110156103c25736848483818110610f2857610f28611aa4565b6080029190910191505f9050610f416020830183611ab8565b6001600160a01b03161480610f6d57505f610f626040830160208401611ab8565b6001600160a01b0316145b15610f8b576040516342bcdf7f60e11b815260040160405180910390fd5b5f8080610f9b6020850185611ab8565b6001600160a01b0316635ec88c79610fb96040870160208801611ab8565b6040516001600160e01b031960e084901b1681526001600160a01b039091166004820152602401606060405180830381865afa158015610ffb573d5f5f3e3d5ffd5b505050506040513d601f19601f8201168201806040525081019061101f9190611bdd565b925092509250825f1461107c576110396020850185611ab8565b6110496040860160208701611ab8565b60405163c71865e360e01b81526001600160a01b03928316600482015291166024820152604481018490526064016104eb565b83606001358111156110c8576110956020850185611ab8565b6110a56040860160208701611ab8565b856060013583604051630ef5403360e11b81526004016104eb9493929190611b38565b8360400135821015611114576110e16020850185611ab8565b6110f16040860160208701611ab8565b85604001358460405163850c84a760e01b81526004016104eb9493929190611b38565b84600101945050505050610f0d565b805f5b818110156103c2573684848381811061114157611141611aa4565b6060029190910191505f905061115a6020830183611ab8565b6001600160a01b0316148061118657505f61117b6040830160208401611ab8565b6001600160a01b0316145b156111a4576040516342bcdf7f60e11b815260040160405180910390fd5b5f6111b26020830183611ab8565b6001600160a01b03166370a082316111d06040850160208601611ab8565b6040516001600160e01b031960e084901b1681526001600160a01b039091166004820152602401602060405180830381865afa158015611212573d5f5f3e3d5ffd5b505050506040513d601f19601f820116820180604052508101906112369190611b61565b90508160400135811115611284576112516020830183611ab8565b6112616040840160208501611ab8565b836040013583604051633de0d94f60e21b81526004016104eb9493929190611b38565b5050600101611126565b805f5b818110156103c257368484838181106112ac576112ac611aa4565b6060029190910191505f90506112c8610b3a6020840184611ab8565b90508160400135811015611316576112e36020830183611ab8565b6112f36040840160208501611ab8565b8360400135836040516379454b1960e11b81526004016104eb9493929190611b38565b5050600101611291565b5f6001600160a01b038216611348576040516342bcdf7f60e11b815260040160405180910390fd5b6001600160a01b038316156113c4576040516370a0823160e01b81526001600160a01b0383811660048301528416906370a0823190602401602060405180830381865afa15801561139b573d5f5f3e3d5ffd5b505050506040513d601f19601f820116820180604052508101906113bf9190611b61565b610233565b506001600160a01b031631919050565b8042111561031b576040516302a07ebf60e31b8152426004820152602481018290526044016104eb565b80158061142a57507fc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a47081145b156101e85760405163cb0492bd60e01b81526001600160a01b03831660048201526024016104eb565b816001600160a01b03163b5f036114885760405163d54797cf60e01b81526001600160a01b03831660048201526024016104eb565b6001600160a01b0382163f8181146114cc5760405163d470790560e01b81526001600160a01b038416600482015260248101839052604481018290526064016104eb565b505050565b60408051600481526024810182526020810180516001600160e01b03166001600160e01b0319851617905290515f91829182916001600160a01b038716916115199190611c08565b5f60405180830381855afa9150503d805f8114611551576040519150601f19603f3d011682016040523d82523d5f602084013e611556565b606091505b509150915081158061156a57508051602014155b1561158c5784846040516355b0d6fb60e01b81526004016104eb929190611afa565b5f818060200190518101906115a19190611b61565b90508015806115b3575060a081901c15155b156115d55785856040516355b0d6fb60e01b81526004016104eb929190611afa565b95945050505050565b5f5f83601f8401126115ee575f5ffd5b5081356001600160401b03811115611604575f5ffd5b60208301915083602060c08302850101111561161e575f5ffd5b9250929050565b5f5f83601f840112611635575f5ffd5b5081356001600160401b0381111561164b575f5ffd5b60208301915083602060608302850101111561161e575f5ffd5b5f5f5f5f5f5f6060878903121561167a575f5ffd5b86356001600160401b0381111561168f575f5ffd5b8701601f8101891361169f575f5ffd5b80356001600160401b038111156116b4575f5ffd5b8960208260061b84010111156116c8575f5ffd5b6020918201975095508701356001600160401b038111156116e7575f5ffd5b6116f389828a016115de565b90955093505060408701356001600160401b03811115611711575f5ffd5b61171d89828a01611625565b979a9699509497509295939492505050565b5f5f60208385031215611740575f5ffd5b82356001600160401b03811115611755575f5ffd5b61176185828601611625565b90969095509350505050565b5f5f6020838503121561177e575f5ffd5b82356001600160401b03811115611793575f5ffd5b8301601f810185136117a3575f5ffd5b80356001600160401b038111156117b8575f5ffd5b85602060a0830284010111156117cc575f5ffd5b6020919091019590945092505050565b5f5f83601f8401126117ec575f5ffd5b5081356001600160401b03811115611802575f5ffd5b6020830191508360208260071b850101111561161e575f5ffd5b5f5f6020838503121561182d575f5ffd5b82356001600160401b03811115611842575f5ffd5b611761858286016117dc565b5f5f5f5f5f5f60608789031215611863575f5ffd5b86356001600160401b03811115611878575f5ffd5b61188489828a016117dc565b90975095505060208701356001600160401b038111156118a2575f5ffd5b6116f389828a016117dc565b6001600160a01b038116811461031b575f5ffd5b5f5f604083850312156118d3575f5ffd5b82356118de816118ae565b915060208301356118ee816118ae565b809150509250929050565b5f60208284031215611909575f5ffd5b81356001600160401b0381111561191e575f5ffd5b82016101608185031215611930575f5ffd5b9392505050565b5f60208284031215611947575f5ffd5b5035919050565b5f5f8335601e19843603018112611963575f5ffd5b8301803591506001600160401b0382111561197c575f5ffd5b6020019150600681901b360382131561161e575f5ffd5b5f5f8335601e198436030181126119a8575f5ffd5b8301803591506001600160401b038211156119c1575f5ffd5b602001915060c08102360382131561161e575f5ffd5b5f5f8335601e198436030181126119ec575f5ffd5b8301803591506001600160401b03821115611a05575f5ffd5b602001915060608102360382131561161e575f5ffd5b5f5f8335601e19843603018112611a30575f5ffd5b8301803591506001600160401b03821115611a49575f5ffd5b6020019150600781901b360382131561161e575f5ffd5b5f5f8335601e19843603018112611a75575f5ffd5b8301803591506001600160401b03821115611a8e575f5ffd5b602001915060a08102360382131561161e575f5ffd5b634e487b7160e01b5f52603260045260245ffd5b5f60208284031215611ac8575f5ffd5b8135611930816118ae565b5f60208284031215611ae3575f5ffd5b81356001600160e01b031981168114611930575f5ffd5b6001600160a01b039290921682526001600160e01b031916602082015260400190565b5f60208284031215611b2d575f5ffd5b8151611930816118ae565b6001600160a01b0394851681529290931660208301526040820152606081019190915260800190565b5f60208284031215611b71575f5ffd5b5051919050565b8181038181111561023657634e487b7160e01b5f52601160045260245ffd5b5f5f5f5f5f5f60c08789031215611bac575f5ffd5b50508451602086015160408701516060880151608089015160a090990151939a929950909790965094509092509050565b5f5f5f60608486031215611bef575f5ffd5b5050815160208301516040909301519094929350919050565b5f82518060208501845e5f92019182525091905056fea264697066735822122048450fbce3d9329f73f97c5fe466a21f7f560ea5f2add15ac8f6f4956eb82efa64736f6c63430008270033";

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
}
