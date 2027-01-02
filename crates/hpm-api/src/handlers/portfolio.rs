//! Portfolio positions, `ADR-025` protocol catalog, cross-chain sagas, and generalized RPC-only
//! historical wallet analytics endpoints:
//! - `GET /v1/positions`
//! - `GET /v1/protocols`
//! - `GET /v1/sagas`
//! - `GET /v1/sagas/{saga_id}`
//! - `POST /v1/analyze` (100% general for ANY arbitrary EVM address — ZERO hardcoded held-out
//!   addresses per `ADR-010`!)

#![expect(
    unused_qualifications,
    reason = "utoipa::path params macro generates qualified extractor paths in __path_* helper structs"
)]

use std::collections::BTreeMap;
use std::sync::{Arc, LazyLock};
use std::time::Instant;

use alloy_eips::BlockNumberOrTag;
use alloy_primitives::B256;
use axum::Json;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse as _, Response};
use bytes::Bytes;
use hpm_accounting::{
    build_historical_analytics_export, export_historical_csv, export_historical_json,
};
use hpm_bridge::{BridgeError, CrossChainSagaStore, SagaRecord};
use hpm_domain::{AssetId, AssetKind, CostBasisMethod, DiagCode, SCHEMA_VERSION};
use hpm_indexer::history::{
    MIN_CADENCE_SECS, bracket_archive_block_range, canonical_oracle_token_specs,
    validate_history_bounds,
};
use hpm_indexer::{
    CheckpointCacheMode, CheckpointCadence, HistoricalPricingTable, IndexerStore,
    UnansweredBalances, WalletDiscoveryRequest, WalletHistoryRequest, discover_wallet_positions,
    reconstruct_wallet_history, resolve_block_by_timestamp_cached,
};
use hpm_rpc::{
    DEFAULT_READ_RETRY_WINDOW, ErpcClient, ErpcConfig, ErpcEndpointPolicy, PathValidationMode,
    RpcError, SnapshotHeader, wait_out_outages,
};
use hpm_runtime::runtime::{populate_wallet_lot_ledger, warn_of_pruned_state};
use hpm_runtime::{AnalyzeWalletHistoryRequest, WalletAnalyticsBundle};
use serde::{Deserialize, Serialize};
use url::Url;
use utoipa::IntoParams;

use crate::analyze_jobs::{AnalyzeJobKey, AnalyzeOutcome, EndBlock};
use crate::config::RpcOverridePolicy;
use crate::dto::{
    AnalyzeRequest, AnalyzeResponse, BlockRefDto, ClaimGraphSummaryDto, DualValuationDto,
    PortfolioSnapshotDto, PositionNodeDto, ProtocolCatalogResponse, SagaListResponse,
    SagaRecordDto, SignedBaseAmountWire, TaxLotDto, parse_chain_param,
};
use crate::error::{
    ApiError, ProblemDetailsDto, describe_indexer_error, describe_rpc_error, map_runtime_error,
    problem_response,
};
use crate::handlers::{
    canonical_usdc_for_chain, extract_trace_id, parse_b256_hex, parse_base_currency,
    parse_evm_address,
};
use crate::state::{ApiState, PortfolioClaimGraph};
use crate::telemetry::{AuthenticatedSession, TraceContext};

/// Optional query parameters for `GET /v1/positions`.
#[derive(Clone, Debug, Default, Deserialize, IntoParams)]
pub struct PositionsQuery {
    /// Optional chain filter (`"mainnet"`, `"base"`, `"optimism"`, `"arbitrum"`).
    pub chain: Option<String>,
    /// Optional protocol filter slug.
    pub protocol: Option<String>,
}

/// Zero-copy borrowed serialization view of a filtered [`PortfolioSnapshotDto`] (exact wire parity
/// with [`PortfolioSnapshotDto`] without deep-copying nested [`PositionNodeDto`] / [`BlockRefDto`]
/// strings).
#[derive(Serialize)]
struct PortfolioSnapshotView<'a> {
    schema_version: &'a str,
    owner: &'a str,
    base_currency: &'a str,
    block_refs: &'a [&'a BlockRefDto],
    observed_unix_ms: u64,
    total_dual_valuation: &'a DualValuationDto,
    total_principal_base: &'a SignedBaseAmountWire,
    total_accrued_yield_base: &'a SignedBaseAmountWire,
    total_incentives_base: &'a SignedBaseAmountWire,
    total_fees_base: &'a SignedBaseAmountWire,
    total_realized_pnl_base: &'a SignedBaseAmountWire,
    total_unrealized_pnl_base: &'a SignedBaseAmountWire,
    positions: &'a [&'a PositionNodeDto],
    completeness: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    claim_graph: Option<&'a ClaimGraphSummaryDto>,
}

/// Live & recursive nested claim-graph positions (`GET /v1/positions`).
///
/// # Errors
///
/// Returns [`ApiError::BadRequest`] if the optional `chain` query parameter is unrecognized, or
/// [`ApiError::Internal`] if JSON serialization fails.
#[utoipa::path(
    get,
    path = "/v1/positions",
    tag = "portfolio",
    params(PositionsQuery),
    responses(
        (status = 200, description = "Live recursive claim-graph portfolio snapshot", body = PortfolioSnapshotDto),
        (status = 400, description = "Invalid query parameter", body = ProblemDetailsDto)
    )
)]
pub async fn get_positions(
    State(state): State<ApiState>,
    ext: Option<Extension<TraceContext>>,
    Query(query): Query<PositionsQuery>,
) -> Result<Response, ApiError> {
    let chain_filter = if let Some(raw_chain) = query.chain.as_deref() {
        let Some(parsed) = parse_chain_param(raw_chain) else {
            return Err(ApiError::BadRequest {
                diag_code: DiagCode::E1003,
                title: "Unsupported Chain Filter",
                detail: format!("unrecognized chain filter `{raw_chain}`"),
                instance: String::from("/v1/positions"),
                trace_id: extract_trace_id(ext.as_ref()),
            });
        };
        Some(parsed)
    } else {
        None
    };

    if chain_filter.is_none() && query.protocol.is_none() {
        return Ok(unfiltered_positions(&state));
    }

    let (current, claim_graph) = state.portfolio_with_claim_graph_state();
    let protocol_filter = query.protocol.as_deref();
    if let Some(body) = state.active_filtered_portfolio(&current, chain_filter, protocol_filter) {
        return Ok(json_bytes_response(body));
    }

    let src = current.as_ref();
    let chain_slug = chain_filter.map(hpm_domain::Chain::slug);

    let positions: Vec<&PositionNodeDto> = src
        .positions
        .iter()
        .filter(|pos| {
            // With both filters, reject length mismatches before chasing either string.
            // ASCII case folding preserves byte length.
            chain_slug.is_none_or(|c| pos.chain.len() == c.len())
                && protocol_filter.is_none_or(|p| pos.protocol.eq_ignore_ascii_case(p))
                && chain_slug.is_none_or(|c| pos.chain.eq_ignore_ascii_case(c))
        })
        .collect();

    let block_refs: Vec<&BlockRefDto> = src
        .block_refs
        .iter()
        .filter(|b| chain_slug.is_none_or(|c| b.chain.eq_ignore_ascii_case(c)))
        .collect();

    let source_has_liabilities_or_haircut = has_source_liabilities_or_haircut(src);
    let retained_entire_snapshot = positions.len() == src.positions.len()
        && block_refs.len() == src.block_refs.len()
        && (!src.positions.is_empty() || !source_has_liabilities_or_haircut);

    if matches!(claim_graph, PortfolioClaimGraph::Absent) && retained_entire_snapshot {
        return Ok(Json(current).into_response());
    }

    let denom = src.total_principal_base.denom.as_str();
    let total_principal_base = sum_filtered_signed(&positions, denom, |p| &p.principal_base);
    let total_accrued_yield_base =
        sum_filtered_signed(&positions, denom, |p| &p.accrued_yield_base);
    let total_incentives_base = sum_filtered_signed(&positions, denom, |p| &p.incentives_base);
    let total_fees_base = sum_filtered_signed(&positions, denom, |p| &p.fees_base);
    let total_realized_pnl_base = sum_filtered_signed(&positions, denom, |p| &p.realized_pnl_base);
    let total_unrealized_pnl_base =
        sum_filtered_signed(&positions, denom, |p| &p.unrealized_pnl_base);
    let (computed_dual_valuation, filtered_claim_graph) =
        rebuild_filtered_valuation_and_claim_graph(
            src,
            &claim_graph,
            chain_filter,
            protocol_filter,
            &positions,
            block_refs.len(),
        );

    let view = PortfolioSnapshotView {
        schema_version: src.schema_version.as_str(),
        owner: src.owner.as_str(),
        base_currency: src.base_currency.as_str(),
        block_refs: block_refs.as_slice(),
        observed_unix_ms: src.observed_unix_ms,
        total_dual_valuation: computed_dual_valuation
            .as_ref()
            .unwrap_or(&src.total_dual_valuation),
        total_principal_base: &total_principal_base,
        total_accrued_yield_base: &total_accrued_yield_base,
        total_incentives_base: &total_incentives_base,
        total_fees_base: &total_fees_base,
        total_realized_pnl_base: &total_realized_pnl_base,
        total_unrealized_pnl_base: &total_unrealized_pnl_base,
        positions: positions.as_slice(),
        completeness: src.completeness.as_str(),
        claim_graph: filtered_claim_graph.as_ref(),
    };

    let body = serde_json::to_vec(&view).map_err(|err| ApiError::Internal {
        diag_code: DiagCode::E8001,
        detail: format!("failed serializing filtered portfolio snapshot: {err}"),
        instance: String::from("/v1/positions"),
        trace_id: extract_trace_id(ext.as_ref()),
    })?;
    Ok(json_bytes_response(state.share_filtered_portfolio(
        &current,
        chain_filter,
        query.protocol,
        body,
    )))
}

fn unfiltered_positions(state: &ApiState) -> Response {
    let (snapshot, active) = state.portfolio_for_response();
    if let Some(body) = active {
        return json_bytes_response(body);
    }
    if !snapshot.positions.is_empty()
        && let Ok(json) = serde_json::to_vec(snapshot.as_ref())
    {
        return json_bytes_response(state.share_portfolio_json(&snapshot, json));
    }
    // Preserve Axum's handling of empty portfolios and serialization errors.
    Json(snapshot).into_response()
}

fn sum_filtered_signed(
    positions: &[&PositionNodeDto],
    denom: &str,
    field: impl Fn(&PositionNodeDto) -> &SignedBaseAmountWire,
) -> SignedBaseAmountWire {
    let mut sum = 0i128;
    for &pos in positions {
        if pos.is_look_through_only {
            continue;
        }
        if let Ok(val) = field(pos).raw_signed.trim().parse::<i128>() {
            sum = sum.saturating_add(val);
        }
    }
    let raw = format!("{sum}");
    SignedBaseAmountWire {
        denom: String::from(denom),
        display: String::from(raw.as_str()),
        raw_signed: raw,
    }
}

fn parse_u256_dec(s: &str) -> Option<alloy_primitives::U256> {
    alloy_primitives::U256::from_str_radix(s.trim(), 10).ok()
}

fn has_source_liabilities_or_haircut(src: &PortfolioSnapshotDto) -> bool {
    src.claim_graph.as_ref().is_some_and(|cg| {
        parse_u256_dec(&cg.total_liabilities_base).is_none_or(|v| !v.is_zero())
            || parse_u256_dec(&cg.capacity_haircut_base).is_none_or(|v| !v.is_zero())
    })
}

struct FilteredTotals {
    held_root_count: usize,
    excluded_look_through_count: usize,
    gross_mark: alloy_primitives::U256,
    gross_realizable: alloy_primitives::U256,
    marks_valued: usize,
    realizable_valued: usize,
    slippage: alloy_primitives::U256,
    exit_fees: alloy_primitives::U256,
    gas_cost: alloy_primitives::U256,
    leak: alloy_primitives::U256,
}

fn accumulate_filtered_totals(positions: &[&PositionNodeDto]) -> FilteredTotals {
    let mut acc = FilteredTotals {
        held_root_count: 0,
        excluded_look_through_count: 0,
        gross_mark: alloy_primitives::U256::ZERO,
        gross_realizable: alloy_primitives::U256::ZERO,
        marks_valued: 0,
        realizable_valued: 0,
        slippage: alloy_primitives::U256::ZERO,
        exit_fees: alloy_primitives::U256::ZERO,
        gas_cost: alloy_primitives::U256::ZERO,
        leak: alloy_primitives::U256::ZERO,
    };
    for &pos in positions {
        if pos.is_look_through_only {
            acc.excluded_look_through_count = acc.excluded_look_through_count.saturating_add(1);
            continue;
        }
        acc.held_root_count = acc.held_root_count.saturating_add(1);
        let dv = &pos.dual_valuation;
        if let Some(m) = dv.onchain_mark_base.as_deref().and_then(parse_u256_dec) {
            acc.gross_mark = acc.gross_mark.saturating_add(m);
            acc.marks_valued = acc.marks_valued.saturating_add(1);
        }
        if let Some(r) = dv.swap_realizable_base.as_deref().and_then(parse_u256_dec) {
            acc.gross_realizable = acc.gross_realizable.saturating_add(r);
            acc.realizable_valued = acc.realizable_valued.saturating_add(1);
        }
        let fb = &dv.friction_breakdown;
        acc.slippage = acc
            .slippage
            .saturating_add(parse_u256_dec(&fb.slippage_base).unwrap_or_default());
        acc.exit_fees = acc
            .exit_fees
            .saturating_add(parse_u256_dec(&fb.protocol_exit_fees_base).unwrap_or_default());
        acc.gas_cost = acc
            .gas_cost
            .saturating_add(parse_u256_dec(&fb.gas_cost_base).unwrap_or_default());
        acc.leak = acc
            .leak
            .saturating_add(parse_u256_dec(&fb.unexplained_leak_base).unwrap_or_default());
    }
    acc
}

fn build_filtered_dual_valuation(
    base_currency: &str,
    acc: &FilteredTotals,
    scoped_liabilities: Option<alloy_primitives::U256>,
) -> crate::dto::DualValuationDto {
    let friction_breakdown = crate::dto::FrictionBreakdownDto {
        slippage_base: format!("{}", acc.slippage),
        protocol_exit_fees_base: format!("{}", acc.exit_fees),
        gas_cost_base: format!("{}", acc.gas_cost),
        unexplained_leak_base: format!("{}", acc.leak),
    };

    // Fail closed when portfolio liabilities exist but cannot be attributed to this filtered
    // subset (no backing `ClaimGraph` attached): NEVER report gross assets as net equity.
    let Some(deducted_liabilities) = scoped_liabilities else {
        return crate::dto::DualValuationDto {
            base_currency: String::from(base_currency),
            mark_outcome: String::from(if acc.held_root_count == 0 {
                "unpriced"
            } else {
                "incomplete"
            }),
            unwind_outcome: String::from(if acc.held_root_count == 0 {
                "unpriced"
            } else {
                "incomplete"
            }),
            onchain_mark_base: None,
            swap_realizable_base: None,
            joint_realizable_base: None,
            inefficiency_gap_base: None,
            inefficiency_gap_bps: None,
            friction_breakdown,
            status: String::from("incomplete"),
            completeness: String::from(if acc.held_root_count == 0 {
                "unavailable"
            } else {
                "partial"
            }),
        };
    };

    let any_mark = acc.marks_valued > 0;
    let any_realizable = acc.realizable_valued > 0;
    let all_marks_known = acc.marks_valued == acc.held_root_count;
    let all_realizable_known = acc.realizable_valued == acc.held_root_count;

    let net_mark = acc.gross_mark.saturating_sub(deducted_liabilities);
    let net_realizable = acc.gross_realizable.saturating_sub(deducted_liabilities);
    let mark_insolvent = !deducted_liabilities.is_zero()
        && all_marks_known
        && deducted_liabilities >= acc.gross_mark;
    let realizable_insolvent = !deducted_liabilities.is_zero()
        && all_realizable_known
        && deducted_liabilities >= acc.gross_realizable;
    let is_insolvent = mark_insolvent || realizable_insolvent;

    let complete = acc.held_root_count > 0 && all_marks_known && all_realizable_known;
    let (gap, gap_bps) = if complete {
        if mark_insolvent {
            (
                Some(acc.gross_mark.saturating_sub(acc.gross_realizable)),
                Some(10_000u32),
            )
        } else {
            let g = net_mark.saturating_sub(net_realizable);
            let bps = if net_mark.is_zero() {
                Some(0u32)
            } else {
                g.checked_mul(alloy_primitives::U256::from(10_000u64))
                    .and_then(|num| num.checked_div(net_mark))
                    .and_then(|q| u32::try_from(q).ok())
            };
            (Some(g), bps)
        }
    } else {
        (None, None)
    };
    let outcome = |all_known: bool| -> &'static str {
        if acc.held_root_count == 0 {
            "unpriced"
        } else if all_known {
            "valued"
        } else {
            "incomplete"
        }
    };
    crate::dto::DualValuationDto {
        base_currency: String::from(base_currency),
        mark_outcome: String::from(outcome(all_marks_known)),
        unwind_outcome: String::from(outcome(all_realizable_known)),
        onchain_mark_base: any_mark.then(|| format!("{net_mark}")),
        swap_realizable_base: any_realizable.then(|| format!("{net_realizable}")),
        // FC-09 (M17): NEVER sum independently quoted position realizable values into
        // `joint_realizable_base` without a dedicated portfolio-wide joint unwind quote.
        joint_realizable_base: None,
        inefficiency_gap_base: gap.map(|g| format!("{g}")),
        inefficiency_gap_bps: gap_bps,
        friction_breakdown,
        status: String::from(if is_insolvent {
            "critical_anomaly_or_trap"
        } else if complete {
            "nominal"
        } else {
            "incomplete"
        }),
        completeness: String::from(if acc.held_root_count == 0 || complete {
            "complete"
        } else {
            "partial"
        }),
    }
}

fn rebuild_filtered_valuation_and_claim_graph(
    src: &PortfolioSnapshotDto,
    accounting_graph: &PortfolioClaimGraph,
    chain_filter: Option<hpm_domain::Chain>,
    protocol_filter: Option<&str>,
    positions: &[&PositionNodeDto],
    filtered_block_refs_len: usize,
) -> (Option<DualValuationDto>, Option<ClaimGraphSummaryDto>) {
    let acc = accumulate_filtered_totals(positions);
    match accounting_graph {
        PortfolioClaimGraph::Validated(graph) => {
            return graph
                .compute_scoped_nav_totals(chain_filter, protocol_filter)
                .map_or_else(
                    |_| {
                        (
                            Some(build_filtered_dual_valuation(
                                src.base_currency.as_str(),
                                &acc,
                                None,
                            )),
                            None,
                        )
                    },
                    |nav| {
                        let scoped_cg = ClaimGraphSummaryDto::from_accounting_totals(
                            graph.graph().base_currency(),
                            &nav,
                        );
                        let full_unchanged = positions.len() == src.positions.len()
                            && filtered_block_refs_len == src.block_refs.len()
                            && src
                                .claim_graph
                                .as_ref()
                                .is_some_and(|orig| orig == &scoped_cg);
                        let dv = if full_unchanged {
                            None
                        } else {
                            Some(build_filtered_dual_valuation(
                                src.base_currency.as_str(),
                                &acc,
                                Some(nav.deducted_liabilities_base),
                            ))
                        };
                        (dv, Some(scoped_cg))
                    },
                );
        }
        PortfolioClaimGraph::Invalid => {
            return (
                Some(build_filtered_dual_valuation(
                    src.base_currency.as_str(),
                    &acc,
                    None,
                )),
                None,
            );
        }
        PortfolioClaimGraph::Absent => {}
    }

    if has_source_liabilities_or_haircut(src) {
        return (
            Some(build_filtered_dual_valuation(
                src.base_currency.as_str(),
                &acc,
                None,
            )),
            None,
        );
    }

    let dv = build_filtered_dual_valuation(
        src.base_currency.as_str(),
        &acc,
        Some(alloy_primitives::U256::ZERO),
    );
    let cg = src.claim_graph.as_ref().map(|_| ClaimGraphSummaryDto {
        base_currency: String::from(src.base_currency.as_str()),
        held_root_count: acc.held_root_count,
        excluded_look_through_count: acc.excluded_look_through_count,
        gross_mark_base: format!("{}", acc.gross_mark),
        gross_realizable_base: format!("{}", acc.gross_realizable),
        total_liabilities_base: String::from("0"),
        net_mark_base: format!("{}", acc.gross_mark),
        net_realizable_base: format!("{}", acc.gross_realizable),
        capacity_haircut_base: String::from("0"),
    });
    (Some(dv), cg)
}

fn json_bytes_response(body: Bytes) -> Response {
    let mut resp = (StatusCode::OK, body).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    resp
}

static UNCONFIGURED_SAGAS_LIST_JSON: LazyLock<Bytes> = LazyLock::new(|| {
    let resp = SagaListResponse {
        schema_version: String::from(SCHEMA_VERSION),
        store_configured: false,
        sagas: Vec::new(),
    };
    serde_json::to_vec(&resp).map_or_else(
        |_| {
            Bytes::from_static(br#"{"schema_version":"1.0.0","store_configured":false,"sagas":[]}"#)
        },
        Bytes::from,
    )
});

/// Live `ADR-025` declarative `.hcl` protocol & provider module registry (`GET /v1/protocols`).
///
/// Exposes all SHA-256 `.hcl` modules (archetypes, v1 protocol bindings, root catalog, and
/// schema-v2 providers), 58+ declared protocols, 130+ verified contract bindings, copyable
/// `module "..."` import snippets, and the acyclic `depends_on` DAG.
#[utoipa::path(
    get,
    path = "/v1/protocols",
    tag = "protocols",
    responses(
        (status = 200, description = "Verified ADR-025 protocol module catalog", body = ProtocolCatalogResponse)
    )
)]
pub async fn get_protocols(State(state): State<ApiState>) -> Response {
    json_bytes_response(state.protocol_catalog_json_bytes())
}

/// List cross-chain sagas persisted in [`hpm_bridge::CrossChainSagaStore`] (`GET /v1/sagas`).
///
/// # Errors
///
/// Returns [`ApiError::Internal`] if the durable `redb` saga store cannot be read.
#[utoipa::path(
    get,
    path = "/v1/sagas",
    tag = "sagas",
    responses(
        (status = 200, description = "Active cross-chain sagas", body = SagaListResponse),
        (status = 500, description = "Saga store read failure", body = ProblemDetailsDto)
    )
)]
pub async fn list_sagas(
    State(state): State<ApiState>,
    ext: Option<Extension<TraceContext>>,
) -> Result<Response, ApiError> {
    let trace_id = extract_trace_id(ext.as_ref());
    let Some(store) = state.runtime().saga_store() else {
        return Ok(json_bytes_response(Bytes::clone(
            &UNCONFIGURED_SAGAS_LIST_JSON,
        )));
    };
    let body = list_active_sagas_single_flight(&state, store, |store| {
        let records = store
            .list_active_sagas()
            .map_err(|err| format!("failed listing active sagas: {err}"))?;
        let sagas = records.iter().map(SagaRecordDto::from_bridge).collect();
        let response = SagaListResponse {
            schema_version: String::from(SCHEMA_VERSION),
            store_configured: true,
            sagas,
        };
        serde_json::to_vec(&response)
            .map(Bytes::from)
            .map_err(|err| format!("failed serializing active sagas: {err}"))
    })
    .await
    .map_err(|detail| ApiError::Internal {
        diag_code: DiagCode::E8001,
        detail,
        instance: String::from("/v1/sagas"),
        trace_id,
    })?;

    Ok(json_bytes_response(body))
}

async fn list_active_sagas_single_flight<F>(
    state: &ApiState,
    store: &CrossChainSagaStore,
    list_fn: F,
) -> Result<Bytes, String>
where
    F: FnOnce(&CrossChainSagaStore) -> Result<Bytes, String> + Send + 'static,
{
    let epoch = store.write_epoch();
    if let Some(cached) = state.cached_sagas_list(epoch) {
        return Ok(cached);
    }

    let flight = state.lock_sagas_list_flight().await;
    let recheck_epoch = store.write_epoch();
    if let Some(cached) = state.cached_sagas_list(recheck_epoch) {
        return Ok(cached);
    }

    let worker_state = state.share();
    // Move `flight` INTO the blocking worker so cancelling/timing out the outer HTTP handler
    // future keeps the single-flight guard held until the scan finishes and populates the cache!
    tokio::task::spawn_blocking(move || -> Result<Bytes, String> {
        let Some(store) = worker_state.runtime().saga_store() else {
            drop(flight);
            return Ok(Bytes::clone(&UNCONFIGURED_SAGAS_LIST_JSON));
        };
        let pre_epoch = store.write_epoch();
        let encoded = list_fn(store)?;
        let post_epoch = store.write_epoch();
        if pre_epoch == post_epoch {
            worker_state.store_sagas_list(pre_epoch, Bytes::clone(&encoded));
        }
        drop(flight);
        Ok(encoded)
    })
    .await
    .map_err(|err| format!("saga list worker failed: {err}"))?
}

/// Inspect a single durable cross-chain saga by 32-byte hex `saga_id` (`GET /v1/sagas/{saga_id}`).
///
/// # Errors
///
/// Returns [`ApiError::BadRequest`] on invalid hex, [`ApiError::ServiceUnavailable`] when no saga
/// store is attached, [`ApiError::NotFound`] when absent, or [`ApiError::Internal`] on store I/O errors.
#[utoipa::path(
    get,
    path = "/v1/sagas/{saga_id}",
    tag = "sagas",
    params(
        ("saga_id" = String, Path, description = "0x-prefixed 32-byte saga identifier")
    ),
    responses(
        (status = 200, description = "Cross-chain saga state", body = SagaRecordDto),
        (status = 400, description = "Malformed saga_id", body = ProblemDetailsDto),
        (status = 404, description = "Saga not found", body = ProblemDetailsDto),
        (status = 503, description = "Saga store not configured", body = ProblemDetailsDto)
    )
)]
pub async fn get_saga_by_id(
    State(state): State<ApiState>,
    ext: Option<Extension<TraceContext>>,
    Path(raw_saga_id): Path<String>,
) -> Result<Json<SagaRecordDto>, ApiError> {
    let trace_id = extract_trace_id(ext.as_ref());
    let instance = format!("/v1/sagas/{raw_saga_id}");
    let saga_id = parse_b256_hex(raw_saga_id.as_str(), "saga_id", &instance, &trace_id)?;
    let Some(store) = state.runtime().saga_store() else {
        return Err(ApiError::ServiceUnavailable {
            diag_code: DiagCode::E6002,
            title: "CrossChainSagaStore Not Configured",
            detail: String::from(
                "no durable CrossChainSagaStore is attached to this hpm-api instance",
            ),
            instance,
            trace_id,
        });
    };
    let loaded = load_saga_detail(&state, store, saga_id, CrossChainSagaStore::load_saga)
        .await
        .map_err(|detail| ApiError::Internal {
            diag_code: DiagCode::E8001,
            detail,
            instance: String::from(instance.as_str()),
            trace_id: String::from(trace_id.as_str()),
        })?;
    let dto = loaded.ok_or_else(|| ApiError::NotFound {
        detail: format!("cross-chain saga {saga_id:#x} not found"),
        instance,
        trace_id,
    })?;
    Ok(Json(dto))
}

async fn load_saga_detail<F>(
    state: &ApiState,
    store: &CrossChainSagaStore,
    saga_id: B256,
    load: F,
) -> Result<Option<SagaRecordDto>, String>
where
    F: FnOnce(&CrossChainSagaStore, B256) -> Result<Option<SagaRecord>, BridgeError>
        + Send
        + 'static,
{
    let epoch = store.write_epoch();
    if let Some(dto) = state.cached_saga_detail(epoch, saga_id)
        && store.write_epoch() == epoch
    {
        return Ok(Some(dto));
    }

    let worker_state = state.share();
    tokio::task::spawn_blocking(move || {
        let Some(store) = worker_state.runtime().saga_store() else {
            return Ok(None);
        };
        let Some(record) =
            load(store, saga_id).map_err(|err| format!("failed loading saga: {err}"))?
        else {
            return Ok(None);
        };
        let dto = SagaRecordDto::from_bridge(&record);
        if record.saga_id == saga_id {
            worker_state.remember_saga_detail(epoch, record);
        }
        Ok(Some(dto))
    })
    .await
    .map_err(|err| format!("saga load worker failed: {err}"))?
}

/// 100% general RPC-only historical wallet reconstruction & CSV/JSON reconciliation export
/// (`POST /v1/analyze`).
///
/// Strictly enforces `ADR-010` (zero hardcoded or special-cased held-out wallet addresses) and
/// `ADR-001` (strictly RPC-only via `ErpcClient`).
///
/// # Errors
///
/// Returns [`ApiError::BadRequest`] on invalid wallet/chain/window parameters,
/// [`ApiError::ServiceUnavailable`] when `erpc` or `IndexerStore` is unconfigured/unreachable, or
/// [`ApiError::Unprocessable`] if zero historical checkpoints were reconstructed.
#[utoipa::path(
    post,
    path = "/v1/analyze",
    tag = "analytics",
    request_body = AnalyzeRequest,
    responses(
        (status = 200, description = "Historical wallet analytics + CSV/JSON reconciliation export", body = AnalyzeResponse),
        (status = 400, description = "Invalid wallet address, chain, or time window", body = ProblemDetailsDto),
        (status = 422, description = "Historical reconstruction produced no checkpoints", body = ProblemDetailsDto),
        (status = 503, description = "eRPC or IndexerStore unavailable, or no result within the N seconds of the header `Prefer: wait=N`. The analysis can then keep running as after a 504.", body = ProblemDetailsDto),
        (status = 504, description = "Request exceeded configured request_timeout_secs, for example because the RPC node did not answer in time, or its analysis ran for 1 hour. After a request timeout the analysis can keep running: repeat the identical request with the same X-HPM-Session token to wait for it again, or to get its result within 2 minutes after it finished. It stops once no request has waited for it for 2 minutes. Requests without a token, or beyond the limit on parallel analyses, start over.", body = ProblemDetailsDto, content_type = "application/problem+json")
    )
)]
pub async fn post_analyze(
    State(state): State<ApiState>,
    ext: Option<Extension<TraceContext>>,
    session_ext: Option<Extension<AuthenticatedSession>>,
    Json(req): Json<AnalyzeRequest>,
) -> Result<Response, ApiError> {
    let trace_id = extract_trace_id(ext.as_ref());
    let (session_key, can_share) = session_ext.map_or_else(
        || (String::from("unscoped"), false),
        |Extension(session)| {
            let can_share = session.identifies_caller();
            (session.session_key, can_share)
        },
    );
    let internal = |detail: &str| ApiError::Internal {
        diag_code: DiagCode::E8001,
        detail: String::from(detail),
        instance: String::from("/v1/analyze"),
        trace_id: String::from(trace_id.as_str()),
    };
    let key = AnalyzeJobKey::new(session_key.as_str(), &req)
        .ok_or_else(|| internal("failed encoding analyze request"))?;

    let req = Arc::new(req);
    let worker_state = state.share();
    let worker_req = Arc::clone(&req);
    let worker_trace_id = String::from(trace_id.as_str());
    let work =
        async move { run_analyze(worker_state, worker_trace_id, session_key, &worker_req).await };
    let outcome = if can_share {
        // The job is separate from this request: a timeout or disconnect here only stops the
        // waiting, and an identical retry picks the job or its result up again.
        let still_ends_at = |end| analysis_still_ends_at(&state, &req, end, &trace_id);
        state.analyze_jobs().run(key, work, still_ends_at).await
    } else {
        // Callers without credentials cannot be told apart, so they never share a job.
        Some(Box::pin(work).await)
    };
    match outcome {
        Some(AnalyzeOutcome::Body(body, _)) => Ok(json_bytes_response(body)),
        Some(AnalyzeOutcome::Problem(status, problem)) => {
            let mut problem = Arc::unwrap_or_clone(problem);
            problem.trace_id = trace_id;
            Ok(problem_response(status, problem))
        }
        None => Err(internal(
            "the analysis was stopped before it finished; repeat the request",
        )),
    }
}

/// Whether a new analysis for `req` would still end at `end`. Fails like a new analysis would if
/// the node cannot be reached.
async fn analysis_still_ends_at(
    state: &ApiState,
    req: &AnalyzeRequest,
    end: EndBlock,
    trace_id: &str,
) -> Result<bool, ApiError> {
    let instance = "/v1/analyze";
    let Some(chain) = parse_chain_param(req.chain.as_str()) else {
        return Ok(false);
    };
    let erpc = if let Some(custom_rpc) = req.rpc_url.as_deref() {
        loopback_erpc_client(state, custom_rpc, chain, instance, trace_id)?
    } else if let Some(erpc) = state.runtime().erpc() {
        erpc
    } else {
        return Ok(false);
    };
    state.metrics().record_erpc_request();
    window_still_ends_at(&erpc, chain, req, end)
        .await
        .map_err(|err| ApiError::ServiceUnavailable {
            diag_code: DiagCode::E6002,
            title: "Failed Confirming Finished Analysis Against Chain",
            detail: describe_rpc_error(&err, trace_id),
            instance: String::from(instance),
            trace_id: String::from(trace_id),
        })
}

/// Checks the block after `end`, which has to follow `end` and lie past the window. That vouches
/// for every block of the window. If there is none, `end` itself has to be the chain head.
async fn window_still_ends_at(
    erpc: &ErpcClient,
    chain: hpm_domain::Chain,
    req: &AnalyzeRequest,
    end: EndBlock,
) -> Result<bool, RpcError> {
    // These reads skip the gateway's cache, which can hold a replaced block for some seconds.
    let read = async |block| match erpc.fetch_snapshot_header_uncached(chain, block).await {
        Ok(header) => Ok(Some(header)),
        Err(RpcError::BlockNotFound { .. }) => Ok(None),
        Err(err) => Err(err),
    };
    // A new run is refused while its block bound does not exist. Read the bound first: whichever
    // branch it is on, the read after it decides about the window.
    let later_bound = req.search_high_block.filter(|&bound| bound > end.number);
    if let Some(bound) = later_bound
        && read(BlockNumberOrTag::Number(bound)).await?.is_none()
    {
        return Ok(false);
    }
    let Some(next_number) = end.number.checked_add(1) else {
        return Ok(false);
    };
    if let Some(next) = read(BlockNumberOrTag::Number(next_number)).await? {
        // Blocks can share a timestamp, so the window can also end at the requested block bound.
        return Ok(next.parent_hash == end.hash
            && (next.timestamp > req.to_unix_secs || req.search_high_block == Some(end.number)));
    }
    // A block mined since the last read is the head now, so this does not miss it.
    let head = read(BlockNumberOrTag::Latest).await?;
    Ok(later_bound.is_none()
        && head.is_some_and(|head| {
            head.block_number == end.number
                && head.block_hash == end.hash
                && head.timestamp >= req.to_unix_secs
        }))
}

// The domain series already has the public row representation. Move the rows into the
// response to avoid copying each field into a second allocation. The export
// still needs its own header because the API uses an EIP-55 address.
#[derive(Serialize)]
struct AnalyzeExportWire {
    schema_version: String,
    address: String,
    base_currency: String,
    cost_basis_method: CostBasisMethod,
    from_unix_secs: u64,
    to_unix_secs: u64,
    summary: hpm_domain::HistoricalPerformanceSummary,
    series: Vec<hpm_domain::HistoricalCheckpointRow>,
}

impl From<hpm_domain::HistoricalAnalyticsExport> for AnalyzeExportWire {
    fn from(export: hpm_domain::HistoricalAnalyticsExport) -> Self {
        Self {
            schema_version: export.schema_version,
            address: export.address.to_checksum(None),
            base_currency: export.base_currency.to_string(),
            cost_basis_method: export.cost_basis_method,
            from_unix_secs: export.from_unix_secs,
            to_unix_secs: export.to_unix_secs,
            summary: export.summary,
            series: export.series,
        }
    }
}

#[derive(Serialize)]
struct AnalyzeResponseWire {
    schema_version: &'static str,
    address: String,
    chain: &'static str,
    discovered_positions_count: usize,
    discovered_interactions_count: usize,
    export: AnalyzeExportWire,
    lots: Vec<TaxLotDto>,
    lot_accounting_warnings: Vec<String>,
    reconciliation_csv: String,
    reconciliation_json: String,
}

async fn run_analyze(
    state: ApiState,
    trace_id: String,
    session_key: String,
    req: &AnalyzeRequest,
) -> AnalyzeOutcome {
    let analysis =
        build_analyze_response(&state, String::from(trace_id.as_str()), session_key, req);
    let encoded = wait_out_outages(DEFAULT_READ_RETRY_WINDOW, Box::pin(analysis))
        .await
        .and_then(|(response, end)| {
            let encoded = serde_json::to_vec(&response).map_err(|err| ApiError::Internal {
                diag_code: DiagCode::E8001,
                detail: format!("failed serializing analyze response: {err}"),
                instance: String::from("/v1/analyze"),
                trace_id,
            })?;
            Ok((encoded, end))
        });
    match encoded {
        Ok((mut body, end)) => {
            // The body may be retained, so hold no more than its length.
            body.shrink_to_fit();
            AnalyzeOutcome::Body(Bytes::from(body), end)
        }
        Err(err) => AnalyzeOutcome::from(err),
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "orchestrates request validation, optional loopback RPC binding, runtime analyze_wallet_history, SSE progress, and CSV/JSON response mapping"
)]
async fn build_analyze_response(
    state: &ApiState,
    trace_id: String,
    session_key: String,
    req: &AnalyzeRequest,
) -> Result<(AnalyzeResponseWire, EndBlock), ApiError> {
    let started = Instant::now();
    let instance = String::from("/v1/analyze");

    let owner = parse_evm_address(req.address.as_str(), "address", &instance, &trace_id)?;
    if owner.is_zero() {
        return Err(ApiError::BadRequest {
            diag_code: DiagCode::E3013,
            title: "Zero Wallet Address Rejected",
            detail: String::from("wallet `address` must be non-zero"),
            instance,
            trace_id,
        });
    }

    let Some(chain) = parse_chain_param(req.chain.as_str()) else {
        return Err(ApiError::BadRequest {
            diag_code: DiagCode::E1003,
            title: "Unsupported Chain",
            detail: format!("unrecognized chain `{}`", req.chain),
            instance,
            trace_id,
        });
    };

    if req.from_unix_secs > req.to_unix_secs {
        return Err(ApiError::BadRequest {
            diag_code: DiagCode::E1003,
            title: "Invalid Time Window",
            detail: String::from("`from_unix_secs` must be <= `to_unix_secs`"),
            instance,
            trace_id,
        });
    }

    let cadence = parse_cadence(req.interval.as_deref(), &instance, &trace_id)?;
    let cost_basis_method =
        parse_cost_basis(req.cost_basis_method.as_deref(), &instance, &trace_id)?;
    if cost_basis_method == CostBasisMethod::SpecificId {
        return Err(ApiError::BadRequest {
            diag_code: DiagCode::E1003,
            title: "SpecificId Lot Selection Required",
            detail: String::from(
                "cost_basis_method `specific_id` requires explicit per-disposal lot IDs which are not recoverable from RPC-only history; select `fifo` or `weighted_average`",
            ),
            instance,
            trace_id,
        });
    }
    // M8: When `base_currency` is omitted, select the chain-correct canonical USDC denomination
    // for the requested chain (NEVER defaulting Mainnet requests to Base USDC!).
    let base_currency = if let Some(raw_denom) = req
        .base_currency
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        parse_base_currency(raw_denom, chain, &instance, &trace_id)?
    } else {
        canonical_usdc_for_chain(chain)
    };
    let base_decimals = infer_base_currency_decimals(chain, base_currency, &instance, &trace_id)?;

    // Enforce O(1) time-span, cadence, checkpoint-count, and block-span ceilings BEFORE any
    // schedule allocation or RPC call (`Blocker 2`).
    let (precheck_low, precheck_high) = match (req.search_low_block, req.search_high_block) {
        (Some(lo), Some(hi)) => (lo, hi),
        (Some(_), None) | (None, Some(_)) => {
            return Err(ApiError::BadRequest {
                diag_code: DiagCode::E1003,
                title: "Incomplete Block Search Bounds",
                detail: String::from(
                    "provide both `search_low_block` and `search_high_block`, or omit both for automatic archive date-to-block bracketing",
                ),
                instance,
                trace_id,
            });
        }
        (None, None) => (0, 0),
    };
    let estimated_checkpoints = validate_history_bounds(
        req.from_unix_secs,
        req.to_unix_secs,
        &cadence,
        precheck_low,
        precheck_high,
    )
    .map_err(|err| ApiError::BadRequest {
        diag_code: DiagCode::E1003,
        title: "Historical Window Bounds Exceeded",
        detail: format!("{err}"),
        instance: String::from(instance.as_str()),
        trace_id: String::from(trace_id.as_str()),
    })?;

    let _ = state.publish_session_event(
        session_key.as_str(),
        "history.backfill_progress",
        None,
        None,
        serde_json::json!({
            "address": owner.to_checksum(None),
            "chain": chain.slug(),
            "completed_checkpoints": 0,
            "total_checkpoints": estimated_checkpoints,
            "status": "started"
        }),
    );

    let (bundle, end_header) = if let Some(custom_rpc) = req.rpc_url.as_deref() {
        run_analyze_with_loopback_rpc(
            state,
            custom_rpc,
            chain,
            owner,
            base_currency,
            base_decimals,
            req,
            cadence,
            cost_basis_method,
            &instance,
            &trace_id,
        )
        .await?
    } else {
        let Some(erpc) = state.runtime().erpc() else {
            return Err(ApiError::ServiceUnavailable {
                diag_code: DiagCode::E6002,
                title: "Upstream eRPC Unavailable",
                detail: String::from(
                    "runtime subsystem `erpc` is not configured on this hpm-api instance",
                ),
                instance,
                trace_id,
            });
        };
        let Some(store) = state.runtime().indexer_store() else {
            return Err(ApiError::ServiceUnavailable {
                diag_code: DiagCode::E6002,
                title: "Upstream IndexerStore Unavailable",
                detail: String::from(
                    "runtime subsystem `indexer_store` is not configured on this hpm-api instance",
                ),
                instance,
                trace_id,
            });
        };
        state.metrics().record_erpc_request();
        let window = resolve_exact_analyze_window(
            erpc.as_ref(),
            store,
            chain,
            req.from_unix_secs,
            req.to_unix_secs,
            &cadence,
            req.search_low_block,
            req.search_high_block,
            &instance,
            &trace_id,
        )
        .await?;
        let runtime_req = build_analyze_runtime_request(
            chain,
            owner,
            base_currency,
            base_decimals,
            req.from_unix_secs,
            req.to_unix_secs,
            cadence,
            &window,
            cost_basis_method,
            req.max_stale_blocks,
        );
        let bundle = state
            .runtime()
            .analyze_wallet_history(&runtime_req)
            .await
            .map_err(|e| {
                map_runtime_error(
                    e,
                    String::from(instance.as_str()),
                    String::from(trace_id.as_str()),
                )
            })?;
        (bundle, window.end_header)
    };

    let elapsed_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
    state.metrics().record_history_analyze(elapsed_us);

    let export_dto = AnalyzeExportWire::from(bundle.export);
    // One row per open lot. The ledger keeps each acquisition as its own lot under every
    // cost-basis method, so a weighted-average position lists one row per acquisition, each with
    // its own acquisition date and original quantity; the rows sum to the position's pooled
    // basis. Each weighted-average relief resets every lot left in the position to its quantity
    // share of the pool, and a lot acquired or transferred in since then keeps the basis it
    // arrived with. A weighted-average disposal used to collapse the position into a single
    // pooled `weighted_avg_pool` row.
    //
    // Rows of one position and asset acquired at the same time are listed in the order the replay
    // booked them, block then log index; they used to be listed by ledger lot id, so their row
    // ids (`lot_id`, the row index) can swap.
    let lots: Vec<TaxLotDto> = bundle
        .lot_ledger
        .open_lots()
        .into_iter()
        .enumerate()
        .map(|(idx, lot)| TaxLotDto {
            lot_id: u64::try_from(idx.saturating_add(1)).unwrap_or(u64::MAX),
            asset: format!("{}", lot.asset),
            acquired_unix_secs: lot.acquired_unix_secs,
            original_quantity_raw: format!("{}", lot.original_quantity),
            remaining_quantity_raw: format!("{}", lot.remaining_quantity),
            cost_basis_base_raw: format!("{}", lot.remaining_cost_base),
        })
        .collect();

    let _ = state.publish_session_event(
        session_key.as_str(),
        "history.backfill_progress",
        None,
        None,
        serde_json::json!({
            "address": owner.to_checksum(None),
            "chain": chain.slug(),
            "completed_checkpoints": export_dto.series.len(),
            "total_checkpoints": export_dto.series.len(),
            "status": "completed"
        }),
    );

    let response = AnalyzeResponseWire {
        schema_version: SCHEMA_VERSION,
        address: owner.to_checksum(None),
        chain: chain.slug(),
        discovered_positions_count: bundle.discovery.positions.len(),
        discovered_interactions_count: bundle.discovery.interactions.len(),
        export: export_dto,
        lots,
        lot_accounting_warnings: bundle.lot_accounting_warnings,
        reconciliation_csv: bundle.csv,
        reconciliation_json: bundle.json,
    };
    let end = EndBlock {
        number: end_header.block_number,
        hash: end_header.block_hash,
    };
    Ok((response, end))
}

pub(crate) fn is_strictly_loopback_url(url: &Url) -> bool {
    if !matches!(url.scheme(), "http" | "https") {
        return false;
    }
    if !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    match url.host() {
        Some(url::Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

/// Resolves canonical token decimals across Ethereum Mainnet, Base, Optimism, and Arbitrum One,
/// returning `None` for unrecognized arbitrary ERC-20 addresses so callers fail closed instead of
/// mis-scaling unknown tokens (`#588` P1).
pub(crate) fn canonical_token_decimals(chain: hpm_domain::Chain, asset: AssetId) -> Option<u8> {
    const OP_CANONICAL_DECIMALS: &[(alloy_primitives::Address, u8)] = &[
        (
            alloy_primitives::address!("0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85"),
            6,
        ),
        (
            alloy_primitives::address!("0x7F5c764cBc14f9669B88837ca1490cCa17c31607"),
            6,
        ),
        (
            alloy_primitives::address!("0x94b008aA00579c1307B0EF2c499aD98a8ce58e58"),
            6,
        ),
        (
            alloy_primitives::address!("0x4200000000000000000000000000000000000006"),
            18,
        ),
        (
            alloy_primitives::address!("0xDA10009cBd5D07dd0CeCc66161FC93D7c9000da1"),
            18,
        ),
        (
            alloy_primitives::address!("0x1F32b1c2345538c0c6f582fCB022739c4A194Ebb"),
            18,
        ),
        (
            alloy_primitives::address!("0x68f180fcCe6836688e9084f035309E29Bf0A2095"),
            8,
        ),
    ];
    const ARB_CANONICAL_DECIMALS: &[(alloy_primitives::Address, u8)] = &[
        (
            alloy_primitives::address!("0xaf88d065e77c8cC2239327C5EDb3A432268e5831"),
            6,
        ),
        (
            alloy_primitives::address!("0xFF970A61A04b1cA14834A43f5dE4533eBDDB5CC8"),
            6,
        ),
        (
            alloy_primitives::address!("0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9"),
            6,
        ),
        (
            alloy_primitives::address!("0x82aF49447D8a07e3bd95BD0d56f35241523fBab1"),
            18,
        ),
        (
            alloy_primitives::address!("0xDA10009cBd5D07dd0CeCc66161FC93D7c9000da1"),
            18,
        ),
        (
            alloy_primitives::address!("0x5979D7b546E38E414F7E9822514be443A4800529"),
            18,
        ),
        (
            alloy_primitives::address!("0x2f2a2543B76A4166549F7aaB2e75Bef0aefC5B0f"),
            8,
        ),
        (
            alloy_primitives::address!("0xcbB7C0000aB88B473b1f5aFd9ef808440eed33Bf"),
            8,
        ),
    ];

    match asset.kind {
        AssetKind::Native => Some(18),
        AssetKind::Erc20(addr) => {
            if let Some(dec) = canonical_oracle_token_specs(chain)
                .into_iter()
                .find_map(|(tok, dec)| (tok == addr).then_some(dec))
            {
                return Some(dec);
            }
            let table: &[(alloy_primitives::Address, u8)] = match chain {
                hpm_domain::Chain::Optimism => OP_CANONICAL_DECIMALS,
                hpm_domain::Chain::ArbitrumOne => ARB_CANONICAL_DECIMALS,
                hpm_domain::Chain::EthereumMainnet | hpm_domain::Chain::Base => &[],
            };
            table
                .iter()
                .find_map(|&(tok, dec)| (tok == addr).then_some(dec))
        }
    }
}

fn infer_base_currency_decimals(
    chain: hpm_domain::Chain,
    base_currency: AssetId,
    instance: &str,
    trace_id: &str,
) -> Result<u8, ApiError> {
    canonical_token_decimals(chain, base_currency).ok_or_else(|| ApiError::BadRequest {
        diag_code: DiagCode::E1003,
        title: "Unknown Base Currency Decimals",
        detail: format!(
            "base_currency `{base_currency}` on `{}` is not a recognized canonical asset with verified decimals",
            chain.slug()
        ),
        instance: String::from(instance),
        trace_id: String::from(trace_id),
    })
}

/// Exact resolved block boundaries for a historical analytics request (`M8`).
struct ResolvedAnalyzeWindow {
    start_block: u64,
    end_block: u64,
    end_header: SnapshotHeader,
    history_search_high_block: u64,
}

fn map_timestamp_resolution_err(
    err: hpm_indexer::IndexerError,
    instance: &str,
    trace_id: &str,
) -> ApiError {
    match err {
        hpm_indexer::IndexerError::InvalidInput(msg) => ApiError::BadRequest {
            diag_code: DiagCode::E1003,
            title: "Invalid Archive Date Window",
            detail: String::from(msg.as_ref()),
            instance: String::from(instance),
            trace_id: String::from(trace_id),
        },
        other => ApiError::Unprocessable {
            diag_code: DiagCode::E6002,
            title: "Archive Block Window Unresolvable",
            detail: describe_indexer_error(&other, trace_id),
            instance: String::from(instance),
            trace_id: String::from(trace_id),
            diagnostics: Vec::new(),
        },
    }
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "fetches chain head and validates BOTH explicit block bounds and timestamp boundaries BEFORE discovery with full RFC 9457 error context"
)]
async fn resolve_exact_analyze_window(
    erpc: &ErpcClient,
    store: &IndexerStore,
    chain: hpm_domain::Chain,
    from_unix_secs: u64,
    to_unix_secs: u64,
    cadence: &CheckpointCadence,
    explicit_low: Option<u64>,
    explicit_high: Option<u64>,
    instance: &str,
    trace_id: &str,
) -> Result<ResolvedAnalyzeWindow, ApiError> {
    // M8: Always fetch chain head FIRST before either explicit-bounds or timestamp-bracketing
    // paths so future timestamps (`to_unix_secs > head.timestamp`) and ahead-of-head explicit
    // block bounds (`explicit_high > head.block_number`) fail closed immediately with HTTP 400
    // `HPM-E1003` rather than falling through to missing-block `422 HPM-E6002`.
    let head = erpc
        .fetch_snapshot_header(chain, BlockNumberOrTag::Latest)
        .await
        .map_err(|err| ApiError::ServiceUnavailable {
            diag_code: DiagCode::E6002,
            title: "Failed Resolving Chain Head For Archive Bracketing",
            detail: describe_rpc_error(&err, trace_id),
            instance: String::from(instance),
            trace_id: String::from(trace_id),
        })?;
    if to_unix_secs > head.timestamp {
        return Err(ApiError::BadRequest {
            diag_code: DiagCode::E1003,
            title: "End Timestamp Ahead of Chain Head",
            detail: format!(
                "requested end timestamp ({to_unix_secs}) exceeds chain head block timestamp ({})",
                head.timestamp
            ),
            instance: String::from(instance),
            trace_id: String::from(trace_id),
        });
    }
    if let Some(hi) = explicit_high
        && hi > head.block_number
    {
        return Err(ApiError::BadRequest {
            diag_code: DiagCode::E1003,
            title: "End Block Ahead of Chain Head",
            detail: format!(
                "requested search_high_block ({hi}) exceeds chain head block number ({})",
                head.block_number
            ),
            instance: String::from(instance),
            trace_id: String::from(trace_id),
        });
    }
    if let Some(lo) = explicit_low
        && lo > head.block_number
    {
        return Err(ApiError::BadRequest {
            diag_code: DiagCode::E1003,
            title: "Start Block Ahead of Chain Head",
            detail: format!(
                "requested search_low_block ({lo}) exceeds chain head block number ({})",
                head.block_number
            ),
            instance: String::from(instance),
            trace_id: String::from(trace_id),
        });
    }

    let (bracket_low, bracket_high) = if let (Some(lo), Some(hi)) = (explicit_low, explicit_high) {
        (lo, hi)
    } else {
        bracket_archive_block_range(erpc, chain, &head, from_unix_secs, to_unix_secs)
            .await
            .map_err(|err| map_timestamp_resolution_err(err, instance, trace_id))?
    };

    let _ = validate_history_bounds(
        from_unix_secs,
        to_unix_secs,
        cadence,
        bracket_low,
        bracket_high,
    )
    .map_err(|err| ApiError::BadRequest {
        diag_code: DiagCode::E1003,
        title: "Derived Block Search Bounds Exceeded",
        detail: format!("{err}"),
        instance: String::from(instance),
        trace_id: String::from(trace_id),
    })?;

    // M8: Resolve BOTH exact timestamp boundaries (`start_block` from `from_unix_secs`,
    // `end_block` from `to_unix_secs`) concurrently BEFORE discovery so discovery scans strictly
    // `start_block..=end_block` instead of `bracket_start..=head`!
    let (start_res, end_res) = if from_unix_secs == to_unix_secs {
        let resolved = resolve_block_by_timestamp_cached(
            erpc,
            store,
            chain,
            from_unix_secs,
            bracket_low,
            bracket_high,
        )
        .await
        .map_err(|err| map_timestamp_resolution_err(err, instance, trace_id))?;
        (resolved, resolved)
    } else {
        tokio::try_join!(
            resolve_block_by_timestamp_cached(
                erpc,
                store,
                chain,
                from_unix_secs,
                bracket_low,
                bracket_high,
            ),
            resolve_block_by_timestamp_cached(
                erpc,
                store,
                chain,
                to_unix_secs,
                bracket_low,
                bracket_high,
            ),
        )
        .map_err(|err| map_timestamp_resolution_err(err, instance, trace_id))?
    };

    let start_block = start_res.header.block_number;
    let end_block = end_res.header.block_number;
    if end_block < start_block {
        return Err(ApiError::Unprocessable {
            diag_code: DiagCode::E6002,
            title: "Non-Monotonic Archive Block Timestamps",
            detail: format!(
                "resolved end_block ({end_block}) precedes start_block ({start_block}) for [{from_unix_secs}, {to_unix_secs}]"
            ),
            instance: String::from(instance),
            trace_id: String::from(trace_id),
            diagnostics: Vec::new(),
        });
    }
    // Allow `history` binary search to observe the proving successor block `end_block + 1`
    // (capped at `bracket_high`) when `end_res.header.timestamp < to_unix_secs < hdr(end+1).ts`.
    let history_search_high_block = end_block.saturating_add(1).min(bracket_high);

    Ok(ResolvedAnalyzeWindow {
        start_block,
        end_block,
        end_header: end_res.header,
        history_search_high_block,
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "constructs strict canonical-block historical analytics request with exact discovery window and zero head-price backfill"
)]
fn build_analyze_runtime_request(
    chain: hpm_domain::Chain,
    owner: alloy_primitives::Address,
    base_currency: AssetId,
    base_decimals: u8,
    from_unix_secs: u64,
    to_unix_secs: u64,
    cadence: CheckpointCadence,
    window: &ResolvedAnalyzeWindow,
    cost_basis_method: CostBasisMethod,
    max_stale_blocks: Option<u64>,
) -> AnalyzeWalletHistoryRequest {
    let token_addrs: Vec<alloy_primitives::Address> = canonical_oracle_token_specs(chain)
        .into_iter()
        .map(|(a, _)| a)
        .collect();
    let mut discovery =
        WalletDiscoveryRequest::new(chain, owner, window.start_block, window.end_block);
    discovery.snapshot_header = Some(window.end_header);
    discovery.initial_log_chunk_size = 5_000;
    discovery.extra_tokens.extend_from_slice(&token_addrs);
    discovery.unanswered_balances = UnansweredBalances::Fail;

    let mut history = WalletHistoryRequest::new(
        chain,
        owner,
        from_unix_secs,
        to_unix_secs,
        cadence,
        window.start_block..=window.history_search_high_block,
        base_currency,
    );
    history.extra_tokens = token_addrs;
    history.pricing =
        HistoricalPricingTable::strict_canonical_aave_oracle(base_currency, base_decimals);
    history.cache_mode = CheckpointCacheMode::UseAndPopulateCache;

    AnalyzeWalletHistoryRequest {
        discovery,
        history,
        cost_basis_method: Some(cost_basis_method),
        max_stale_blocks,
    }
}

/// Returns the RPC client for a per-request `rpc_url`, if the policy allows that URL.
fn loopback_erpc_client(
    state: &ApiState,
    custom_rpc: &str,
    chain: hpm_domain::Chain,
    instance: &str,
    trace_id: &str,
) -> Result<Arc<ErpcClient>, ApiError> {
    if state.config().rpc_override_policy != RpcOverridePolicy::AllowLoopbackOverride {
        return Err(ApiError::BadRequest {
            diag_code: DiagCode::E5005,
            title: "Per-Request RPC Override Disabled",
            detail: String::from(
                "custom `rpc_url` override is disabled by server RpcOverridePolicy",
            ),
            instance: String::from(instance),
            trace_id: String::from(trace_id),
        });
    }
    let parsed_url = Url::parse(custom_rpc.trim()).map_err(|err| ApiError::BadRequest {
        diag_code: DiagCode::E6002,
        title: "Invalid RPC URL",
        detail: format!("failed parsing `rpc_url`: {err}"),
        instance: String::from(instance),
        trace_id: String::from(trace_id),
    })?;
    if !is_strictly_loopback_url(&parsed_url) {
        return Err(ApiError::BadRequest {
            diag_code: DiagCode::E5005,
            title: "Non-Loopback RPC URL Rejected (SSRF Guard)",
            detail: String::from(
                "per-request `rpc_url` overrides are strictly restricted to http(s) loopback hosts (`127.0.0.1`, `::1`, or `localhost`) without embedded credentials",
            ),
            instance: String::from(instance),
            trace_id: String::from(trace_id),
        });
    }
    let mut endpoints = BTreeMap::new();
    let _ = endpoints.insert(chain, parsed_url);
    let erpc_cfg = ErpcConfig::from_endpoints(
        endpoints,
        ErpcEndpointPolicy::LoopbackOrClusterInternal,
        PathValidationMode::AllowLocalForkPath,
    )
    .map_err(|err| ApiError::BadRequest {
        diag_code: DiagCode::E6002,
        title: "RPC URL Rejected by Security Policy",
        detail: format!("loopback RPC policy rejected URL: {err}"),
        instance: String::from(instance),
        trace_id: String::from(trace_id),
    })?;
    state
        .get_or_insert_loopback_erpc_client(erpc_cfg)
        .map_err(|err| ApiError::ServiceUnavailable {
            diag_code: DiagCode::E6002,
            title: "Failed Initializing Loopback RPC Client",
            detail: format!("{err}"),
            instance: String::from(instance),
            trace_id: String::from(trace_id),
        })
}

#[expect(
    clippy::too_many_arguments,
    reason = "runs strict loopback-only RPC historical reconstruction with an ephemeral in-memory IndexerStore"
)]
async fn run_analyze_with_loopback_rpc(
    state: &ApiState,
    custom_rpc: &str,
    chain: hpm_domain::Chain,
    owner: alloy_primitives::Address,
    base_currency: AssetId,
    base_decimals: u8,
    req: &AnalyzeRequest,
    cadence: CheckpointCadence,
    cost_basis_method: CostBasisMethod,
    instance: &str,
    trace_id: &str,
) -> Result<(WalletAnalyticsBundle, SnapshotHeader), ApiError> {
    let erpc = loopback_erpc_client(state, custom_rpc, chain, instance, trace_id)?;

    let store = IndexerStore::open_in_memory().map_err(|err| ApiError::Internal {
        diag_code: DiagCode::E8001,
        detail: format!("failed opening in-memory IndexerStore: {err}"),
        instance: String::from(instance),
        trace_id: String::from(trace_id),
    })?;

    let window = resolve_exact_analyze_window(
        &erpc,
        &store,
        chain,
        req.from_unix_secs,
        req.to_unix_secs,
        &cadence,
        req.search_low_block,
        req.search_high_block,
        instance,
        trace_id,
    )
    .await?;
    let runtime_req = build_analyze_runtime_request(
        chain,
        owner,
        base_currency,
        base_decimals,
        req.from_unix_secs,
        req.to_unix_secs,
        cadence,
        &window,
        cost_basis_method,
        req.max_stale_blocks,
    );

    state.metrics().record_erpc_request();
    let registry = state.runtime().registry();
    let outcome: Result<WalletAnalyticsBundle, hpm_runtime::RuntimeError> = async {
        let mark = erpc.pruning_mark(chain).await;
        let discovery =
            discover_wallet_positions(&erpc, registry, Some(&store), &runtime_req.discovery)
                .await?;
        let history =
            reconstruct_wallet_history(&erpc, registry, &store, &runtime_req.history).await?;
        let pruned = warn_of_pruned_state(&erpc, &runtime_req, mark).await?;
        let max_stale = runtime_req
            .max_stale_blocks
            .unwrap_or_else(|| state.runtime().config().max_stale_blocks);
        let checkpoints = history.to_accounting_checkpoints(max_stale);
        if checkpoints.is_empty() {
            return Err(hpm_runtime::RuntimeError::EmptyHistoryCheckpoints);
        }
        let method = runtime_req
            .cost_basis_method
            .unwrap_or_else(|| state.runtime().config().cost_basis_method);
        let (lot_ledger, mut lot_accounting_warnings) =
            populate_wallet_lot_ledger(&history, method, max_stale)?;
        lot_accounting_warnings.splice(0..0, pruned);
        let export = build_historical_analytics_export(
            runtime_req.history.owner,
            runtime_req.history.base_currency,
            method,
            &checkpoints,
        )?;
        let csv = export_historical_csv(&export);
        let json = export_historical_json(&export)?;
        Ok(WalletAnalyticsBundle {
            discovery,
            history,
            lot_ledger,
            lot_accounting_warnings,
            export,
            csv,
            json,
        })
    }
    .await;

    drop(store);
    let bundle = outcome
        .map_err(|e| map_runtime_error(e, String::from(instance), String::from(trace_id)))?;
    Ok((bundle, window.end_header))
}

fn parse_cadence(
    raw: Option<&str>,
    instance: &str,
    trace_id: &str,
) -> Result<CheckpointCadence, ApiError> {
    let Some(s) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(CheckpointCadence::Daily);
    };
    match s.to_ascii_lowercase().as_str() {
        "1h" | "hourly" => Ok(CheckpointCadence::Hourly),
        "1d" | "daily" => Ok(CheckpointCadence::Daily),
        "1w" | "weekly" => Ok(CheckpointCadence::Weekly),
        other => {
            if let Some(secs_str) = other.strip_prefix("interval:")
                && let Ok(secs) = secs_str.parse::<u64>()
            {
                if secs < MIN_CADENCE_SECS {
                    return Err(ApiError::BadRequest {
                        diag_code: DiagCode::E1003,
                        title: "Historical Cadence Below Minimum",
                        detail: format!(
                            "interval `{s}` ({secs}s) is below MIN_CADENCE_SECS ({MIN_CADENCE_SECS}s)"
                        ),
                        instance: String::from(instance),
                        trace_id: String::from(trace_id),
                    });
                }
                return Ok(CheckpointCadence::CustomIntervalSecs(secs));
            }
            Err(ApiError::BadRequest {
                diag_code: DiagCode::E1003,
                title: "Invalid Historical Cadence",
                detail: format!(
                    "unsupported interval `{s}`; expected `hourly`, `daily`, `weekly`, or `interval:<secs>`"
                ),
                instance: String::from(instance),
                trace_id: String::from(trace_id),
            })
        }
    }
}

fn parse_cost_basis(
    raw: Option<&str>,
    instance: &str,
    trace_id: &str,
) -> Result<CostBasisMethod, ApiError> {
    let Some(s) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(CostBasisMethod::Fifo);
    };
    match s.to_ascii_lowercase().as_str() {
        "fifo" => Ok(CostBasisMethod::Fifo),
        "weighted_average" | "average" | "wac" => Ok(CostBasisMethod::WeightedAverage),
        "specific_id" | "specific" => Ok(CostBasisMethod::SpecificId),
        _ => Err(ApiError::BadRequest {
            diag_code: DiagCode::E1003,
            title: "Invalid Cost-Basis Method",
            detail: format!(
                "unsupported cost_basis_method `{s}`; expected `fifo`, `weighted_average`, or `specific_id`"
            ),
            instance: String::from(instance),
            trace_id: String::from(trace_id),
        }),
    }
}

#[cfg(test)]
mod view_tests {
    use alloy_primitives::Address;

    use super::PortfolioSnapshotView;
    use crate::state::{default_base_usdc, empty_portfolio_snapshot};

    #[test]
    fn portfolio_snapshot_view_serializes_identically_to_dto() {
        let dto = empty_portfolio_snapshot(Address::ZERO, default_base_usdc(), 1_795_876_200_000);
        let block_refs: Vec<_> = dto.block_refs.iter().collect();
        let positions: Vec<_> = dto.positions.iter().collect();
        let view = PortfolioSnapshotView {
            schema_version: dto.schema_version.as_str(),
            owner: dto.owner.as_str(),
            base_currency: dto.base_currency.as_str(),
            block_refs: block_refs.as_slice(),
            observed_unix_ms: dto.observed_unix_ms,
            total_dual_valuation: &dto.total_dual_valuation,
            total_principal_base: &dto.total_principal_base,
            total_accrued_yield_base: &dto.total_accrued_yield_base,
            total_incentives_base: &dto.total_incentives_base,
            total_fees_base: &dto.total_fees_base,
            total_realized_pnl_base: &dto.total_realized_pnl_base,
            total_unrealized_pnl_base: &dto.total_unrealized_pnl_base,
            positions: positions.as_slice(),
            completeness: dto.completeness.as_str(),
            claim_graph: dto.claim_graph.as_ref(),
        };
        assert_eq!(
            serde_json::to_vec(&view).ok(),
            serde_json::to_vec(&dto).ok(),
            "PortfolioSnapshotView must serialize byte-for-byte identically to PortfolioSnapshotDto"
        );
    }

    #[test]
    fn analyze_response_wire_matches_public_dto() {
        use hpm_domain::{
            Chain, CostBasisMethod, HistoricalAnalyticsExport, HistoricalCheckpointRow,
            HistoricalPerformanceSummary, PositionId, ValuationCompleteness,
        };

        use super::{AnalyzeExportWire, AnalyzeResponseWire};
        use crate::dto::{AnalyzeResponse, HistoricalAnalyticsExportDto};

        let owner = Address::repeat_byte(0xab);
        for chain in Chain::ALL {
            for method in [
                CostBasisMethod::Fifo,
                CostBasisMethod::WeightedAverage,
                CostBasisMethod::SpecificId,
            ] {
                let mut export = HistoricalAnalyticsExport {
                    schema_version: hpm_domain::SCHEMA_VERSION.to_owned(),
                    address: owner,
                    base_currency: hpm_domain::AssetId::native(chain),
                    cost_basis_method: method,
                    from_unix_secs: 1,
                    to_unix_secs: 2,
                    summary: HistoricalPerformanceSummary {
                        start_nav_base_raw: None,
                        end_nav_base_raw: Some("15".to_owned()),
                        net_external_cashflow_base_raw: "-2".to_owned(),
                        total_pnl_base_raw: None,
                        cumulative_twr_bps: Some(-9),
                        cumulative_mwr_bps: None,
                        max_drawdown_bps: 8,
                    },
                    series: Vec::new(),
                };
                for completeness in [
                    ValuationCompleteness::Complete,
                    ValuationCompleteness::Partial,
                    ValuationCompleteness::Unavailable,
                ] {
                    let layer = completeness != ValuationCompleteness::Complete;
                    export.series.push(HistoricalCheckpointRow {
                        timestamp_unix_secs: 2,
                        chain,
                        block_number: 7,
                        block_hash: alloy_primitives::B256::repeat_byte(0xaf),
                        position_id: layer
                            .then(|| PositionId::new("test_layer").expect("valid ID")),
                        protocol: layer.then(|| "demo \"layer\"".to_owned()),
                        layer_depth: layer.then_some(1),
                        onchain_mark_base_raw: (!layer).then(|| "15".to_owned()),
                        swap_realizable_base_raw: None,
                        inefficiency_gap_bps: None,
                        external_cashflow_base_raw: "-2".to_owned(),
                        principal_base_raw: "11".to_owned(),
                        native_yield_base_raw: "1".to_owned(),
                        swap_fees_base_raw: "0".to_owned(),
                        incentives_base_raw: "0".to_owned(),
                        protocol_fees_base_raw: "0".to_owned(),
                        gas_fees_base_raw: "0".to_owned(),
                        realized_pnl_base_raw: "3".to_owned(),
                        unrealized_pnl_base_raw: "-7".to_owned(),
                        cumulative_twr_bps: None,
                        cumulative_mwr_bps: Some(18),
                        completeness,
                    });
                }
                let dto = AnalyzeResponse {
                    schema_version: hpm_domain::SCHEMA_VERSION.to_owned(),
                    address: owner.to_checksum(None),
                    chain: chain.slug().to_owned(),
                    discovered_positions_count: 2,
                    discovered_interactions_count: 3,
                    export: HistoricalAnalyticsExportDto::from_domain(&export),
                    lots: Vec::new(),
                    lot_accounting_warnings: vec!["warning\n".to_owned()],
                    reconciliation_csv: "x,y\r\n".to_owned(),
                    reconciliation_json: "{\"x\":7}".to_owned(),
                };
                let expected = serde_json::to_vec(&dto).expect("serialize DTO");
                let wire = AnalyzeResponseWire {
                    schema_version: hpm_domain::SCHEMA_VERSION,
                    address: dto.address,
                    chain: chain.slug(),
                    discovered_positions_count: dto.discovered_positions_count,
                    discovered_interactions_count: dto.discovered_interactions_count,
                    export: AnalyzeExportWire::from(export),
                    lots: dto.lots,
                    lot_accounting_warnings: dto.lot_accounting_warnings,
                    reconciliation_csv: dto.reconciliation_csv,
                    reconciliation_json: dto.reconciliation_json,
                };
                assert_eq!(
                    serde_json::to_vec(&wire).expect("serialize wire"),
                    expected,
                    "API response bytes for {chain:?} and {method:?}"
                );
            }
        }
    }

    fn test_state_with_saga_store() -> (tempfile::TempDir, crate::state::ApiState) {
        use std::path::PathBuf;
        use std::sync::Arc;

        use hpm_bridge::CrossChainSagaStore;
        use hpm_protocols::ProtocolModuleRegistry;
        use hpm_registry::ContractRegistry;
        use hpm_runtime::{HpmRuntime, RuntimeConfig};
        use tempfile::TempDir;

        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|p| p.parent())
            .map_or_else(|| PathBuf::from("."), PathBuf::from);
        let contracts =
            Arc::new(ContractRegistry::load_from_dir(&root.join("contracts")).expect("contracts"));
        let protocols = ProtocolModuleRegistry::load_from_workspace(&root).expect("protocols");
        let tmp = TempDir::new().expect("temp dir");
        let store = Arc::new(
            CrossChainSagaStore::open(tmp.path().join("sagas_sf.redb")).expect("open saga store"),
        );
        let runtime = HpmRuntime::new(
            RuntimeConfig::strict_defaults(default_base_usdc()).expect("runtime config"),
            contracts,
        )
        .with_saga_store(store);
        (
            tmp,
            crate::state::ApiState::new(crate::config::ApiConfig::default(), runtime, protocols),
        )
    }

    fn saga_request(i: u8) -> hpm_bridge::CreateSagaRequest {
        use alloy_primitives::{B256, U256};
        use hpm_bridge::{BridgeProtocol, CreateSagaRequest};
        use hpm_domain::{AsyncExecutionStrategy, BoundaryId, Chain};

        CreateSagaRequest {
            saga_id: B256::repeat_byte(i),
            boundary_id: BoundaryId(u32::from(i)),
            protocol: BridgeProtocol::AcrossV3,
            strategy: AsyncExecutionStrategy::ParallelPreAsync,
            src_chain: Chain::EthereumMainnet,
            dst_chain: Chain::Base,
            sender: Address::repeat_byte(1),
            recipient: Address::repeat_byte(2),
            expected_src_emitter: Address::repeat_byte(3),
            expected_dst_asset: default_base_usdc(),
            expected_dst_emitter: Address::repeat_byte(4),
            expected_source_bridge_id: None,
            amount_in: U256::from(10_000),
            min_amount_out: U256::from(9_900),
            fill_deadline_unix_secs: 1_800_000_000,
            sla_timeout_unix_secs: 1_800_003_600,
            now_unix_secs: 1_795_000_000,
        }
    }

    #[tokio::test]
    async fn saga_details_only_cache_successes_and_evict_the_oldest() {
        use alloy_primitives::B256;
        use axum::extract::{Path, State};
        use hpm_bridge::BridgeError;

        let (_tmp, state) = test_state_with_saga_store();
        let store = state.runtime().saga_store().expect("saga store");
        let inspect =
            |id: B256| super::get_saga_by_id(State(state.share()), None, Path(format!("{id:#x}")));
        for i in 1..=9 {
            store.create_saga(saga_request(i)).expect("create transfer");
        }
        let epoch = store.write_epoch();
        let fail = |_: &hpm_bridge::CrossChainSagaStore, _| {
            Err(BridgeError::Storage(String::from("test read failure")))
        };
        let err = super::load_saga_detail(&state, store, B256::repeat_byte(1), fail)
            .await
            .expect_err("read failed");
        assert!(err.contains("test read failure"));
        for i in 1..=9 {
            let id = B256::repeat_byte(i);
            let row = inspect(id).await.expect("first read").0;
            assert_eq!(row.boundary_id, u32::from(i));
            assert_eq!(
                super::load_saga_detail(&state, store, id, fail)
                    .await
                    .expect("cache hit"),
                Some(row)
            );
        }
        assert!(
            state
                .cached_saga_detail(epoch, B256::repeat_byte(1))
                .is_none()
        );
        for i in 10..=20 {
            assert!(matches!(
                inspect(B256::repeat_byte(i)).await,
                Err(crate::ApiError::NotFound { .. })
            ));
        }
        for i in 2..=9 {
            assert!(
                state
                    .cached_saga_detail(epoch, B256::repeat_byte(i))
                    .is_some()
            );
        }
    }

    #[tokio::test]
    async fn saga_detail_late_read_cannot_replace_a_newer_status() {
        use alloy_primitives::B256;
        use axum::extract::{Path, State};
        use hpm_bridge::SourceBroadcastRecord;
        use hpm_domain::ExecutionId;

        let (_tmp, state) = test_state_with_saga_store();
        let store = state.runtime().saga_store().expect("saga store");
        let created = store.create_saga(saga_request(1)).expect("create transfer");
        let id = created.saga_id;
        let inspect =
            || super::get_saga_by_id(State(state.share()), None, Path(format!("{id:#x}")));
        let original = super::SagaRecordDto::from_bridge(&created);
        let (started, ready) = tokio::sync::oneshot::channel();
        let (release, wait) = std::sync::mpsc::channel();
        let slow = super::load_saga_detail(&state, store, id, move |store, id| {
            let snapshot = store.load_saga(id)?;
            started.send(()).expect("signal read");
            wait.recv_timeout(std::time::Duration::from_secs(10))
                .expect("release read");
            Ok(snapshot)
        });
        let update = async {
            ready.await.expect("old snapshot taken");
            let broadcast = store
                .record_source_broadcasted(
                    id,
                    SourceBroadcastRecord {
                        source_exec_id: ExecutionId(B256::repeat_byte(10)),
                        approval_expires_at_unix_secs: 1_800_000_000,
                        source_nonce_lease_digest: B256::repeat_byte(11),
                        source_tx_hash: B256::repeat_byte(12),
                        now_unix_secs: 1_795_000_001,
                    },
                )
                .expect("broadcast");
            let expected = super::SagaRecordDto::from_bridge(&broadcast);
            for _ in 0..2 {
                assert_eq!(inspect().await.expect("reloaded").0, expected);
            }
            release.send(()).expect("release old read");
            expected
        };
        let (old, newer) = tokio::join!(slow, update);
        assert_eq!(old.expect("old read"), Some(original));
        assert_eq!(
            state.cached_saga_detail(store.write_epoch(), id),
            Some(newer)
        );

        let failed = store
            .record_source_failed(id, "reverted", 1_795_000_002)
            .expect("terminal");
        let expected = super::SagaRecordDto::from_bridge(&failed);
        assert!(expected.is_terminal_or_custody_safe);
        for _ in 0..3 {
            assert_eq!(inspect().await.expect("terminal read").0, expected);
        }
    }

    #[tokio::test]
    async fn list_sagas_single_flight_guard_survives_handler_cancellation_and_populates_cache() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;

        use bytes::Bytes;
        use hpm_bridge::CrossChainSagaStore;

        use super::list_active_sagas_single_flight;

        let (_tmp, state) = test_state_with_saga_store();
        let epoch = state
            .runtime()
            .saga_store()
            .map_or(0, CrossChainSagaStore::write_epoch);

        let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let expected_payload =
            Bytes::from_static(br#"{"schema_version":"1.0.0","store_configured":true,"sagas":[]}"#);
        let expected_worker = Bytes::clone(&expected_payload);

        let first_state = state.share();
        let first_task = tokio::spawn(async move {
            let store = first_state.runtime().saga_store().expect("saga store");
            list_active_sagas_single_flight(&first_state, store, move |_| {
                let _ = started_tx.send(());
                let _ = release_rx.recv();
                Ok(expected_worker)
            })
            .await
        });

        started_rx.await.expect("list_sagas worker 1 started");

        // Cancel & drop the outer handler future (simulating unary_timeout_middleware timeout).
        first_task.abort();
        let _ = first_task.await;

        assert!(
            state.try_lock_sagas_list_flight().is_err(),
            "single-flight guard must remain held inside spawn_blocking after handler cancellation"
        );

        let second_runs = Arc::new(AtomicUsize::new(0));
        let second_runs_worker = Arc::clone(&second_runs);
        let second_state = state.share();
        let second_task = tokio::spawn(async move {
            let store = second_state.runtime().saga_store().expect("saga store");
            list_active_sagas_single_flight(&second_state, store, move |_| {
                let _ = second_runs_worker.fetch_add(1, Ordering::SeqCst);
                Ok(Bytes::from_static(b"unexpected"))
            })
            .await
        });

        tokio::time::sleep(Duration::from_millis(25)).await;
        assert_eq!(
            second_runs.load(Ordering::SeqCst),
            0,
            "second list_sagas probe must NOT start a concurrent scan while worker 1 is running"
        );
        assert!(
            !second_task.is_finished(),
            "second list_sagas probe must remain serialized behind worker 1's single-flight guard"
        );

        release_tx.send(()).expect("release worker 1");
        let second_res = tokio::time::timeout(Duration::from_secs(5), second_task)
            .await
            .expect("second list_sagas probe must finish after worker 1 completes")
            .expect("second list_sagas join")
            .expect("second list_sagas Ok");
        assert_eq!(
            second_res, expected_payload,
            "second list_sagas probe must receive worker 1's cached payload"
        );
        assert_eq!(
            second_runs.load(Ordering::SeqCst),
            0,
            "second list_sagas probe must hit cache without executing a second scan"
        );
        assert_eq!(
            state.cached_sagas_list(epoch),
            Some(expected_payload),
            "worker 1 must populate sagas_list cache even after outer handler cancellation"
        );
        assert!(
            state.try_lock_sagas_list_flight().is_ok(),
            "single-flight guard must be released once worker 1 completes"
        );
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end mock RPC test proving parallel window resolution parity and from==to short-circuit"
    )]
    async fn resolve_exact_analyze_window_parallel_parity_and_equal_short_circuit()
    -> Result<(), String> {
        use std::collections::BTreeMap;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use hpm_domain::Chain;
        use hpm_indexer::{CheckpointCadence, IndexerStore, resolve_block_by_timestamp_cached};
        use hpm_rpc::{ErpcClient, ErpcConfig, ErpcEndpointPolicy, PathValidationMode};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::TcpListener;
        use tokio::sync::oneshot;

        let base_ts: u64 = 1_700_000_000;
        let step_secs: u64 = 12;
        let head_block: u64 = 1_000_000 + 256;
        let rpc_calls = Arc::new(AtomicUsize::new(0));
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("bind mock rpc: {e}"))?;
        let port = listener
            .local_addr()
            .map_err(|e| format!("local_addr: {e}"))?
            .port();
        let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
        let calls_srv = Arc::clone(&rpc_calls);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut stop_rx => break,
                    accepted = listener.accept() => {
                        let Ok((mut stream, _)) = accepted else { break; };
                        let _ = stream.set_nodelay(true);
                        let counter = Arc::clone(&calls_srv);
                        tokio::spawn(async move {
                            let mut buf = vec![0u8; 16 * 1024];
                            let Ok(n) = stream.read(&mut buf).await else { return; };
                            let raw = buf.get(..n).unwrap_or(&[]);
                            let body = raw
                                .windows(4)
                                .position(|w| w == b"\r\n\r\n")
                                .and_then(|pos| raw.get(pos.saturating_add(4)..))
                                .unwrap_or(&[]);
                            let _ = counter.fetch_add(1, Ordering::Relaxed);
                            let req: serde_json::Value =
                                serde_json::from_slice(body).unwrap_or(serde_json::Value::Null);
                            let id = req.get("id").and_then(serde_json::Value::as_u64).unwrap_or(1);
                            let tag = req
                                .get("params")
                                .and_then(serde_json::Value::as_array)
                                .and_then(|p| p.first())
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or("latest");
                            let num = if tag == "latest" {
                                head_block
                            } else {
                                u64::from_str_radix(tag.trim_start_matches("0x"), 16)
                                    .unwrap_or(head_block)
                            };
                            let ts = base_ts.saturating_add(num.saturating_mul(step_secs));
                            let mut hash_b = [0u8; 32];
                            hash_b[0] = 0xAB;
                            hash_b[24..32].copy_from_slice(&num.to_be_bytes());
                            let mut parent_b = [0u8; 32];
                            parent_b[0] = 0xAB;
                            parent_b[24..32]
                                .copy_from_slice(&num.saturating_sub(1).to_be_bytes());
                            let zero32 = format!("0x{:064x}", 0u64);
                            let zero_bloom = format!("0x{}", "00".repeat(256));
                            let resp_body = serde_json::json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "number": format!("0x{num:x}"),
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
                                    "timestamp": format!("0x{ts:x}"),
                                    "baseFeePerGas": "0x3b9aca00",
                                    "blobGasUsed": "0x0",
                                    "excessBlobGas": "0x0",
                                    "mixHash": format!("0x{:064x}", 0x42u64),
                                    "transactions": [],
                                    "uncles": []
                                }
                            })
                            .to_string();
                            let wire = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                                resp_body.len()
                            );
                            let _ = stream.write_all(wire.as_bytes()).await;
                        });
                    }
                }
            }
        });

        let url = url::Url::parse(&format!("http://127.0.0.1:{port}"))
            .map_err(|e| format!("parse url: {e}"))?;
        let erpc = ErpcClient::new(
            ErpcConfig::from_endpoints(
                BTreeMap::from([(Chain::EthereumMainnet, url)]),
                ErpcEndpointPolicy::LoopbackOrClusterInternal,
                PathValidationMode::AllowLocalForkPath,
            )
            .map_err(|e| format!("erpc cfg: {e}"))?,
        )
        .map_err(|e| format!("erpc client: {e}"))?;

        let lo_blk = 1_000_000u64;
        let hi_blk = head_block;
        let from_ts = base_ts.saturating_add((lo_blk.saturating_add(64)).saturating_mul(step_secs));
        let to_ts = base_ts.saturating_add((lo_blk.saturating_add(192)).saturating_mul(step_secs));

        // 1. Parallel window resolution matches sequential resolution bit-for-bit.
        let tmp_par = tempfile::tempdir().map_err(|e| format!("tempdir par: {e}"))?;
        let store_par =
            IndexerStore::open(tmp_par.path()).map_err(|e| format!("store par: {e}"))?;
        let par = super::resolve_exact_analyze_window(
            &erpc,
            &store_par,
            Chain::EthereumMainnet,
            from_ts,
            to_ts,
            &CheckpointCadence::Daily,
            Some(lo_blk),
            Some(hi_blk),
            "/v1/analyze",
            "trace-par",
        )
        .await
        .map_err(|e| format!("parallel resolve failed: {e:?}"))?;

        let tmp_seq = tempfile::tempdir().map_err(|e| format!("tempdir seq: {e}"))?;
        let store_seq =
            IndexerStore::open(tmp_seq.path()).map_err(|e| format!("store seq: {e}"))?;
        let seq_start = resolve_block_by_timestamp_cached(
            &erpc,
            &store_seq,
            Chain::EthereumMainnet,
            from_ts,
            lo_blk,
            hi_blk,
        )
        .await
        .map_err(|e| format!("seq start: {e}"))?;
        let seq_end = resolve_block_by_timestamp_cached(
            &erpc,
            &store_seq,
            Chain::EthereumMainnet,
            to_ts,
            seq_start.header.block_number,
            hi_blk,
        )
        .await
        .map_err(|e| format!("seq end: {e}"))?;

        if par.start_block != seq_start.header.block_number
            || par.end_block != seq_end.header.block_number
            || par.end_header != seq_end.header
        {
            return Err(format!(
                "parallel/sequential mismatch: par=({}, {}) seq=({}, {})",
                par.start_block,
                par.end_block,
                seq_start.header.block_number,
                seq_end.header.block_number
            ));
        }

        // 2. Short-circuit when `from == to`: runs only ONE binary search.
        let equal_dir = tempfile::tempdir().map_err(|e| format!("tempdir equal: {e}"))?;
        let equal_store =
            IndexerStore::open(equal_dir.path()).map_err(|e| format!("store equal: {e}"))?;
        rpc_calls.store(0, Ordering::Relaxed);
        let equal_win = super::resolve_exact_analyze_window(
            &erpc,
            &equal_store,
            Chain::EthereumMainnet,
            from_ts,
            from_ts,
            &CheckpointCadence::Daily,
            Some(lo_blk),
            Some(hi_blk),
            "/v1/analyze",
            "trace-eq",
        )
        .await
        .map_err(|e| format!("equal resolve failed: {e:?}"))?;
        let eq_calls = rpc_calls.load(Ordering::Relaxed);
        if equal_win.start_block != equal_win.end_block
            || equal_win.start_block != seq_start.header.block_number
        {
            return Err(format!(
                "expected start == end == {}, got ({}, {})",
                seq_start.header.block_number, equal_win.start_block, equal_win.end_block
            ));
        }
        // Head (1) + single 8-step binary search (~10) <= 13 RPCs (2 searches would be ~20+).
        if eq_calls > 13 {
            return Err(format!(
                "from == to must short-circuit to a single binary search, used {eq_calls} RPCs"
            ));
        }

        let _ = stop_tx.send(());
        Ok(())
    }

    const MOCK_HEAD_BLOCK: u64 = 1_000;
    const MOCK_BASE_TS: u64 = 1_700_000_000;
    const MOCK_STEP_SECS: u64 = 12;

    struct AnalyzeWindowMock {
        erpc: hpm_rpc::ErpcClient,
        max_in_flight: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        invert_timestamps: std::sync::Arc<std::sync::atomic::AtomicBool>,
        server: tokio::task::JoinHandle<()>,
    }

    fn mock_block_hash(num: u64) -> alloy_primitives::B256 {
        let mut bytes = [0_u8; 32];
        if let Some(dst) = bytes.get_mut(24..32) {
            dst.copy_from_slice(&num.to_be_bytes());
        }
        alloy_primitives::B256::from(bytes)
    }

    fn mock_header_for(num: u64, ts: u64) -> hpm_rpc::SnapshotHeader {
        hpm_rpc::SnapshotHeader {
            chain: hpm_domain::Chain::Base,
            block_number: num,
            block_hash: mock_block_hash(num),
            parent_hash: mock_block_hash(num.saturating_sub(1)),
            state_root: alloy_primitives::B256::ZERO,
            timestamp: ts,
            base_fee_per_gas: 1_000_000_000,
            excess_blob_gas: None,
            prevrandao: None,
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "in-process JSON-RPC mock server with canonical and adversarial timestamp responses"
    )]
    async fn spawn_analyze_window_mock() -> AnalyzeWindowMock {
        use std::collections::BTreeMap;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::time::Duration;

        use axum::Json;
        use axum::routing::post;
        use hpm_domain::Chain;
        use hpm_rpc::{ErpcClient, ErpcConfig, ErpcEndpointPolicy, PathValidationMode};
        use serde_json::{Value, json};
        use tokio::net::TcpListener;
        use url::Url;

        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_in_flight = Arc::new(AtomicUsize::new(0));
        let invert_timestamps = Arc::new(AtomicBool::new(false));
        let in_flight_srv = Arc::clone(&in_flight);
        let max_srv = Arc::clone(&max_in_flight);
        let invert_srv = Arc::clone(&invert_timestamps);

        let app = axum::Router::new().fallback(post(move |Json(req): Json<Value>| {
            let in_flight = Arc::clone(&in_flight_srv);
            let max_in_flight = Arc::clone(&max_srv);
            let invert = Arc::clone(&invert_srv);
            async move {
                let cur = in_flight.fetch_add(1, Ordering::SeqCst).saturating_add(1);
                let _ = max_in_flight.fetch_max(cur, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(8)).await;
                let id = req.get("id").cloned().unwrap_or_else(|| Value::from(1));
                let method = req.get("method").and_then(Value::as_str).unwrap_or("");
                let resp = if method == "eth_getBlockByNumber" {
                    let tag = req
                        .get("params")
                        .and_then(Value::as_array)
                        .and_then(|arr| arr.first())
                        .and_then(Value::as_str)
                        .unwrap_or("latest");
                    let num = if tag == "latest" {
                        MOCK_HEAD_BLOCK
                    } else {
                        u64::from_str_radix(tag.trim_start_matches("0x"), 16)
                            .unwrap_or(MOCK_HEAD_BLOCK)
                    };
                    let ts = if invert.load(Ordering::SeqCst) && tag != "latest" {
                        match num {
                            700 => MOCK_BASE_TS.saturating_add(300_u64.saturating_mul(MOCK_STEP_SECS)),
                            701 => MOCK_BASE_TS
                                .saturating_add(300_u64.saturating_mul(MOCK_STEP_SECS))
                                .saturating_add(1),
                            300 => MOCK_BASE_TS.saturating_add(700_u64.saturating_mul(MOCK_STEP_SECS)),
                            301 => MOCK_BASE_TS
                                .saturating_add(700_u64.saturating_mul(MOCK_STEP_SECS))
                                .saturating_add(1),
                            other => MOCK_BASE_TS.saturating_add(other.saturating_mul(MOCK_STEP_SECS)),
                        }
                    } else {
                        MOCK_BASE_TS.saturating_add(num.saturating_mul(MOCK_STEP_SECS))
                    };
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "number": format!("{num:#x}"),
                            "hash": format!("{:#x}", mock_block_hash(num)),
                            "parentHash": format!("{:#x}", mock_block_hash(num.saturating_sub(1))),
                            "nonce": "0x0000000000000000",
                            "sha3Uncles": "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347",
                            "logsBloom": format!("0x{}", "00".repeat(256)),
                            "transactionsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                            "stateRoot": "0x0000000000000000000000000000000000000000000000000000000000000000",
                            "receiptsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                            "miner": "0x0000000000000000000000000000000000000000",
                            "mixHash": "0x0000000000000000000000000000000000000000000000000000000000000000",
                            "difficulty": "0x0",
                            "extraData": "0x",
                            "gasLimit": "0x1c9c380",
                            "gasUsed": "0x5208",
                            "timestamp": format!("{ts:#x}"),
                            "baseFeePerGas": "0x3b9aca00",
                            "transactions": [],
                            "uncles": []
                        }
                    })
                } else {
                    json!({ "jsonrpc": "2.0", "id": id, "result": null })
                };
                let _ = in_flight.fetch_sub(1, Ordering::SeqCst);
                Json(resp)
            }
        }));
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind analyze window mock rpc");
        let port = listener.local_addr().expect("local addr").port();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let url = Url::parse(&format!("http://127.0.0.1:{port}")).expect("mock rpc url");
        let cfg = ErpcConfig::from_endpoints(
            BTreeMap::from([(Chain::Base, url)]),
            ErpcEndpointPolicy::LoopbackOrClusterInternal,
            PathValidationMode::AllowLocalForkPath,
        )
        .expect("mock erpc cfg");
        AnalyzeWindowMock {
            erpc: ErpcClient::new(cfg).expect("mock erpc client"),
            max_in_flight,
            invert_timestamps,
            server,
        }
    }

    #[tokio::test]
    async fn resolve_exact_analyze_window_concurrent_parity_and_equal_bounds() {
        use std::sync::atomic::Ordering;

        use hpm_domain::Chain;
        use hpm_indexer::{CheckpointCadence, IndexerStore};
        use tempfile::TempDir;

        use super::resolve_exact_analyze_window;

        let mock = spawn_analyze_window_mock().await;
        let tmp = TempDir::new().expect("temp dir");
        let store = IndexerStore::open(tmp.path()).expect("open indexer store");

        let from_ts =
            MOCK_BASE_TS.saturating_add(250_u64.saturating_mul(MOCK_STEP_SECS).saturating_add(5));
        let to_ts =
            MOCK_BASE_TS.saturating_add(750_u64.saturating_mul(MOCK_STEP_SECS).saturating_add(7));
        let window = resolve_exact_analyze_window(
            &mock.erpc,
            &store,
            Chain::Base,
            from_ts,
            to_ts,
            &CheckpointCadence::Hourly,
            Some(100),
            Some(900),
            "/v1/analyze",
            "trace-window-1",
        )
        .await
        .expect("resolve concurrent analyze window");
        assert_eq!(window.start_block, 250, "exact floor start_block parity");
        assert_eq!(window.end_block, 750, "exact floor end_block parity");
        assert_eq!(
            window.end_header.block_number, 750,
            "end_header must match resolved end_block"
        );
        assert_eq!(
            window.history_search_high_block, 751,
            "history_search_high_block must include proving successor end_block + 1"
        );
        assert!(
            mock.max_in_flight.load(Ordering::SeqCst) >= 2,
            "start and end timestamp resolutions must run concurrently via tokio::try_join!"
        );

        let tmp_eq = TempDir::new().expect("temp dir equal");
        let store_eq = IndexerStore::open(tmp_eq.path()).expect("open equal store");
        let eq_ts = MOCK_BASE_TS.saturating_add(400_u64.saturating_mul(MOCK_STEP_SECS));
        mock.max_in_flight.store(0, Ordering::SeqCst);
        let eq_window = resolve_exact_analyze_window(
            &mock.erpc,
            &store_eq,
            Chain::Base,
            eq_ts,
            eq_ts,
            &CheckpointCadence::Hourly,
            Some(400),
            Some(400),
            "/v1/analyze",
            "trace-window-eq",
        )
        .await
        .expect("resolve equal analyze window");
        assert_eq!(eq_window.start_block, 400, "equal-bound start_block");
        assert_eq!(eq_window.end_block, 400, "equal-bound end_block");
        assert_eq!(
            eq_window.history_search_high_block, 400,
            "history_search_high_block clamps at bracket_high"
        );
        assert_eq!(
            mock.max_in_flight.load(Ordering::SeqCst),
            1,
            "equal start/end timestamps should issue only one boundary resolution"
        );
        mock.server.abort();
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies all four RFC 9457 analyze-window error mappings including non-monotonic fail-closed guard"
    )]
    async fn resolve_exact_analyze_window_error_mapping_and_non_monotonic_guard() {
        use std::sync::atomic::Ordering;

        use hpm_domain::{Chain, DiagCode};
        use hpm_indexer::{CheckpointCadence, IndexerStore};
        use tempfile::TempDir;

        use super::resolve_exact_analyze_window;
        use crate::error::ApiError;

        let mock = spawn_analyze_window_mock().await;
        let tmp = TempDir::new().expect("temp dir");
        let store = IndexerStore::open(tmp.path()).expect("open indexer store");
        let from_ts = MOCK_BASE_TS.saturating_add(250_u64.saturating_mul(MOCK_STEP_SECS));
        let to_ts = MOCK_BASE_TS.saturating_add(750_u64.saturating_mul(MOCK_STEP_SECS));
        let head_ts = MOCK_BASE_TS.saturating_add(MOCK_HEAD_BLOCK.saturating_mul(MOCK_STEP_SECS));

        // End timestamp ahead of chain head -> 400 E1003.
        let err_ahead = resolve_exact_analyze_window(
            &mock.erpc,
            &store,
            Chain::Base,
            from_ts,
            head_ts.saturating_add(1),
            &CheckpointCadence::Hourly,
            Some(100),
            Some(900),
            "/v1/analyze",
            "trace-ahead",
        )
        .await;
        assert!(
            matches!(
                err_ahead,
                Err(ApiError::BadRequest {
                    diag_code: DiagCode::E1003,
                    ..
                })
            ),
            "end timestamp ahead of head must fail closed with 400 E1003"
        );

        // `from_unix_secs` earlier than `bracket_low` -> 422 E6002.
        let before_low_ts = MOCK_BASE_TS.saturating_add(50_u64.saturating_mul(MOCK_STEP_SECS));
        let err_before_low = resolve_exact_analyze_window(
            &mock.erpc,
            &store,
            Chain::Base,
            before_low_ts,
            to_ts,
            &CheckpointCadence::Hourly,
            Some(100),
            Some(900),
            "/v1/analyze",
            "trace-before-low",
        )
        .await;
        assert!(
            matches!(
                err_before_low,
                Err(ApiError::Unprocessable {
                    diag_code: DiagCode::E6002,
                    ..
                })
            ),
            "start timestamp before bracket_low must map to 422 E6002"
        );

        // `to_unix_secs` exceeding explicit `bracket_high` (below chain head) -> 400 E1003.
        let after_hi_ts = MOCK_BASE_TS.saturating_add(950_u64.saturating_mul(MOCK_STEP_SECS));
        let err_after_hi = resolve_exact_analyze_window(
            &mock.erpc,
            &store,
            Chain::Base,
            from_ts,
            after_hi_ts,
            &CheckpointCadence::Hourly,
            Some(100),
            Some(900),
            "/v1/analyze",
            "trace-after-hi",
        )
        .await;
        assert!(
            matches!(
                err_after_hi,
                Err(ApiError::BadRequest {
                    diag_code: DiagCode::E1003,
                    ..
                })
            ),
            "end timestamp exceeding explicit bracket_high must map to 400 E1003"
        );

        // Adversarial non-monotonic archive timestamps yielding `start_block > end_block`
        // must fail closed with 422 E6002.
        let tmp_inv = TempDir::new().expect("temp dir inverted");
        let store_inv = IndexerStore::open(tmp_inv.path()).expect("open inverted store");
        mock.invert_timestamps.store(true, Ordering::SeqCst);
        let ts_lo = MOCK_BASE_TS.saturating_add(300_u64.saturating_mul(MOCK_STEP_SECS));
        let ts_hi = MOCK_BASE_TS.saturating_add(700_u64.saturating_mul(MOCK_STEP_SECS));
        store_inv
            .cache_block_header(&mock_header_for(701, ts_lo.saturating_add(1)))
            .expect("seed blk 701");
        store_inv
            .cache_ts_resolution(Chain::Base, ts_lo, &mock_header_for(700, ts_lo))
            .expect("seed ts_lo -> 700");
        store_inv
            .cache_block_header(&mock_header_for(301, ts_hi.saturating_add(1)))
            .expect("seed blk 301");
        store_inv
            .cache_ts_resolution(Chain::Base, ts_hi, &mock_header_for(300, ts_hi))
            .expect("seed ts_hi -> 300");
        let err_inverted = resolve_exact_analyze_window(
            &mock.erpc,
            &store_inv,
            Chain::Base,
            ts_lo,
            ts_hi,
            &CheckpointCadence::Hourly,
            Some(100),
            Some(900),
            "/v1/analyze",
            "trace-inverted",
        )
        .await;
        assert!(
            matches!(
                err_inverted,
                Err(ApiError::Unprocessable {
                    diag_code: DiagCode::E6002,
                    ..
                })
            ),
            "non-monotonic start_block > end_block must fail closed with 422 E6002"
        );
        mock.server.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ApiConfig;

    /// A repeated request for a finished analysis asks the node whether the window still ends there.
    #[tokio::test]
    async fn a_failed_confirmation_does_not_repeat_what_the_node_said() {
        let node = axum::Router::new().fallback(|| {
            std::future::ready(
                r#"{"jsonrpc":"2.0","id":0,"error":{"code":-32602,"message":"node-7.internal"}}"#,
            )
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let _server = tokio::spawn(async move { axum::serve(listener, node).await });

        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let registry =
            hpm_registry::ContractRegistry::load_from_dir(&root.join("contracts")).unwrap();
        let modules = hpm_protocols::ProtocolModuleRegistry::load_from_workspace(&root).unwrap();
        let base = crate::default_base_usdc();
        let config = hpm_runtime::RuntimeConfig::strict_defaults(base).unwrap();
        let runtime = hpm_runtime::HpmRuntime::new(config, Arc::new(registry));
        let api = ApiConfig {
            rpc_override_policy: RpcOverridePolicy::AllowLoopbackOverride,
            ..ApiConfig::default()
        };
        let state = ApiState::new(api, runtime, modules);
        let request = serde_json::from_value(serde_json::json!({
            "address": "0x7a93c4e28b1f6d045e39a7c12d84f06b91e52a38",
            "chain": "base",
            "from_unix_secs": 1_795_001_200_u64,
            "to_unix_secs": 1_795_001_440_u64,
            "rpc_url": format!("http://127.0.0.1:{port}"),
        }))
        .unwrap();
        let end = EndBlock {
            number: 7,
            hash: alloy_primitives::B256::ZERO,
        };
        let error = analysis_still_ends_at(&state, &request, end, "trace")
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("eth_getBlockByNumber"), "{error}");
        assert!(!error.contains("node-7"), "{error}");
    }
}
