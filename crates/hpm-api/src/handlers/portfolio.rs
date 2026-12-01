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
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use alloy_eips::BlockNumberOrTag;
use axum::Json;
use axum::extract::{Extension, Path, Query, State};
use hpm_accounting::{
    build_historical_analytics_export, export_historical_csv, export_historical_json,
};
use hpm_domain::{AssetId, AssetKind, CostBasisMethod, DiagCode, SCHEMA_VERSION};
use hpm_indexer::history::{
    MIN_CADENCE_SECS, bracket_archive_block_range, canonical_oracle_token_specs,
    validate_history_bounds,
};
use hpm_indexer::{
    CheckpointCacheMode, CheckpointCadence, HistoricalPricingTable, IndexerStore,
    WalletDiscoveryRequest, WalletHistoryRequest, discover_wallet_positions,
    reconstruct_wallet_history, resolve_block_by_timestamp_cached,
};
use hpm_rpc::{ErpcClient, ErpcConfig, ErpcEndpointPolicy, PathValidationMode, SnapshotHeader};
use hpm_runtime::runtime::populate_wallet_lot_ledger;
use hpm_runtime::{AnalyzeWalletHistoryRequest, WalletAnalyticsBundle};
use serde::Deserialize;
use url::Url;
use utoipa::IntoParams;

use crate::config::RpcOverridePolicy;
use crate::dto::{
    AnalyzeRequest, AnalyzeResponse, HistoricalAnalyticsExportDto, PortfolioSnapshotDto,
    PositionNodeDto, ProtocolCatalogResponse, SagaListResponse, SagaRecordDto, TaxLotDto,
    parse_chain_param,
};
use crate::error::{ApiError, ProblemDetailsDto, map_runtime_error};
use crate::handlers::{
    canonical_usdc_for_chain, extract_trace_id, parse_b256_hex, parse_base_currency,
    parse_evm_address,
};
use crate::state::ApiState;
use crate::telemetry::{AuthenticatedSession, TraceContext};

/// Optional query parameters for `GET /v1/positions`.
#[derive(Clone, Debug, Default, Deserialize, IntoParams)]
pub struct PositionsQuery {
    /// Optional chain filter (`"mainnet"`, `"base"`, `"optimism"`, `"arbitrum"`).
    pub chain: Option<String>,
    /// Optional protocol filter slug.
    pub protocol: Option<String>,
}

/// Live & recursive nested claim-graph positions (`GET /v1/positions`).
///
/// # Errors
///
/// Returns [`ApiError::BadRequest`] if the optional `chain` query parameter is unrecognized.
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
) -> Result<Json<PortfolioSnapshotDto>, ApiError> {
    let trace_id = extract_trace_id(ext.as_ref());
    let chain_filter = if let Some(raw_chain) = query.chain.as_deref() {
        let Some(parsed) = parse_chain_param(raw_chain) else {
            return Err(ApiError::BadRequest {
                diag_code: DiagCode::E1003,
                title: "Unsupported Chain Filter",
                detail: format!("unrecognized chain filter `{raw_chain}`"),
                instance: String::from("/v1/positions"),
                trace_id,
            });
        };
        Some(parsed)
    } else {
        None
    };

    let (current, claim_graph) = state.portfolio_with_claim_graph();
    Ok(Json(copy_portfolio_snapshot(
        current.as_ref(),
        claim_graph.as_deref(),
        chain_filter,
        query.protocol.as_deref(),
    )))
}

fn copy_claim_graph_summary(
    cg: &crate::dto::ClaimGraphSummaryDto,
) -> crate::dto::ClaimGraphSummaryDto {
    crate::dto::ClaimGraphSummaryDto {
        base_currency: String::from(cg.base_currency.as_str()),
        held_root_count: cg.held_root_count,
        excluded_look_through_count: cg.excluded_look_through_count,
        gross_mark_base: String::from(cg.gross_mark_base.as_str()),
        gross_realizable_base: String::from(cg.gross_realizable_base.as_str()),
        total_liabilities_base: String::from(cg.total_liabilities_base.as_str()),
        net_mark_base: String::from(cg.net_mark_base.as_str()),
        net_realizable_base: String::from(cg.net_realizable_base.as_str()),
        capacity_haircut_base: String::from(cg.capacity_haircut_base.as_str()),
    }
}

fn copy_portfolio_snapshot(
    src: &PortfolioSnapshotDto,
    accounting_graph: Option<&hpm_accounting::ClaimGraph>,
    chain_filter: Option<hpm_domain::Chain>,
    protocol_filter: Option<&str>,
) -> PortfolioSnapshotDto {
    let filtered = chain_filter.is_some() || protocol_filter.is_some();
    let chain_slug = chain_filter.map(hpm_domain::Chain::slug);
    let positions: Vec<PositionNodeDto> = src
        .positions
        .iter()
        .filter(|pos| {
            let chain_ok = chain_slug.is_none_or(|c| pos.chain.eq_ignore_ascii_case(c));
            let proto_ok = protocol_filter.is_none_or(|p| pos.protocol.eq_ignore_ascii_case(p));
            chain_ok && proto_ok
        })
        .map(copy_position_node)
        .collect();

    let block_refs: Vec<crate::dto::BlockRefDto> = src
        .block_refs
        .iter()
        .filter(|b| chain_slug.is_none_or(|c| b.chain.eq_ignore_ascii_case(c)))
        .map(|b| crate::dto::BlockRefDto {
            chain: String::from(b.chain.as_str()),
            chain_id: b.chain_id,
            number: b.number,
            hash: String::from(b.hash.as_str()),
            parent_hash: String::from(b.parent_hash.as_str()),
            state_root: String::from(b.state_root.as_str()),
            timestamp: b.timestamp,
        })
        .collect();

    let source_has_liabilities_or_haircut = has_source_liabilities_or_haircut(src);
    let retained_entire_snapshot = positions.len() == src.positions.len()
        && block_refs.len() == src.block_refs.len()
        && (!src.positions.is_empty() || !source_has_liabilities_or_haircut);

    if !filtered || (accounting_graph.is_none() && retained_entire_snapshot) {
        return PortfolioSnapshotDto {
            schema_version: String::from(src.schema_version.as_str()),
            owner: String::from(src.owner.as_str()),
            base_currency: String::from(src.base_currency.as_str()),
            block_refs,
            observed_unix_ms: src.observed_unix_ms,
            total_dual_valuation: copy_dual_valuation(&src.total_dual_valuation),
            total_principal_base: copy_signed_amt(&src.total_principal_base),
            total_accrued_yield_base: copy_signed_amt(&src.total_accrued_yield_base),
            total_incentives_base: copy_signed_amt(&src.total_incentives_base),
            total_fees_base: copy_signed_amt(&src.total_fees_base),
            total_realized_pnl_base: copy_signed_amt(&src.total_realized_pnl_base),
            total_unrealized_pnl_base: copy_signed_amt(&src.total_unrealized_pnl_base),
            positions,
            completeness: String::from(src.completeness.as_str()),
            claim_graph: src.claim_graph.as_ref().map(copy_claim_graph_summary),
        };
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
    let (total_dual_valuation, claim_graph) = rebuild_filtered_valuation_and_claim_graph(
        src,
        accounting_graph,
        chain_filter,
        protocol_filter,
        &positions,
        block_refs.len(),
    );

    PortfolioSnapshotDto {
        schema_version: String::from(src.schema_version.as_str()),
        owner: String::from(src.owner.as_str()),
        base_currency: String::from(src.base_currency.as_str()),
        block_refs,
        observed_unix_ms: src.observed_unix_ms,
        total_dual_valuation,
        total_principal_base,
        total_accrued_yield_base,
        total_incentives_base,
        total_fees_base,
        total_realized_pnl_base,
        total_unrealized_pnl_base,
        positions,
        completeness: String::from(src.completeness.as_str()),
        claim_graph,
    }
}

fn sum_filtered_signed(
    positions: &[PositionNodeDto],
    denom: &str,
    field: impl Fn(&PositionNodeDto) -> &crate::dto::SignedBaseAmountWire,
) -> crate::dto::SignedBaseAmountWire {
    let mut sum = 0i128;
    for pos in positions {
        if pos.is_look_through_only {
            continue;
        }
        if let Ok(val) = field(pos).raw_signed.trim().parse::<i128>() {
            sum = sum.saturating_add(val);
        }
    }
    let raw = format!("{sum}");
    crate::dto::SignedBaseAmountWire {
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

fn accumulate_filtered_totals(positions: &[PositionNodeDto]) -> FilteredTotals {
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
    for pos in positions {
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
    accounting_graph: Option<&hpm_accounting::ClaimGraph>,
    chain_filter: Option<hpm_domain::Chain>,
    protocol_filter: Option<&str>,
    positions: &[PositionNodeDto],
    filtered_block_refs_len: usize,
) -> (
    crate::dto::DualValuationDto,
    Option<crate::dto::ClaimGraphSummaryDto>,
) {
    let acc = accumulate_filtered_totals(positions);
    if let Some(graph) = accounting_graph {
        return match graph.compute_scoped_nav(chain_filter, protocol_filter) {
            Ok(nav) => {
                let scoped_cg =
                    crate::dto::ClaimGraphSummaryDto::from_accounting(graph.base_currency(), &nav);
                let full_unchanged = positions.len() == src.positions.len()
                    && filtered_block_refs_len == src.block_refs.len()
                    && src
                        .claim_graph
                        .as_ref()
                        .is_some_and(|orig| orig == &scoped_cg);
                let dv = if full_unchanged {
                    copy_dual_valuation(&src.total_dual_valuation)
                } else {
                    build_filtered_dual_valuation(
                        src.base_currency.as_str(),
                        &acc,
                        Some(nav.deducted_liabilities_base),
                    )
                };
                (dv, Some(scoped_cg))
            }
            Err(_) => (
                build_filtered_dual_valuation(src.base_currency.as_str(), &acc, None),
                None,
            ),
        };
    }

    if has_source_liabilities_or_haircut(src) {
        return (
            build_filtered_dual_valuation(src.base_currency.as_str(), &acc, None),
            None,
        );
    }

    let dv = build_filtered_dual_valuation(
        src.base_currency.as_str(),
        &acc,
        Some(alloy_primitives::U256::ZERO),
    );
    let cg = src
        .claim_graph
        .as_ref()
        .map(|_| crate::dto::ClaimGraphSummaryDto {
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
    (dv, cg)
}

fn copy_signed_amt(a: &crate::dto::SignedBaseAmountWire) -> crate::dto::SignedBaseAmountWire {
    crate::dto::SignedBaseAmountWire {
        denom: String::from(a.denom.as_str()),
        raw_signed: String::from(a.raw_signed.as_str()),
        display: String::from(a.display.as_str()),
    }
}

fn copy_dual_valuation(d: &crate::dto::DualValuationDto) -> crate::dto::DualValuationDto {
    crate::dto::DualValuationDto {
        base_currency: String::from(d.base_currency.as_str()),
        mark_outcome: String::from(d.mark_outcome.as_str()),
        unwind_outcome: String::from(d.unwind_outcome.as_str()),
        onchain_mark_base: d.onchain_mark_base.as_deref().map(String::from),
        swap_realizable_base: d.swap_realizable_base.as_deref().map(String::from),
        joint_realizable_base: d.joint_realizable_base.as_deref().map(String::from),
        inefficiency_gap_base: d.inefficiency_gap_base.as_deref().map(String::from),
        inefficiency_gap_bps: d.inefficiency_gap_bps,
        friction_breakdown: crate::dto::FrictionBreakdownDto {
            slippage_base: String::from(d.friction_breakdown.slippage_base.as_str()),
            protocol_exit_fees_base: String::from(
                d.friction_breakdown.protocol_exit_fees_base.as_str(),
            ),
            gas_cost_base: String::from(d.friction_breakdown.gas_cost_base.as_str()),
            unexplained_leak_base: String::from(
                d.friction_breakdown.unexplained_leak_base.as_str(),
            ),
        },
        status: String::from(d.status.as_str()),
        completeness: String::from(d.completeness.as_str()),
    }
}

fn copy_position_node(n: &PositionNodeDto) -> PositionNodeDto {
    PositionNodeDto {
        position_id: String::from(n.position_id.as_str()),
        label: String::from(n.label.as_str()),
        chain: String::from(n.chain.as_str()),
        protocol: String::from(n.protocol.as_str()),
        layer_depth: n.layer_depth,
        layer_kind: String::from(n.layer_kind.as_str()),
        is_look_through_only: n.is_look_through_only,
        receipt_asset: String::from(n.receipt_asset.as_str()),
        receipt_quantity_raw: String::from(n.receipt_quantity_raw.as_str()),
        base_currency: String::from(n.base_currency.as_str()),
        principal_base: copy_signed_amt(&n.principal_base),
        accrued_yield_base: copy_signed_amt(&n.accrued_yield_base),
        incentives_base: copy_signed_amt(&n.incentives_base),
        fees_base: copy_signed_amt(&n.fees_base),
        realized_pnl_base: copy_signed_amt(&n.realized_pnl_base),
        unrealized_pnl_base: copy_signed_amt(&n.unrealized_pnl_base),
        yield_breakdown: n
            .yield_breakdown
            .iter()
            .map(|y| crate::dto::YieldBreakdownItemDto {
                kind: String::from(y.kind.as_str()),
                source_asset: y.source_asset.as_deref().map(String::from),
                amount_base: copy_signed_amt(&y.amount_base),
            })
            .collect(),
        dual_valuation: copy_dual_valuation(&n.dual_valuation),
        health_factor_bps: n.health_factor_bps,
        risk_flags: n
            .risk_flags
            .iter()
            .map(|f| String::from(f.as_str()))
            .collect(),
        children: n.children.iter().map(copy_position_node).collect(),
    }
}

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
pub async fn get_protocols(State(state): State<ApiState>) -> Json<Arc<ProtocolCatalogResponse>> {
    Json(state.protocol_catalog_arc())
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
) -> Result<Json<SagaListResponse>, ApiError> {
    let trace_id = extract_trace_id(ext.as_ref());
    let Some(store) = state.runtime().saga_store() else {
        return Ok(Json(SagaListResponse {
            schema_version: String::from(SCHEMA_VERSION),
            store_configured: false,
            sagas: Vec::new(),
        }));
    };
    let records = store
        .list_active_sagas()
        .map_err(|err| ApiError::Internal {
            diag_code: DiagCode::E8001,
            detail: format!("failed listing active sagas: {err}"),
            instance: String::from("/v1/sagas"),
            trace_id,
        })?;
    let sagas = records.iter().map(SagaRecordDto::from_bridge).collect();
    Ok(Json(SagaListResponse {
        schema_version: String::from(SCHEMA_VERSION),
        store_configured: true,
        sagas,
    }))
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
    let record = store
        .load_saga(saga_id)
        .map_err(|err| ApiError::Internal {
            diag_code: DiagCode::E8001,
            detail: format!("failed loading saga: {err}"),
            instance: String::from(instance.as_str()),
            trace_id: String::from(trace_id.as_str()),
        })?
        .ok_or_else(|| ApiError::NotFound {
            detail: format!("cross-chain saga {saga_id:#x} not found"),
            instance,
            trace_id,
        })?;
    Ok(Json(SagaRecordDto::from_bridge(&record)))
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
        (status = 503, description = "eRPC or IndexerStore unavailable", body = ProblemDetailsDto)
    )
)]
#[expect(
    clippy::too_many_lines,
    reason = "orchestrates request validation, optional loopback RPC binding, runtime analyze_wallet_history, SSE progress, and CSV/JSON response mapping"
)]
pub async fn post_analyze(
    State(state): State<ApiState>,
    ext: Option<Extension<TraceContext>>,
    session_ext: Option<Extension<AuthenticatedSession>>,
    Json(req): Json<AnalyzeRequest>,
) -> Result<Json<AnalyzeResponse>, ApiError> {
    let started = Instant::now();
    let trace_id = extract_trace_id(ext.as_ref());
    let session_key =
        session_ext.map_or_else(|| String::from("unscoped"), |Extension(s)| s.session_key);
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

    let bundle = if let Some(custom_rpc) = req.rpc_url.as_deref() {
        run_analyze_with_loopback_rpc(
            &state,
            custom_rpc,
            chain,
            owner,
            base_currency,
            base_decimals,
            &req,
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
        state
            .runtime()
            .analyze_wallet_history(&runtime_req)
            .await
            .map_err(|e| {
                map_runtime_error(
                    e,
                    String::from(instance.as_str()),
                    String::from(trace_id.as_str()),
                )
            })?
    };

    let elapsed_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
    state.metrics().record_history_analyze(elapsed_us);

    let export_dto = HistoricalAnalyticsExportDto::from_domain(&bundle.export);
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

    Ok(Json(AnalyzeResponse {
        schema_version: String::from(SCHEMA_VERSION),
        address: owner.to_checksum(None),
        chain: String::from(chain.slug()),
        discovered_positions_count: bundle.discovery.positions.len(),
        discovered_interactions_count: bundle.discovery.interactions.len(),
        export: export_dto,
        lots,
        lot_accounting_warnings: bundle.lot_accounting_warnings,
        reconciliation_csv: bundle.csv,
        reconciliation_json: bundle.json,
    }))
}

static ANALYZE_TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

/// RAII temporary directory guard ensuring `IndexerStore` scratch dirs are ALWAYS cleaned up even
/// on request cancellation, timeout, or early error return.
struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new_unique(prefix: &str) -> Self {
        let seq = ANALYZE_TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let nanos = crate::telemetry::now_unix_nanos();
        Self {
            path: std::env::temp_dir().join(format!("{prefix}-{pid}-{nanos}-{seq}")),
        }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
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
            detail: format!("{other}"),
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
            detail: format!("{err}"),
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
    // `end_block` from `to_unix_secs`) BEFORE discovery so discovery scans strictly
    // `start_block..=end_block` instead of `bracket_start..=head`!
    let start_res = resolve_block_by_timestamp_cached(
        erpc,
        store,
        chain,
        from_unix_secs,
        bracket_low,
        bracket_high,
    )
    .await
    .map_err(|err| map_timestamp_resolution_err(err, instance, trace_id))?;

    let start_block = start_res.header.block_number;
    let end_res = resolve_block_by_timestamp_cached(
        erpc,
        store,
        chain,
        to_unix_secs,
        start_block,
        bracket_high,
    )
    .await
    .map_err(|err| map_timestamp_resolution_err(err, instance, trace_id))?;

    let end_block = end_res.header.block_number;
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

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "runs strict loopback-only RPC historical reconstruction with RAII scratch store cleanup"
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
) -> Result<WalletAnalyticsBundle, ApiError> {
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
    let erpc = ErpcClient::new(erpc_cfg).map_err(|err| ApiError::ServiceUnavailable {
        diag_code: DiagCode::E6002,
        title: "Failed Initializing Loopback RPC Client",
        detail: format!("{err}"),
        instance: String::from(instance),
        trace_id: String::from(trace_id),
    })?;

    let temp_dir_guard = TempDirGuard::new_unique("hpm-api-analyze");
    let store = IndexerStore::open(&temp_dir_guard.path).map_err(|err| ApiError::Internal {
        diag_code: DiagCode::E8001,
        detail: format!("failed opening temporary IndexerStore: {err}"),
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
        let discovery =
            discover_wallet_positions(&erpc, registry, Some(&store), &runtime_req.discovery)
                .await?;
        let history =
            reconstruct_wallet_history(&erpc, registry, &store, &runtime_req.history).await?;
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
        let (lot_ledger, lot_accounting_warnings) =
            populate_wallet_lot_ledger(&history, method, max_stale)?;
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
    drop(temp_dir_guard);
    outcome.map_err(|e| map_runtime_error(e, String::from(instance), String::from(trace_id)))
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
