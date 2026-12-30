//! Schema 2.0.0 `risk_mandate` compilation (design §3.2, DD-50, task 17.1).

#![deny(clippy::arithmetic_side_effects)]

use std::collections::{BTreeMap, BTreeSet};

use hpm_domain::{
    BorrowAuthority, Bps, Chain, DiagCode, Diagnostic, DiagnosticEnvelope, DiagnosticLabel,
    HealthBand, MandateV2, MandateV2Parts, SourceSpan,
};

use super::account::{StrategyEnv, eval_bps, eval_const, single_label};
use crate::ast::{AstArena, BlockKind, BlockNode, ExprId};
use crate::eval::ConstValue;

const DEFAULT_TWAP_WINDOW_SECS: u32 = 1800;

const ALLOWED_MANDATE_ATTRS: &[&str] = &[
    "chains",
    "protocols",
    "max_slippage_bps",
    "max_drain_bps",
    "max_price_deviation_bps",
    "twap_window_secs",
    "mode",
    "borrow",
    "allow_metamorphic",
    "recipients",
];

const ALLOWED_HEALTH_ATTRS: &[&str] = &[
    "target_bps",
    "tolerance_bps",
    "intermediate_floor_bps",
    "borrow",
    "borrow_cap",
];

/// Compiles the strategy's single `risk_mandate` block (DD-50: zero or >= 2 blocks -> `E5050`
/// with a related span at every `risk_mandate` block).
pub(super) fn compile_mandates(
    arena: &AstArena,
    env: &StrategyEnv,
    workspace_span: SourceSpan,
    diagnostics: &mut DiagnosticEnvelope,
) -> BTreeMap<String, MandateV2> {
    let blocks: Vec<&BlockNode> = arena
        .blocks(&arena.top_blocks)
        .filter(|b| b.kind == BlockKind::RiskMandate)
        .collect();

    if blocks.is_empty() {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E5050,
                "a strategy declares exactly one `risk_mandate`; no `risk_mandate` declared",
            )
            .with_span(workspace_span)
            .with_help("add one top-level `risk_mandate \"<name>\" { ... }` block"),
        );
        return BTreeMap::new();
    }

    if blocks.len() > 1 {
        let primary_span = blocks.get(1).map_or(workspace_span, |b| b.ident_span);
        let mut diag = Diagnostic::new(
            DiagCode::E5050,
            "a strategy declares exactly one `risk_mandate`; every policy names it",
        )
        .with_span(primary_span);
        for (idx, block) in blocks.iter().enumerate() {
            diag = diag.with_label(DiagnosticLabel {
                span: block.ident_span,
                message: if idx == 0 {
                    "first `risk_mandate` declared here".to_owned()
                } else {
                    "extra `risk_mandate` declared here".to_owned()
                },
                is_primary: idx == 1,
            });
        }
        diagnostics.push(diag);
        return BTreeMap::new();
    }

    let mut out = BTreeMap::new();
    if let Some(&block) = blocks.first()
        && let Some((name, mandate)) = compile_one_mandate(arena, block, env, diagnostics)
    {
        out.insert(name, mandate);
    }
    out
}

fn validate_mandate_structure(
    arena: &AstArena,
    block: &BlockNode,
    name: &str,
    env: &StrategyEnv,
    diagnostics: &mut DiagnosticEnvelope,
) -> (bool, Option<HealthBand>) {
    let mut had_error = false;
    for &attr_id in arena.child_attrs(block.attrs) {
        let Some(attr) = arena.get_attr(attr_id) else {
            continue;
        };
        let key = arena.resolve(attr.key).unwrap_or("");
        if key == "allow_raw_calldata" {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E1202,
                    "`risk_mandate.allow_raw_calldata` was removed in schema 2.0.0",
                )
                .with_span(attr.key_span),
            );
            had_error = true;
        } else if key == "recipients" {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E1212,
                    "`risk_mandate.recipients` is not supported in this release",
                )
                .with_span(attr.key_span),
            );
            had_error = true;
        } else if !ALLOWED_MANDATE_ATTRS.contains(&key) {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E1002,
                    format!("unknown attribute `{key}` on `risk_mandate \"{name}\"`"),
                )
                .with_span(attr.key_span),
            );
            had_error = true;
        }
    }

    let mut health: Option<HealthBand> = None;
    for child in arena.blocks(arena.child_blocks(block.blocks)) {
        match child.kind {
            BlockKind::OutflowCap => {
                diagnostics.push(
                    Diagnostic::new(
                        DiagCode::E1212,
                        "`outflow_cap` is not supported in this release",
                    )
                    .with_span(child.ident_span),
                );
                had_error = true;
            }
            BlockKind::Health => {
                if health.is_some() {
                    diagnostics.push(
                        Diagnostic::new(
                            DiagCode::E2001,
                            format!(
                                "`risk_mandate \"{name}\"` declares more than one `health` block"
                            ),
                        )
                        .with_span(child.ident_span),
                    );
                    had_error = true;
                } else {
                    health = compile_health(arena, child, env, diagnostics);
                    if health.is_none() {
                        had_error = true;
                    }
                }
            }
            _ => {}
        }
    }
    (had_error, health)
}

fn compile_one_mandate(
    arena: &AstArena,
    block: &BlockNode,
    env: &StrategyEnv,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<(String, MandateV2)> {
    let (name, _) = single_label(arena, block)?;
    let (had_error, health) = validate_mandate_structure(arena, block, name, env, diagnostics);

    let chains = parse_mandate_chains(arena, block, name, env, diagnostics);
    let protocols = parse_mandate_protocols(arena, block, name, env, diagnostics);
    let max_slippage_bps =
        parse_required_bps(arena, block, name, "max_slippage_bps", env, diagnostics);
    let max_drain_bps = parse_required_bps(arena, block, name, "max_drain_bps", env, diagnostics);

    let max_price_deviation_bps =
        arena
            .find_attr(block, "max_price_deviation_bps")
            .map_or(max_slippage_bps, |attr| {
                eval_bps(
                    arena,
                    attr.value,
                    attr.span,
                    "max_price_deviation_bps",
                    env,
                    diagnostics,
                )
            });

    let twap_window_secs = parse_twap_window(arena, block, env, diagnostics);
    let allow_metamorphic =
        parse_optional_bool(arena, block, "allow_metamorphic", env, diagnostics);
    let _mode_ok = validate_optional_mode(arena, block, env, diagnostics);
    let _borrow_ok = parse_optional_bool(arena, block, "borrow", env, diagnostics);

    if had_error {
        return None;
    }

    let (
        Some(chains),
        Some(protocols),
        Some(max_slippage_bps),
        Some(max_drain_bps),
        Some(max_price_deviation_bps),
        Some(twap_window_secs),
        Some(allow_metamorphic),
    ) = (
        chains,
        protocols,
        max_slippage_bps,
        max_drain_bps,
        max_price_deviation_bps,
        twap_window_secs,
        allow_metamorphic,
    )
    else {
        return None;
    };

    let parts = MandateV2Parts {
        name: String::from(name),
        chains,
        protocols,
        max_slippage_bps,
        max_drain_bps,
        max_price_deviation_bps,
        twap_window_secs,
        allow_metamorphic,
        health,
        recipients: BTreeMap::new(),
        outflow_caps: Vec::new(),
    };

    match MandateV2::new(parts) {
        Ok(mandate) => Some((String::from(name), mandate)),
        Err(err) => {
            diagnostics.push(
                Diagnostic::new(err.diag_code(), err.to_string()).with_span(block.ident_span),
            );
            None
        }
    }
}

fn parse_mandate_chains(
    arena: &AstArena,
    block: &BlockNode,
    name: &str,
    env: &StrategyEnv,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<BTreeSet<Chain>> {
    let Some(attr) = arena.find_attr(block, "chains") else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E1003,
                format!("`risk_mandate \"{name}\"` requires `chains`"),
            )
            .with_span(block.ident_span),
        );
        return None;
    };
    let val = eval_const(arena, attr.value, env, diagnostics)?;
    let ConstValue::List(items) = val else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                "`risk_mandate.chains` must be a list of chain slugs",
            )
            .with_span(attr.span),
        );
        return None;
    };
    let mut chains = BTreeSet::new();
    for item in items {
        let ConstValue::String(slug) = item else {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    "every entry in `risk_mandate.chains` must be a string chain slug",
                )
                .with_span(attr.span),
            );
            return None;
        };
        let Ok(chain) = Chain::from_slug(&slug) else {
            diagnostics.push(
                Diagnostic::new(DiagCode::E3004, format!("unsupported chain `{slug}`"))
                    .with_span(attr.span),
            );
            return None;
        };
        if !chains.insert(chain) {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E2001,
                    format!("duplicate chain `{slug}` in `risk_mandate`"),
                )
                .with_span(attr.span),
            );
            return None;
        }
    }
    Some(chains)
}

fn parse_mandate_protocols(
    arena: &AstArena,
    block: &BlockNode,
    name: &str,
    env: &StrategyEnv,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<BTreeSet<String>> {
    let Some(attr) = arena.find_attr(block, "protocols") else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E1003,
                format!("`risk_mandate \"{name}\"` requires `protocols`"),
            )
            .with_span(block.ident_span),
        );
        return None;
    };
    let val = eval_const(arena, attr.value, env, diagnostics)?;
    let ConstValue::List(items) = val else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                "`risk_mandate.protocols` must be a list of protocol slugs",
            )
            .with_span(attr.span),
        );
        return None;
    };
    let mut protocols = BTreeSet::new();
    for item in items {
        let ConstValue::String(slug) = item else {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    "every entry in `risk_mandate.protocols` must be a protocol slug string",
                )
                .with_span(attr.span),
            );
            return None;
        };
        if slug.trim().is_empty() {
            diagnostics.push(
                Diagnostic::new(DiagCode::E2002, "protocol slug cannot be empty")
                    .with_span(attr.span),
            );
            return None;
        }
        if !protocols.insert(slug) {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E2001,
                    "duplicate protocol slug in `risk_mandate.protocols`",
                )
                .with_span(attr.span),
            );
            return None;
        }
    }
    Some(protocols)
}

fn parse_required_bps(
    arena: &AstArena,
    block: &BlockNode,
    mandate_name: &str,
    field: &str,
    env: &StrategyEnv,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<Bps> {
    let Some(attr) = arena.find_attr(block, field) else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E1003,
                format!("`risk_mandate \"{mandate_name}\"` requires `{field}`"),
            )
            .with_span(block.ident_span),
        );
        return None;
    };
    eval_bps(arena, attr.value, attr.span, field, env, diagnostics)
}

fn parse_twap_window(
    arena: &AstArena,
    block: &BlockNode,
    env: &StrategyEnv,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<u32> {
    let Some(attr) = arena.find_attr(block, "twap_window_secs") else {
        return Some(DEFAULT_TWAP_WINDOW_SECS);
    };
    let val = eval_const(arena, attr.value, env, diagnostics)?;
    let secs = match val {
        ConstValue::Uint256(n) => u32::try_from(n).ok(),
        ConstValue::Int256(n) if !n.is_negative() => u32::try_from(n.into_raw()).ok(),
        _ => {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    "`twap_window_secs` must be a positive integer",
                )
                .with_span(attr.span),
            );
            return None;
        }
    };
    match secs {
        Some(s) if s >= 1 => Some(s),
        _ => {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    "`twap_window_secs` must be between 1 and u32::MAX",
                )
                .with_span(attr.span),
            );
            None
        }
    }
}

fn parse_optional_bool(
    arena: &AstArena,
    block: &BlockNode,
    field: &str,
    env: &StrategyEnv,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<bool> {
    let Some(attr) = arena.find_attr(block, field) else {
        return Some(false);
    };
    if let ConstValue::Bool(flag) = eval_const(arena, attr.value, env, diagnostics)? {
        Some(flag)
    } else {
        diagnostics.push(
            Diagnostic::new(DiagCode::E3004, format!("`{field}` must be a boolean"))
                .with_span(attr.span),
        );
        None
    }
}

fn validate_optional_mode(
    arena: &AstArena,
    block: &BlockNode,
    env: &StrategyEnv,
    diagnostics: &mut DiagnosticEnvelope,
) -> bool {
    let Some(attr) = arena.find_attr(block, "mode") else {
        return true;
    };
    match eval_const(arena, attr.value, env, diagnostics) {
        Some(ConstValue::String(s)) if matches!(s.as_str(), "live" | "dry_run") => true,
        Some(_) => {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    "`risk_mandate.mode` must be `\"live\"` or `\"dry_run\"`",
                )
                .with_span(attr.span),
            );
            false
        }
        None => false,
    }
}

fn compile_health(
    arena: &AstArena,
    block: &BlockNode,
    env: &StrategyEnv,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<HealthBand> {
    for &attr_id in arena.child_attrs(block.attrs) {
        if let Some(attr) = arena.get_attr(attr_id) {
            let key = arena.resolve(attr.key).unwrap_or("");
            if !ALLOWED_HEALTH_ATTRS.contains(&key) {
                diagnostics.push(
                    Diagnostic::new(
                        DiagCode::E1002,
                        format!("unknown attribute `{key}` in `health` block"),
                    )
                    .with_span(attr.key_span),
                );
                return None;
            }
        }
    }
    let target_bps = parse_health_u32(arena, block, "target_bps", env, diagnostics)?;
    let tolerance_bps = parse_health_u32(arena, block, "tolerance_bps", env, diagnostics)?;
    let intermediate_floor_bps =
        parse_health_u32(arena, block, "intermediate_floor_bps", env, diagnostics)?;
    let borrow_flag = parse_optional_bool(arena, block, "borrow", env, diagnostics)?;
    let borrow_authority = if borrow_flag {
        if let Some(attr) = arena.find_attr(block, "borrow_cap") {
            if let ConstValue::Quantity(qty) = eval_const(arena, attr.value, env, diagnostics)? {
                BorrowAuthority::Permitted { cap: Some(qty) }
            } else {
                diagnostics.push(
                    Diagnostic::new(
                        DiagCode::E3004,
                        "`borrow_cap` must be a `units(...)` quantity",
                    )
                    .with_span(attr.span),
                );
                return None;
            }
        } else {
            BorrowAuthority::Permitted { cap: None }
        }
    } else {
        BorrowAuthority::Forbidden
    };

    HealthBand::new(
        target_bps,
        tolerance_bps,
        intermediate_floor_bps,
        borrow_authority,
    )
    .map_err(|err| {
        diagnostics
            .push(Diagnostic::new(DiagCode::E3004, err.to_string()).with_span(block.ident_span));
    })
    .ok()
}

fn parse_health_u32(
    arena: &AstArena,
    block: &BlockNode,
    field: &str,
    env: &StrategyEnv,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<u32> {
    let Some(attr) = arena.find_attr(block, field) else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E1003,
                format!("`health` block requires `{field}`"),
            )
            .with_span(block.ident_span),
        );
        return None;
    };
    let val = eval_const(arena, attr.value, env, diagnostics)?;
    extract_health_bps(&val, attr.value, arena, attr.span, field, diagnostics)
}

fn extract_health_bps(
    val: &ConstValue,
    expr_id: ExprId,
    arena: &AstArena,
    fallback: SourceSpan,
    field: &str,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<u32> {
    let span = arena.get_expr(expr_id).map_or(fallback, |e| e.span);
    match val {
        ConstValue::Bps(bps) => Some(bps.raw()),
        ConstValue::Uint256(n) => u32::try_from(*n).map_or_else(
            |_| {
                diagnostics.push(
                    Diagnostic::new(
                        DiagCode::E3004,
                        format!("`health.{field}` out of u32 range"),
                    )
                    .with_span(span),
                );
                None
            },
            Some,
        ),
        ConstValue::Int256(n) => {
            if !n.is_negative()
                && let Ok(v) = u32::try_from(n.into_raw())
            {
                return Some(v);
            }
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    format!("`health.{field}` out of u32 range"),
                )
                .with_span(span),
            );
            None
        }
        _ => {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    format!("`health.{field}` must be an integer or `bps(...)`"),
                )
                .with_span(span),
            );
            None
        }
    }
}
