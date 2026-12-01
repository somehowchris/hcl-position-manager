//! Security, denial-of-service, and type-soundness regression tests for the HPM HCL compiler (`#577`, `#578`).

use std::fmt::Write as _;

use alloy_json_abi::{Function, Param, StateMutability};
use alloy_primitives::U256;
use hpm_domain::{
    DiagCode, Diagnostic, DiagnosticLabel, FileId, FixApplicability, Remediation, SourceFile,
    SourceSpan, TextEdit,
};
use hpm_execution_ir::model::{AbiScalar, AbiShape};
use hpm_hcl::abi_shape::{AbiFunction, validate_shape};
use hpm_hcl::{
    CompileMode, CompileOptions, ConstValue, RenderTheme, compile_source, parse_source,
    render_diagnostic,
};

type TestResult = Result<(), String>;

const BASE_HEADER: &str = r#"
workspace "sec_test" {
  schema_version = "1.0.0"
  base_currency  = asset.usdc
  owner          = address("0x1111111111111111111111111111111111111111")
}

asset "usdc" {
  chain    = "mainnet"
  address  = address("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48")
  decimals = 6
  symbol   = "USDC"
}

risk_mandate "strict" {
  chains           = ["mainnet"]
  protocols        = ["aave_v3"]
  max_slippage_bps = bps(30)
  max_drain_bps    = bps(50)
  health {
    borrow = "forbidden"
  }
}
"#;

macro_rules! ensure {
    ($cond:expr, $msg:expr $(,)?) => {
        if $cond { Ok(()) } else { Err(($msg)()) }
    };
}

fn compile_with_header(extra: &str) -> Result<hpm_hcl::CompileOutcome, String> {
    let mut src = String::from(BASE_HEADER);
    src.push_str(extra);
    let file = SourceFile::new(FileId(0), "sec.hcl", src).map_err(|e| e.to_string())?;
    Ok(compile_source(&file, None, &CompileOptions::default()))
}

fn has_code(outcome: &hpm_hcl::CompileOutcome, code: DiagCode) -> bool {
    outcome
        .diagnostics
        .diagnostics
        .iter()
        .any(|d| d.code == code)
}

fn diag_summary(outcome: &hpm_hcl::CompileOutcome) -> Vec<(DiagCode, &str)> {
    outcome
        .diagnostics
        .diagnostics
        .iter()
        .map(|d| (d.code, d.message.as_str()))
        .collect()
}

#[test]
fn integral_floats_and_scientific_notation_rejected_with_e0104() -> TestResult {
    for literal in ["1.0", "1e18", "9007199254740993.0", "0.0"] {
        let out = compile_with_header(&format!("locals {{ bad = {literal} }}\n"))?;
        ensure!(has_code(&out, DiagCode::E0104), || {
            format!(
                "expected E0104 for float literal `{literal}`, got {:?}",
                diag_summary(&out)
            )
        })?;
    }
    Ok(())
}

#[test]
fn negative_i64_min_minus_one_parses_cleanly() -> TestResult {
    let out = compile_with_header(
        r#"
locals {
  neg_big = -9223372036854775809
}
output "v" {
  value = local.neg_big
}
"#,
    )?;
    ensure!(!out.diagnostics.has_errors(), || {
        format!("unexpected errors: {:?}", diag_summary(&out))
    })?;
    let compiled = out
        .program
        .as_ref()
        .ok_or_else(|| "program did not compile".to_owned())?;
    let output = compiled
        .outputs
        .get("v")
        .ok_or_else(|| "missing output v".to_owned())?;
    ensure!(
        matches!(output.const_value, Some(ConstValue::Int256(_))),
        || format!("expected Int256, got {:?}", output.const_value),
    )
}

#[test]
fn deep_string_interpolation_recovery_does_not_stack_overflow() -> TestResult {
    let mut malformed = String::from("locals { a = \"");
    for _ in 0..20_000 {
        malformed.push_str("${\"");
    }
    let file = SourceFile::new(FileId(0), "dos_str.hcl", malformed).map_err(|e| e.to_string())?;
    let parsed = parse_source(&file);
    ensure!(parsed.diagnostics.has_errors(), || {
        "expected parse error on unclosed nested interpolation".to_owned()
    })
}

#[test]
fn deep_linear_locals_chain_does_not_stack_overflow() -> TestResult {
    let mut locals = String::from("locals {\n  v0 = 1\n");
    for idx in 1..4_000 {
        let prev = idx - 1;
        let _ = writeln!(locals, "  v{idx} = local.v{prev}");
    }
    locals.push_str("}\noutput \"last\" { value = local.v3999 }\n");
    let out = compile_with_header(&locals)?;
    ensure!(!out.diagnostics.has_errors(), || {
        format!(
            "unexpected errors on linear locals chain: {:?}",
            diag_summary(&out)
        )
    })?;
    let compiled = out
        .program
        .as_ref()
        .ok_or_else(|| "program did not compile".to_owned())?;
    let last = compiled
        .outputs
        .get("last")
        .ok_or_else(|| "missing output last".to_owned())?;
    ensure!(
        last.const_value == Some(ConstValue::Uint256(U256::from(1u64))),
        || format!("expected 1, got {:?}", last.const_value),
    )
}

#[test]
fn nested_for_comprehension_step_budget_triggers_e2013() -> TestResult {
    let mut items = String::from("[");
    for i in 0..100 {
        if i > 0 {
            items.push(',');
        }
        let _ = write!(items, "{i}");
    }
    items.push(']');
    let extra = format!(
        "locals {{\n  xs = {items}\n  boom = [for a in local.xs : [for b in local.xs : [for c in local.xs : a + b + c]]]\n}}\n"
    );
    let out = compile_with_header(&extra)?;
    ensure!(has_code(&out, DiagCode::E2013), || {
        format!(
            "expected E2013 on nested for comprehension explosion, got {:?}",
            diag_summary(&out)
        )
    })
}

#[test]
fn for_comprehension_non_bool_predicate_and_grouping_rejected() -> TestResult {
    let out_pred = compile_with_header("locals { x = [for i in [1, 2] : i if 1] }\n")?;
    ensure!(has_code(&out_pred, DiagCode::E3004), || {
        format!(
            "expected E3004 on non-bool if predicate: {:?}",
            diag_summary(&out_pred)
        )
    })?;

    let out_group =
        compile_with_header("locals { g = { for k in [\"a\", \"a\"] : k => 1... } }\n")?;
    ensure!(has_code(&out_group, DiagCode::E3004), || {
        format!(
            "expected E3004 on for grouping: {:?}",
            diag_summary(&out_group)
        )
    })?;

    let out_expand = compile_with_header("locals { m = min([1, 2]...) }\n")?;
    ensure!(has_code(&out_expand, DiagCode::E3004), || {
        format!(
            "expected E3004 on expand_final: {:?}",
            diag_summary(&out_expand)
        )
    })
}

#[test]
fn risk_mandate_invalid_fields_emit_e3004() -> TestResult {
    let bad_src = r#"
workspace "bad_mandate" {
  schema_version = "1.0.0"
  base_currency  = asset.usdc
  owner          = address("0x1111111111111111111111111111111111111111")
}

asset "usdc" {
  chain    = "mainnet"
  address  = address("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48")
  decimals = 6
}

risk_mandate "broken" {
  chains           = "mainnet"
  protocols        = [123]
  max_slippage_bps = 20000
  health {
    borrow = "forbidden"
  }
}
"#;
    let file = SourceFile::new(FileId(0), "bad_mandate.hcl", bad_src).map_err(|e| e.to_string())?;
    let out = compile_source(&file, None, &CompileOptions::default());
    let e3004_count = out
        .diagnostics
        .diagnostics
        .iter()
        .filter(|d| d.code == DiagCode::E3004)
        .count();
    ensure!(e3004_count >= 3, || {
        format!("expected >= 3 E3004 diagnostics, got {e3004_count}")
    })
}

#[test]
fn update_max_slippage_bps_enforced_against_mandate_e5001() -> TestResult {
    let src = r#"
workspace "upd_slip" {
  schema_version = "1.0.0"
  base_currency  = asset.usdc
  owner          = address("0x1111111111111111111111111111111111111111")
}

asset "usdc" {
  chain    = "base"
  address  = address("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913")
  decimals = 6
}

risk_mandate "strict" {
  chains           = ["base"]
  protocols        = ["aerodrome_slipstream"]
  max_slippage_bps = bps(25)
  max_drain_bps    = bps(50)
  health {
    borrow = "forbidden"
  }
}

position "cl" {
  protocol         = "aerodrome_slipstream"
  chain            = "base"
  base_currency    = asset.usdc
  receipt_asset    = asset.usdc
  receipt_standard = "erc721_nft"
}

update "rebalance" {
  position         = position.cl
  max_slippage_bps = bps(100)
  tick_lower       = tick(-10)
  tick_upper       = tick(10)
}
"#;
    let file = SourceFile::new(FileId(0), "upd_slip.hcl", src).map_err(|e| e.to_string())?;
    let out = compile_source(&file, None, &CompileOptions::default());
    ensure!(has_code(&out, DiagCode::E5001), || {
        format!(
            "expected E5001 on update.max_slippage_bps > mandate, got {:?}",
            diag_summary(&out)
        )
    })
}

#[test]
fn custom_protocol_mandate_changes_program_id() -> TestResult {
    let build = |proto_slug: &str| -> Result<hpm_domain::ProgramId, String> {
        let src = format!(
            r#"
workspace "custom_proto_hash" {{
  schema_version = "1.0.0"
  base_currency  = asset.usdc
  owner          = address("0x1111111111111111111111111111111111111111")
}}

asset "usdc" {{
  chain    = "mainnet"
  address  = address("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48")
  decimals = 6
}}

protocol "{proto_slug}" {{
  archetype = "erc4626_vault"
  chains    = ["mainnet"]
}}

risk_mandate "m" {{
  chains           = ["mainnet"]
  protocols        = ["{proto_slug}"]
  max_slippage_bps = bps(30)
  health {{
    borrow = "forbidden"
  }}
}}
"#
        );
        let file = SourceFile::new(FileId(0), "custom.hcl", src).map_err(|e| e.to_string())?;
        let out = compile_source(&file, None, &CompileOptions::default());
        ensure!(!out.diagnostics.has_errors(), || {
            format!("{:?}", diag_summary(&out))
        })?;
        Ok(out
            .program
            .ok_or_else(|| "missing program".to_owned())?
            .program_id)
    };
    let alpha = build("custom_alpha")?;
    let beta = build("custom_beta")?;
    ensure!(alpha != beta, || {
        format!("custom protocol slugs collided on ProgramId {alpha}")
    })
}

#[test]
fn descriptor_refs_and_null_rejected_in_numeric_and_boolean_contexts() -> TestResult {
    for expr in [
        "asset.usdc + asset.usdc",
        "add(asset.usdc, units(\"1\", asset.usdc))",
        "null ? 1 : 2",
        "null && true",
        "null == false",
    ] {
        let out = compile_with_header(&format!("locals {{ bad = {expr} }}\n"))?;
        ensure!(has_code(&out, DiagCode::E3004), || {
            format!("expected E3004 for `{expr}`, got {:?}", diag_summary(&out))
        })?;
    }

    let out_dep = compile_with_header(
        r#"
deposit "bad_dep" {
  protocol = "aave_v3"
  chain    = "mainnet"
  amount   = asset.usdc
}
"#,
    )?;
    ensure!(has_code(&out_dep, DiagCode::E3004), || {
        format!(
            "expected E3004 on deposit amount=asset.usdc: {:?}",
            diag_summary(&out_dep)
        )
    })
}

#[test]
fn conditional_and_logical_ops_short_circuit_safely() -> TestResult {
    let out = compile_with_header(
        r#"
locals {
  a = false && (1 / 0 == 0)
  b = true || (1 / 0 == 0)
  c = true ? 42 : (1 / 0)
  d = false ? (1 / 0) : 99
}
output "c" { value = local.c }
output "d" { value = local.d }
"#,
    )?;
    ensure!(!out.diagnostics.has_errors(), || {
        format!("short-circuiting failed: {:?}", diag_summary(&out))
    })?;
    let prog = out
        .program
        .ok_or_else(|| "missing compiled program".to_owned())?;
    ensure!(
        prog.outputs.get("c").and_then(|o| o.const_value.as_ref())
            == Some(&ConstValue::Uint256(U256::from(42u64))),
        || "output c mismatch".to_owned(),
    )?;
    ensure!(
        prog.outputs.get("d").and_then(|o| o.const_value.as_ref())
            == Some(&ConstValue::Uint256(U256::from(99u64))),
        || "output d mismatch".to_owned(),
    )
}

#[test]
fn raw_one_arg_and_strict_decimal_validation_and_sweep_leg_allowlist() -> TestResult {
    let out_ok = compile_with_header(
        r#"
locals {
  big = raw("1000000000000000000000000")
}
output "big" { value = local.big }
"#,
    )?;
    ensure!(!out_ok.diagnostics.has_errors(), || {
        format!("1-arg raw failed: {:?}", diag_summary(&out_ok))
    })?;

    for bad_dec in ["10.", ".5"] {
        let out_dec = compile_with_header(&format!(
            "locals {{ bad = units(\"{bad_dec}\", asset.usdc) }}\n"
        ))?;
        ensure!(has_code(&out_dec, DiagCode::E0103), || {
            format!(
                "expected E0103 for `{bad_dec}`: {:?}",
                diag_summary(&out_dec)
            )
        })?;
    }

    let out_sweep = compile_with_header(
        r#"
locals {
  p = plan_compound_sweep(1000, 10, bps(500), 2, "proportional", [
    {
      id                = "leg1"
      current_value     = 100
      target_weight_bps = 10000
      max_weigth_bps    = 5000
    }
  ])
}
"#,
    )?;
    ensure!(has_code(&out_sweep, DiagCode::E3004), || {
        format!(
            "expected E3004 for unknown sweep leg key: {:?}",
            diag_summary(&out_sweep)
        )
    })
}

#[test]
fn unconfined_abi_file_without_contracts_dir_refused() -> TestResult {
    let out = compile_with_header(
        r#"
contract "evil" {
  chain    = "mainnet"
  address  = address("0x2222222222222222222222222222222222222222")
  abi_file = "Cargo.toml"
}
"#,
    )?;
    ensure!(has_code(&out, DiagCode::E8001), || {
        format!(
            "expected E8001 refusing abi_file without contracts_dir, got {:?}",
            diag_summary(&out)
        )
    })
}

#[test]
fn abi_shape_rejects_zero_length_fixed_array() -> TestResult {
    let func = Function {
        name: "bad".to_owned(),
        inputs: vec![Param {
            ty: "uint256[0]".to_owned(),
            name: "xs".to_owned(),
            components: Vec::new(),
            internal_type: None,
        }],
        outputs: Vec::new(),
        state_mutability: StateMutability::View,
    };
    ensure!(AbiFunction::from_function(&func).is_err(), || {
        "expected AbiFunction::from_function to reject uint256[0]".to_owned()
    })?;

    let manual = AbiShape::FixedArray(Box::new(AbiShape::Scalar(AbiScalar::Uint(256))), 0);
    ensure!(validate_shape(&manual).is_err(), || {
        "expected validate_shape to reject FixedArray(_, 0)".to_owned()
    })
}

#[test]
fn render_diagnostic_falls_back_to_primary_span_and_prints_all_edits() -> TestResult {
    let src =
        SourceFile::new(FileId(0), "main.hcl", "locals { x = 1 }\n").map_err(|e| e.to_string())?;
    let primary = SourceSpan::new(FileId(0), 9, 10);
    let foreign = SourceSpan::new(FileId(99), 0, 1);
    let diag = Diagnostic::new(DiagCode::E3004, "cross-file check")
        .with_span(primary)
        .with_label(DiagnosticLabel {
            span: foreign,
            message: "other file label".to_owned(),
            is_primary: true,
        })
        .with_remediation(Remediation {
            message: "fix both".to_owned(),
            applicability: FixApplicability::MachineApplicable,
            edits: vec![
                TextEdit {
                    span: SourceSpan::new(FileId(0), 9, 10),
                    replacement: "y".to_owned(),
                },
                TextEdit {
                    span: SourceSpan::new(FileId(0), 13, 14),
                    replacement: "2".to_owned(),
                },
            ],
        });
    let rendered = render_diagnostic(&diag, &src, RenderTheme::AsciiNoColor);
    ensure!(rendered.contains("locals { x = 1 }"), || {
        format!("missing source snippet:\n{rendered}")
    })?;
    ensure!(rendered.contains("`y`"), || {
        format!("missing first edit:\n{rendered}")
    })?;
    ensure!(rendered.contains("`2`"), || {
        format!("missing second edit:\n{rendered}")
    })
}

#[test]
fn map_canonical_encoding_is_collision_free_and_plan_mode_enforces_bindings() -> TestResult {
    let compile_map = |body: &str| -> Result<hpm_domain::ProgramId, String> {
        let out = compile_with_header(&format!(
            r#"
input "flag" {{
  type = "bool"
}}
locals {{
  m = {body}
}}
output "v" {{
  value = input.flag ? local.m : local.m
}}
"#
        ))?;
        ensure!(!out.diagnostics.has_errors(), || {
            format!("{:?}", diag_summary(&out))
        })?;
        Ok(out
            .program
            .ok_or_else(|| "missing program".to_owned())?
            .program_id)
    };
    let id1 = compile_map(r#"{ a = "b=c" }"#)?;
    let id2 = compile_map(r#"{ "a=b" = "c" }"#)?;
    ensure!(id1 != id2, || {
        format!("distinct ConstValue::Map shapes collided on {id1}")
    })?;

    let mut opts = CompileOptions {
        mode: CompileMode::Plan,
        ..CompileOptions::default()
    };
    opts.input_bindings
        .insert("word".to_owned(), "not_hex".to_owned());
    let file = SourceFile::new(
        FileId(0),
        "b32.hcl",
        format!("{BASE_HEADER}\ninput \"word\" {{ type = \"bytes32\" }}\n"),
    )
    .map_err(|e| e.to_string())?;
    let out = compile_source(&file, None, &opts);
    ensure!(has_code(&out, DiagCode::E3004), || {
        format!(
            "expected E3004 on bad bytes32 binding: {:?}",
            diag_summary(&out)
        )
    })
}
