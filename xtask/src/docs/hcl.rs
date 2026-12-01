//! Generates the HCL block/attribute, builtin, and diagnostic reference pages, plus the
//! machine-readable `/schemas/{hcl.schema,diagnostics}.json`, directly from Rust constants.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use hpm_domain::diag::DiagSchema;
use hpm_domain::{DiagCode, SCHEMA_VERSION, Severity};
use hpm_hcl::{
    BLOCK_SCHEMAS, BUILTIN_SPECS, BlockSchemaSpec, BuiltinSpec, MAX_COMPREHENSION_ITEMS,
    MAX_EXPANDED_NODES, MAX_TEMPLATE_DEPTH,
};
use serde_json::{Value, json};

use super::{GeneratedFiles, SearchIndexing, mdx_escape_cell, page_frontmatter};

pub(super) fn generate(files: &mut GeneratedFiles) -> Result<(), String> {
    emit_hcl_schema_json(files)?;
    emit_diagnostics_json(files)?;
    emit_hcl_blocks_mdx(files);
    emit_hcl_builtins_mdx(files)?;
    emit_hcl_diagnostics_mdx(files);
    Ok(())
}

/// Current compiler availability status for one HCL block kind.
#[derive(Clone, Copy, PartialEq, Eq)]
enum BlockStatus {
    Supported,
    Partial(DiagCode),
    Reserved(DiagCode),
}

fn block_status(kind: &str) -> BlockStatus {
    match kind {
        "account" => BlockStatus::Partial(DiagCode::E1208),
        "recipient" | "policy" | "compound" | "trigger" | "distribute" | "outflow_cap"
        | "object" | "gate" | "yields_discovered" | "binds" | "settle" | "estimate" | "venue"
        | "eligibility" | "twap" | "batch" | "per_leg" | "command" => {
            BlockStatus::Reserved(DiagCode::E1212)
        }
        _ => BlockStatus::Supported,
    }
}

fn emit_hcl_schema_json(files: &mut GeneratedFiles) -> Result<(), String> {
    let blocks: Vec<Value> = BLOCK_SCHEMAS
        .iter()
        .map(|spec| match block_status(spec.kind) {
            BlockStatus::Supported => json!({
                "kind": spec.kind,
                "category": spec.category,
                "status": "supported",
                "summary": spec.summary,
                "allowed_attrs": spec.allowed_attrs,
            }),
            BlockStatus::Partial(code) => json!({
                "kind": spec.kind,
                "category": spec.category,
                "status": "partial",
                "reserved_rejected_code": code.as_str(),
                "summary": spec.summary,
                "allowed_attrs": spec.allowed_attrs,
            }),
            BlockStatus::Reserved(code) => json!({
                "kind": spec.kind,
                "category": spec.category,
                "status": "reserved",
                "rejected_code": code.as_str(),
                "summary": spec.summary,
                "allowed_attrs": spec.allowed_attrs,
            }),
        })
        .collect();

    let builtins: Vec<Value> = BUILTIN_SPECS
        .iter()
        .map(|b| {
            json!({
                "name": b.name,
                "signature": b.signature,
                "return_type": b.return_type,
                "stage": b.stage,
                "summary": b.summary,
            })
        })
        .collect();

    let schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "HCL Position Manager (hpm) Strategy Language Schema",
        "schema_version": SCHEMA_VERSION,
        "limits": {
            "max_template_depth": MAX_TEMPLATE_DEPTH,
            "max_expanded_nodes": MAX_EXPANDED_NODES,
            "max_comprehension_items": MAX_COMPREHENSION_ITEMS,
        },
        "chains": ["mainnet", "base", "optimism", "arbitrum"],
        "execution_backends": [
            "weiroll",
            "makina",
            "makina_core_v2",
            "makina_medici_v1",
            "makina_x",
            "multicall3",
            "raw",
            "raw_calldata",
        ],
        "async_strategies": ["parallel_pre_async", "sequential_source_first"],
        "contract_binding_modes": ["JsonAbi (Mode A)", "RawBytecode (Mode B)", "VerifiedHash (Mode C)"],
        "proxy_kinds": [
            "none",
            "eip1967",
            "eip1967_beacon",
            "eip1167_clone",
            "compound_mtoken_delegator",
            "compound_unitroller",
            "eip2535_diamond",
            "eip7702_delegated_eoa",
        ],
        "blocks": blocks,
        "builtins": builtins,
    });

    let mut json_str = serde_json::to_string_pretty(&schema)
        .map_err(|e| format!("failed encoding hcl.schema.json: {e}"))?;
    json_str.push('\n');
    super::insert_unique(
        files,
        String::from("docs/public/schemas/hcl.schema.json"),
        json_str,
    )?;
    Ok(())
}

fn emit_diagnostics_json(files: &mut GeneratedFiles) -> Result<(), String> {
    let entries: Vec<Value> = DiagCode::ALL
        .iter()
        .map(|code| {
            json!({
                "code": code.as_str(),
                "severity": code.default_severity(),
                "category": code.category(),
                "summary": code.summary(),
                "since_schema": code.since_schema().as_str(),
            })
        })
        .collect();

    let doc = json!({
        "schema_version": SCHEMA_VERSION,
        "count": entries.len(),
        "diagnostics": entries,
    });
    let mut json_str = serde_json::to_string_pretty(&doc)
        .map_err(|e| format!("failed encoding diagnostics.json: {e}"))?;
    json_str.push('\n');
    files.insert(
        String::from("docs/public/schemas/diagnostics.json"),
        json_str,
    );
    Ok(())
}

/// Formats `n` with comma thousands separators (`65536` -> `65,536`).
fn group_thousands(n: usize) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len().saturating_mul(2));
    for (i, ch) in digits.chars().enumerate() {
        if i > 0 && digits.len().saturating_sub(i) % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

/// Block categories in page order: (`BlockSchemaSpec::category`, section heading, noun used in
/// the section intro).
const BLOCK_SECTIONS: [(&str, &str, &str); 5] = [
    ("top_level", "Top-level blocks", "top-level"),
    ("nested", "Nested blocks", "nested"),
    ("action", "Action blocks", "action"),
    (
        "desired_state",
        "Schema 2.0.0 strategy blocks",
        "schema 2.0.0 strategy",
    ),
    ("provider", "Provider module blocks", "provider module"),
];

/// Reader-facing block summaries keyed by `BlockSchemaSpec::kind`.
///
/// `BlockSchemaSpec::summary` stays the compiler's wording and feeds `/schemas/hcl.schema.json`
/// unchanged. These lines drop internal stage, mode, and type names for the reference page.
/// Blocks without an entry use the schema summary.
const BLOCK_SUMMARIES: &[(&str, &str)] = &[
    (
        "workspace",
        "Portfolio-wide execution defaults. Also accepted as `portfolio`.",
    ),
    (
        "input",
        "Typed strategy input parameter. Also accepted as `var`.",
    ),
    (
        "locals",
        "Pure constant bindings evaluated at compile time.",
    ),
    (
        "asset",
        "Declares an ERC-20 or native asset on a specific chain.",
    ),
    (
        "module",
        "Imports a protocol or template module pinned by its SHA-256 digest.",
    ),
    (
        "contract",
        "Onchain contract binding pinned by a JSON ABI, runtime bytecode, or a verified hash.",
    ),
    (
        "protocol",
        "Declares a protocol: its archetype, chains, receipt standard, and yield kinds.",
    ),
    (
        "discovery",
        "RPC-only pool and market discovery hints nested in a `protocol` block.",
    ),
    (
        "risk_mandate",
        "Fail-closed execution guardrail for allowed chains and protocols, slippage, drain cap, \
         and borrow authority.",
    ),
    (
        "read",
        "Reads a `view` or `pure` function over RPC at a pinned block during planning.",
    ),
    (
        "position",
        "Declares a DeFi position. Positions can nest, composed by receipt standard.",
    ),
    (
        "use",
        "Instantiates a declared `template`. Set `template` to its name and pass parameters \
         as attributes or inside `params`.",
    ),
    (
        "output",
        "Named strategy output exported in plan and simulation reports.",
    ),
    (
        "withdraw",
        "Redeem shares or unwind a position back toward its underlying or base assets.",
    ),
    (
        "swap",
        "Swap assets through the local convex multi-hop router or an opt-in verified external quote.",
    ),
    (
        "claim",
        "Claim protocol incentives or gauge rewards, with an optional sweep into the base currency.",
    ),
    (
        "borrow",
        "Borrow a debt asset within the risk mandate's borrow authority and health band.",
    ),
    (
        "bridge",
        "Cross-chain asset transfer that adds an explicit async boundary checkpoint.",
    ),
    (
        "call",
        "Typed ABI contract call such as `contract::fn(...)`, or a policy-gated raw calldata call.",
    ),
    (
        "account",
        "Schema 2.0.0 holder account. EOA accounts (`kind = \"eoa\"`) are supported; Safe accounts (`kind = \"safe\"`, `submitter`) and other non-EOA kinds are **Reserved / Planned** (rejected by current compiler with `E1208`).",
    ),
    (
        "recipient",
        "**Reserved / Planned** (rejected by current compiler with `E1212`). Schema 2.0.0 external address a compound policy may pay when listed with an outflow cap.",
    ),
    (
        "policy",
        "**Reserved / Planned** (rejected by current compiler with `E1212`). Schema 2.0.0 top-level compound policy (`policy \"compound\" \"name\"`) attached to positions via `compound`.",
    ),
    (
        "compound",
        "**Reserved / Planned** (rejected by current compiler with `E1212`). Nested inside a schema 2.0.0 `position` to attach a compound policy by reference or declare one inline.",
    ),
    (
        "trigger",
        "**Reserved / Planned** (rejected by current compiler with `E1212` as part of `policy` or `compound`). Defines when a compound policy is due (`mode = \"threshold_optimal\"`).",
    ),
    (
        "distribute",
        "**Reserved / Planned** (rejected by current compiler with `E1212` as part of `policy` or `compound`). One leg of a compound policy: a share of proceeds and its destination.",
    ),
    (
        "outflow_cap",
        "**Reserved / Planned** (rejected by current compiler with `E1212`). Caps what a `risk_mandate` lets a policy pay one recipient in one asset per period.",
    ),
];

fn block_summary(spec: &BlockSchemaSpec) -> String {
    BLOCK_SUMMARIES
        .iter()
        .find(|(kind, _)| *kind == spec.kind)
        .map_or_else(
            || mdx_escape_cell(spec.summary),
            |(_, summary)| (*summary).to_owned(),
        )
}

/// Joins literal names as "`a`, `b`, and `c`".
fn and_list(names: &[&str]) -> String {
    let spans: Vec<String> = names.iter().map(|n| format!("`{n}`")).collect();
    match spans.as_slice() {
        [] => String::new(),
        [one] => one.clone(),
        [first, second] => format!("{first} and {second}"),
        [init @ .., last] => format!("{}, and {last}", init.join(", ")),
    }
}

/// Attributes every block in `specs` allows, in the first block's order. Empty for fewer than
/// three blocks, or when they share at most one attribute, so short sections stay self-contained.
fn shared_attrs<'a>(specs: &[&'a BlockSchemaSpec]) -> Vec<&'a str> {
    let Some(first) = specs.first() else {
        return Vec::new();
    };
    if specs.len() < 3 {
        return Vec::new();
    }
    let shared: Vec<&str> = first
        .allowed_attrs
        .iter()
        .copied()
        .filter(|a| specs.iter().all(|s| s.allowed_attrs.contains(a)))
        .collect();
    if shared.len() > 1 { shared } else { Vec::new() }
}

/// Writes one `### kind` section. Attributes in `shared` are listed once in the section intro.
fn push_block(out: &mut String, spec: &BlockSchemaSpec, shared: &[&str]) {
    let _ = write!(out, "### {}\n\n{}\n\n", spec.kind, block_summary(spec));
    let own: Vec<&str> = spec
        .allowed_attrs
        .iter()
        .copied()
        .filter(|a| !shared.contains(a))
        .collect();
    if spec.allowed_attrs.is_empty() {
        out.push_str("Attributes: any name.\n\n");
    } else if own.is_empty() {
        out.push_str("Attributes: only the shared ones above.\n\n");
    } else {
        let attrs = own
            .iter()
            .map(|a| format!("`{a}`"))
            .collect::<Vec<_>>()
            .join(", ");
        let _ = write!(out, "Attributes: {attrs}.\n\n");
    }
}

fn emit_hcl_blocks_mdx(files: &mut GeneratedFiles) {
    let mut out = page_frontmatter(
        "HCL Blocks",
        Some("Every block the hpm HCL compiler accepts, with the attributes each block allows."),
        SearchIndexing::Indexed,
    );
    let _ = write!(
        out,
        "import {{ StaticAssetLink }} from '../../../../src/components/RustdocLink'\n\n\
         # HCL Blocks\n\n\
         Each block lists the attributes the compiler allows. Any other attribute fails compilation with `{unknown_attr}`.\n\n\
         Machine-readable schema: <StaticAssetLink path=\"/schemas/hcl.schema.json\">`/schemas/hcl.schema.json`</StaticAssetLink>\n\n",
        unknown_attr = DiagCode::E1002.as_str(),
    );

    for (cat, heading, noun) in BLOCK_SECTIONS {
        let specs: Vec<&BlockSchemaSpec> =
            BLOCK_SCHEMAS.iter().filter(|s| s.category == cat).collect();
        if specs.is_empty() {
            continue;
        }
        let _ = write!(out, "## {heading}\n\n");
        let shared = shared_attrs(&specs);
        if !shared.is_empty() {
            let _ = write!(
                out,
                "Every {noun} block also accepts {}.\n\n",
                and_list(&shared)
            );
        }
        for spec in specs {
            push_block(&mut out, spec, &shared);
        }
    }
    let other: Vec<&BlockSchemaSpec> = BLOCK_SCHEMAS
        .iter()
        .filter(|s| BLOCK_SECTIONS.iter().all(|(cat, _, _)| *cat != s.category))
        .collect();
    if !other.is_empty() {
        out.push_str("## Other blocks\n\n");
        for spec in other {
            push_block(&mut out, spec, &[]);
        }
    }

    out.push_str(
        "## Limits\n\n\
         | Limit | Value | Diagnostic |\n\
         | :--- | ---: | :--- |\n",
    );
    for (limit, value, code) in [
        (
            "Template nesting depth",
            MAX_TEMPLATE_DEPTH,
            DiagCode::E2012,
        ),
        (
            "Nodes emitted by template expansion",
            MAX_EXPANDED_NODES,
            DiagCode::E2012,
        ),
        (
            // Key cells stay plain text: one literal among words would make the docs theme
            // read this table as literal-keyed records on phones (`docs check` step 10).
            "Items in one comprehension",
            MAX_COMPREHENSION_ITEMS,
            DiagCode::E2013,
        ),
    ] {
        let _ = writeln!(
            out,
            "| {limit} | {} | `{}` |",
            group_thousands(value),
            code.as_str()
        );
    }
    out.push_str("\nGenerated from the HCL compiler's block schema.\n");

    files.insert(String::from("docs/pages/reference/hcl/index.mdx"), out);
}

/// Builtin groups in page order: (section heading, intro sentence shared by the group or `""`,
/// builtin names). Builtins missing here are still listed, under "Other builtins".
const BUILTIN_GROUPS: [(&str, &str, &[&str]); 4] = [
    ("Amounts and units", "", &["units", "raw", "bps"]),
    (
        "Integer math",
        "Quantity operands must share the same asset.",
        &[
            "add",
            "sub",
            "mul_div_down",
            "mul_div_up",
            "apply_bps_down",
            "apply_bps_up",
            "min",
            "max",
            "isqrt",
        ],
    ),
    (
        "Parsing and validation",
        "",
        &["address", "bytes", "bytes32", "tick"],
    ),
    (
        "Compounding",
        "",
        &[
            "compound_apy_bps",
            "optimal_compound_cadence",
            "plan_compound_sweep",
        ],
    ),
];

const CONST_STAGE: &str = "Stage 0 (Const)";

/// Whether each builtin states its stage (only needed once builtins stop sharing Stage 0).
#[derive(Clone, Copy, PartialEq, Eq)]
enum StageNote {
    Shared,
    PerBuiltin,
}

/// Reader-facing builtin summaries keyed by `BuiltinSpec::name`, with the same role as
/// [`BLOCK_SUMMARIES`]. Builtins without an entry use the registry summary.
const BUILTIN_SUMMARIES: &[(&str, &str)] = &[
    (
        "units",
        "Scales an exact decimal string to the asset's smallest units. Rejects excess precision.",
    ),
    (
        "raw",
        "Parses an exact decimal or `0x` hex integer into a Uint256, \
         or into an asset-tagged Quantity when an asset is given.",
    ),
    ("add", "Checked 256-bit addition."),
    ("sub", "Checked 256-bit subtraction. Fails on underflow."),
    (
        "mul_div_down",
        "Computes `floor(a * b / denom)` with a 512-bit intermediate.",
    ),
    (
        "mul_div_up",
        "Computes `ceil(a * b / denom)` with a 512-bit intermediate.",
    ),
    (
        "apply_bps_down",
        "Applies a basis-point multiplier, rounded down: `floor(amount * bps / 10_000)`.",
    ),
    (
        "apply_bps_up",
        "Applies a basis-point multiplier, rounded up: `ceil(amount * bps / 10_000)`.",
    ),
    ("min", "Returns the smaller operand."),
    ("max", "Returns the larger operand."),
    (
        "address",
        "Parses and validates a `0x`-prefixed, EIP-55 checksummed EVM address.",
    ),
    (
        "bytes",
        "Parses an even-length `0x`-prefixed hex byte string.",
    ),
    (
        "bytes32",
        "Parses a 32-byte `0x` hex word, such as a codehash, pool id, or salt.",
    ),
    (
        "tick",
        "Validates a Uniswap v3 or Slipstream CLMM tick within `-887_272..=887_272`.",
    ),
    (
        "optimal_compound_cadence",
        "Finds the yearly compounding cadence that maximizes net yield, in integer math. \
         Returns a map with keys such as `optimal_compounds_per_year`, `optimal_interval_hours`, \
         and `optimal_net_apy_bps`.",
    ),
    (
        "plan_compound_sweep",
        "Splits a reward pool across target legs. `strategy_mode` is one of \
         `underweight_rebalance`, `proportional`, `highest_apy`, or `per_position`.\n\n\
         Each leg is an object with `id`, `current_value`, and `target_weight_bps`, \
         plus optional `max_weight_bps` and `net_apy_bps`. \
         The result map includes `allocations` keyed by leg `id`, `total_allocated`, \
         and an `execute` flag.",
    ),
];

fn builtin_summary(spec: &BuiltinSpec) -> String {
    BUILTIN_SUMMARIES
        .iter()
        .find(|(name, _)| *name == spec.name)
        .map_or_else(
            || mdx_escape_cell(spec.summary),
            |(_, summary)| (*summary).to_owned(),
        )
}

/// Longest signature kept on one line: what a 320px phone shows of a code block, measured on
/// `/reference/hcl/builtins` (13px mono at 7.88px per character, after Vocs' 17px line padding on
/// each side). So no signature scrolls on a phone and hides its return type, every builtin with
/// several parameters reads the same way, one parameter per line, and the longest line of any
/// block today (`) -> Uint256 | Quantity<AssetId>`) has 32 characters.
const MAX_SIGNATURE_LINE: usize = 36;

/// The bracket that closes `open`.
const fn closing_bracket(open: char) -> char {
    match open {
        '(' => ')',
        '[' => ']',
        _ => '>',
    }
}

/// `name(p1, p2)` -> `(name, [p1, p2])`, splitting on commas outside `()`, `[]` and generic `<>`.
/// A `<` opens a generic only right after an identifier (`Quantity<AssetId>`), and a `>` closes
/// one only while a generic is open, so `->`, `>=` and `a < b` are plain text. `None` when the
/// signature has no `name(…)` shape. Fails on unbalanced or mismatched brackets.
fn signature_parts(signature: &str) -> Result<Option<(&str, Vec<&str>)>, String> {
    let Some((name, rest)) = signature.split_once('(') else {
        return Ok(None);
    };
    let Some(inner) = rest.strip_suffix(')') else {
        return Ok(None);
    };
    let name = name.trim();
    let unbalanced = |ch: char| format!("builtin `{name}`: unbalanced `{ch}` in `{signature}`");
    let mut open: Vec<char> = Vec::new();
    let mut params = Vec::new();
    let mut start = 0_usize;
    let mut prev = ' ';
    for (idx, ch) in inner.char_indices() {
        match ch {
            '(' | '[' => open.push(ch),
            '<' if prev.is_ascii_alphanumeric() || prev == '_' => open.push(ch),
            '>' if open.last() == Some(&'<') => {
                open.pop();
            }
            ')' | ']' => {
                if open.pop().map(closing_bracket) != Some(ch) {
                    return Err(unbalanced(ch));
                }
            }
            ',' if open.is_empty() => {
                params.push(inner.get(start..idx).unwrap_or("").trim());
                start = idx.saturating_add(1);
            }
            _ => {}
        }
        prev = ch;
    }
    if !open.is_empty() {
        return Err(format!(
            "builtin `{name}`: unclosed bracket in `{signature}`"
        ));
    }
    params.push(inner.get(start..).unwrap_or("").trim());
    Ok(Some((name, params)))
}

/// A builtin's signature as a `text` code block. Signatures longer than
/// [`MAX_SIGNATURE_LINE`] put one parameter per line, rustfmt style, so no literal ever has to
/// wrap.
fn signature_block(signature: &str, return_type: &str) -> Result<String, String> {
    let one_line = format!("{signature} -> {return_type}");
    let parts = signature_parts(signature)?;
    let body = match parts {
        Some((name, params))
            if one_line.chars().count() > MAX_SIGNATURE_LINE && params.len() >= 2 =>
        {
            let mut wrapped = format!("{name}(\n");
            for param in params {
                let _ = writeln!(wrapped, "    {param},");
            }
            let _ = write!(wrapped, ") -> {return_type}");
            wrapped
        }
        _ => one_line,
    };
    Ok(format!("```text\n{body}\n```\n\n"))
}

fn push_builtin(out: &mut String, spec: &BuiltinSpec, stage_note: StageNote) -> Result<(), String> {
    let _ = write!(
        out,
        "### {}\n\n{}{}\n\n",
        spec.name,
        signature_block(spec.signature, spec.return_type)?,
        builtin_summary(spec)
    );
    if stage_note == StageNote::PerBuiltin {
        let _ = write!(out, "Stage: {}.\n\n", mdx_escape_cell(spec.stage));
    }
    Ok(())
}

fn emit_hcl_builtins_mdx(files: &mut GeneratedFiles) -> Result<(), String> {
    let stage_note = if BUILTIN_SPECS.iter().all(|b| b.stage == CONST_STAGE) {
        StageNote::Shared
    } else {
        StageNote::PerBuiltin
    };

    let mut out = String::with_capacity(6144);
    out.push_str(&page_frontmatter(
        "HCL Builtins",
        Some(
            "Pure builtin functions for exact integer math, asset units, hex values, and compounding in hpm strategies.",
        ),
        SearchIndexing::Indexed,
    ));
    out.push_str(
        "import { StaticAssetLink } from '../../../../src/components/RustdocLink'\n\n\
         # HCL Builtins\n\n",
    );
    if stage_note == StageNote::Shared {
        out.push_str("Every builtin is pure and runs at compile time. ");
    }
    out.push_str(
        "Arithmetic is checked and integer-only, with no floating point.\n\n\
         Machine-readable schema: <StaticAssetLink path=\"/schemas/hcl.schema.json\">`/schemas/hcl.schema.json`</StaticAssetLink>\n\n",
    );

    for (heading, intro, names) in BUILTIN_GROUPS {
        let specs: Vec<&BuiltinSpec> = BUILTIN_SPECS
            .iter()
            .filter(|b| names.contains(&b.name))
            .collect();
        if specs.is_empty() {
            continue;
        }
        let _ = write!(out, "## {heading}\n\n");
        if !intro.is_empty() {
            let _ = write!(out, "{intro}\n\n");
        }
        for spec in specs {
            push_builtin(&mut out, spec, stage_note)?;
        }
    }
    let other: Vec<&BuiltinSpec> = BUILTIN_SPECS
        .iter()
        .filter(|b| {
            BUILTIN_GROUPS
                .iter()
                .all(|(_, _, names)| !names.contains(&b.name))
        })
        .collect();
    if !other.is_empty() {
        out.push_str("## Other builtins\n\n");
        for spec in other {
            push_builtin(&mut out, spec, stage_note)?;
        }
    }
    out.push_str("Generated from the HCL compiler's builtin registry.\n");

    files.insert(String::from("docs/pages/reference/hcl/builtins.mdx"), out);
    Ok(())
}

/// Diagnostic categories in page order: (`DiagCode::category`, section heading).
const DIAG_SECTIONS: [(&str, &str); 9] = [
    ("Parse & Lex", "Parsing"),
    ("Schema", "Schema"),
    ("Resolution & Templates", "Resolution and templates"),
    ("Types, ABI & Contracts", "Types, ABIs, and contracts"),
    (
        "Stage, Availability & Effects",
        "Stages, availability, and effects",
    ),
    ("Risk Mandate & Policy", "Risk mandate and policy"),
    ("Offchain Runtime & Routing", "Offchain runtime and routing"),
    ("Simulation & Fork Proofs", "Simulation and fork proofs"),
    ("I/O, CLI & Execution", "I/O, CLI, and execution"),
];

/// Reader-facing diagnostic summaries keyed by `DiagCode::as_str`, with the same role as
/// [`BLOCK_SUMMARIES`]: `/schemas/diagnostics.json` keeps the registry wording verbatim, while these
/// lines replace internal type names with plain language on the reference page. They are Markdown
/// and are not escaped, so `<` and `{` may only appear inside code spans.
const DIAG_SUMMARIES: &[(&str, &str)] = &[
    (
        "E0102",
        "Unquoted integer above `u64::MAX`; quote it or use `units()` / `raw()`.",
    ),
    (
        "E3020",
        "Values of different assets mixed in arithmetic or composition.",
    ),
    (
        "E4002",
        "Compile-time math applied to a value only known during the transaction.",
    ),
    (
        "E4003",
        "Offchain snapshot read depends on a value only known during the transaction.",
    ),
    (
        "E4005",
        "The selected execution backend lacks a capability the plan needs, \
         such as passing one call's return value into another.",
    ),
    (
        "E4007",
        "A value available only after a receipt is used inside an atomic batch, \
         or a call result is used outside its batch.",
    ),
    (
        "E4021",
        "`router = \"one_inch_v6\"` needs explicit opt-in with `hpm plan --compare-1inch`; \
         otherwise use `router = \"convex\"`.",
    ),
    (
        "E5002",
        "A borrow is not allowed by the risk mandate, for example under `borrow = \"forbidden\"`.",
    ),
    (
        "E5005",
        "Raw calldata is not allowed by the current risk mandate.",
    ),
    (
        "E6001",
        "A required observation is unknown, unavailable, or too stale to accept.",
    ),
];

fn diag_summary(code: DiagCode) -> String {
    DIAG_SUMMARIES
        .iter()
        .find(|(c, _)| *c == code.as_str())
        .map_or_else(
            || mdx_escape_cell(code.summary()),
            |(_, summary)| (*summary).to_owned(),
        )
}

const fn severity_label(severity: Severity) -> &'static str {
    match severity {
        Severity::Error => "error",
        Severity::Warning => "warning",
        Severity::Note => "note",
    }
}

/// True when every code's prefix letter already states its default severity (`E` error, `W` warning).
fn prefix_matches_severity(code: DiagCode) -> bool {
    match code.default_severity() {
        Severity::Error => code.as_str().starts_with('E'),
        Severity::Warning => code.as_str().starts_with('W'),
        Severity::Note => false,
    }
}

/// Schema whose codes the diagnostics page lists under a rollout banner until DS-6.
const ROLLOUT_SCHEMA: DiagSchema = DiagSchema::V2;

/// Status label of the rollout banner (design §5.12 "Docs").
const ROLLOUT_BANNER: &str = "Schema 2.0.0, rolling out in DS-1 to DS-4b";

/// True when some code's prefix letter does not state its default severity, so tables need a
/// severity column.
fn shows_severity() -> bool {
    !DiagCode::ALL.iter().all(|&c| prefix_matches_severity(c))
}

fn emit_hcl_diagnostics_mdx(files: &mut GeneratedFiles) {
    let (rolling_out, released): (Vec<DiagCode>, Vec<DiagCode>) = DiagCode::ALL
        .iter()
        .partition(|c| c.since_schema() == ROLLOUT_SCHEMA);

    let mut out = String::with_capacity(16_384);
    out.push_str(&page_frontmatter(
        "Diagnostic Codes",
        Some("Every hpm diagnostic code with a short summary, grouped by category."),
        SearchIndexing::Indexed,
    ));
    out.push_str(
        "import { StaticAssetLink, StatusPill } from '../../../../src/components/RustdocLink'\n\n\
         # Diagnostic Codes\n\n",
    );
    if shows_severity() {
        out.push_str("Each code lists its default severity.\n\n");
    } else {
        out.push_str(
            "By default, codes starting with `E` are errors and codes starting with `W` are warnings.\n\n",
        );
    }
    out.push_str(
        "Machine-readable registry: <StaticAssetLink path=\"/schemas/diagnostics.json\">`/schemas/diagnostics.json`</StaticAssetLink>\n",
    );
    push_diag_sections(&mut out, &released, "##");

    if !rolling_out.is_empty() {
        let schema = ROLLOUT_SCHEMA.as_str();
        let _ = write!(
            out,
            "\n## Schema {schema}\n\n\
             <StatusPill kind=\"roadmap\" label=\"{ROLLOUT_BANNER}\" />\n\n\
             These codes apply to desired-state strategies (`schema_version = \"{schema}\"`). \
             Each one is reported once the part of schema {schema} that checks it ships.\n",
        );
        push_diag_sections(&mut out, &rolling_out, "###");
    }
    out.push_str("\nGenerated from the diagnostic code registry.\n");

    files.insert(
        String::from("docs/pages/reference/hcl/diagnostics.mdx"),
        out,
    );
}

/// Appends one `{level} {heading}` table per category, in [`DIAG_SECTIONS`] order, then any
/// category the page does not know yet.
fn push_diag_sections(out: &mut String, codes: &[DiagCode], level: &str) {
    let show_severity = shows_severity();
    let mut grouped: BTreeMap<&'static str, Vec<DiagCode>> = BTreeMap::new();
    for &code in codes {
        grouped.entry(code.category()).or_default().push(code);
    }
    let known = DIAG_SECTIONS
        .iter()
        .filter_map(|&(cat, heading)| Some((heading.to_owned(), grouped.get(cat)?)));
    let unknown = grouped
        .iter()
        .filter(|(cat, _)| DIAG_SECTIONS.iter().all(|(known, _)| known != *cat))
        .map(|(cat, codes)| (mdx_escape_cell(cat), codes));
    for (heading, codes) in known.chain(unknown) {
        let _ = writeln!(out, "\n{level} {heading}\n");
        if show_severity {
            out.push_str("| Code | Severity | Summary |\n| :--- | :--- | :--- |\n");
        } else {
            out.push_str("| Code | Summary |\n| :--- | :--- |\n");
        }
        for &code in codes {
            let severity = if show_severity {
                format!(" {} |", severity_label(code.default_severity()))
            } else {
                String::new()
            };
            let _ = writeln!(
                out,
                "| `{}` |{severity} {} |",
                code.as_str(),
                diag_summary(code)
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn render() -> GeneratedFiles {
        let mut files = GeneratedFiles::new();
        generate(&mut files).expect("HCL reference renders");
        files
    }

    /// Returns the text of the `### {heading}` section, up to the next heading.
    fn section<'a>(page: &'a str, heading: &str) -> &'a str {
        let marker = format!("\n### {heading}\n");
        let start = page
            .find(&marker)
            .map_or(page.len(), |i| i.saturating_add(1));
        let body = page.get(start..).unwrap_or("");
        let end = body
            .get(1..)
            .and_then(|rest| rest.find("\n#"))
            .map_or(body.len(), |i| i.saturating_add(1));
        body.get(..end).unwrap_or("")
    }

    /// Returns the intro of the `## {heading}` section, up to its first `###` block.
    fn category_intro<'a>(page: &'a str, heading: &str) -> &'a str {
        let marker = format!("\n## {heading}\n");
        let Some(start) = page.find(&marker) else {
            return "";
        };
        let body = page.get(start.saturating_add(marker.len())..).unwrap_or("");
        let end = body.find("\n#").unwrap_or(body.len());
        body.get(..end).unwrap_or("")
    }

    #[test]
    fn blocks_page_lists_every_block_attribute_and_limit() {
        let files = render();
        let page = files
            .get("docs/pages/reference/hcl/index.mdx")
            .expect("blocks page generated");
        for spec in BLOCK_SCHEMAS {
            let body = section(page, spec.kind);
            assert!(!body.is_empty(), "blocks page misses block `{}`", spec.kind);
            let intro = BLOCK_SECTIONS
                .iter()
                .find(|(cat, _, _)| *cat == spec.category)
                .map_or("", |(_, heading, _)| category_intro(page, heading));
            for attr in spec.allowed_attrs {
                let span = format!("`{attr}`");
                assert!(
                    body.contains(&span)
                        || (intro.contains("also accepts") && intro.contains(&span)),
                    "block `{}` misses attribute `{attr}`",
                    spec.kind
                );
            }
        }
        let actions = category_intro(page, "Action blocks");
        for attr in ["backend", "atomic_batch", "batch", "mandate", "when"] {
            assert!(
                actions.contains(&format!("`{attr}`")),
                "shared action attribute `{attr}` belongs in the section intro"
            );
            assert!(
                !section(page, "deposit").contains(&format!("`{attr}`")),
                "shared action attribute `{attr}` is repeated under deposit"
            );
        }
        for limit in [
            MAX_TEMPLATE_DEPTH,
            MAX_EXPANDED_NODES,
            MAX_COMPREHENSION_ITEMS,
        ] {
            assert!(
                page.contains(&format!("| {} |", group_thousands(limit))),
                "blocks page misses limit {limit}"
            );
        }
    }

    #[test]
    fn builtins_page_lists_every_builtin_and_groups_are_current() {
        let files = render();
        let page = files
            .get("docs/pages/reference/hcl/builtins.mdx")
            .expect("builtins page generated");
        for spec in BUILTIN_SPECS {
            let body = section(page, spec.name);
            let block = signature_block(spec.signature, spec.return_type)
                .expect("builtin signatures are balanced");
            assert!(
                body.contains(&block),
                "builtins page misses the signature of `{}`",
                spec.name
            );
        }
        for (heading, _, names) in BUILTIN_GROUPS {
            for name in names {
                assert!(
                    BUILTIN_SPECS.iter().any(|b| b.name == *name),
                    "stale builtin `{name}` in group {heading}"
                );
            }
        }
    }

    #[test]
    fn diagnostics_page_lists_every_code_and_sections_are_current() {
        let files = render();
        let page = files
            .get("docs/pages/reference/hcl/diagnostics.mdx")
            .expect("diagnostics page generated");
        for code in DiagCode::ALL {
            assert!(
                page.contains(&format!("| `{}` |", code.as_str())),
                "diagnostics page misses {}",
                code.as_str()
            );
        }
        for (code, summary) in DIAG_SUMMARIES {
            assert!(
                page.contains(&format!("| `{code}` | {summary} |")),
                "diagnostics page misses the plain summary for {code}"
            );
        }
        for (cat, _) in DIAG_SECTIONS {
            assert!(
                DiagCode::ALL.iter().any(|c| c.category() == cat),
                "stale diagnostic category `{cat}`"
            );
        }
    }

    #[test]
    fn diagnostics_page_lists_schema_v2_codes_under_the_rollout_banner() {
        let files = render();
        let page = files
            .get("docs/pages/reference/hcl/diagnostics.mdx")
            .expect("diagnostics page generated");
        let (released, rolling_out) = page
            .split_once(&format!("\n## Schema {}\n", ROLLOUT_SCHEMA.as_str()))
            .expect("rollout section");
        assert!(
            rolling_out.contains(&format!(
                "<StatusPill kind=\"roadmap\" label=\"{ROLLOUT_BANNER}\" />"
            )),
            "rollout banner"
        );
        assert!(
            page.contains("import { StaticAssetLink, StatusPill }"),
            "banner component imported"
        );
        assert!(
            !rolling_out.contains("\n## "),
            "rollout categories nest under the banner"
        );
        for code in DiagCode::ALL {
            let row = format!("| `{}` |", code.as_str());
            let in_rollout = code.since_schema() == ROLLOUT_SCHEMA;
            assert_eq!(rolling_out.contains(&row), in_rollout, "{code} placement");
            assert_eq!(released.contains(&row), !in_rollout, "{code} placement");
        }
    }

    #[test]
    fn diagnostics_json_marks_the_schema_of_every_code() {
        let files = render();
        let doc: Value = serde_json::from_str(
            files
                .get("docs/public/schemas/diagnostics.json")
                .expect("diagnostics.json generated"),
        )
        .expect("valid JSON");
        let entries = doc
            .get("diagnostics")
            .and_then(Value::as_array)
            .expect("diagnostics array");
        assert_eq!(doc.get("count"), Some(&json!(DiagCode::ALL.len())), "count");
        assert_eq!(entries.len(), DiagCode::ALL.len(), "one entry per code");
        for (entry, code) in entries.iter().zip(DiagCode::ALL) {
            assert_eq!(
                entry.get("code"),
                Some(&json!(code.as_str())),
                "registry order"
            );
            assert_eq!(
                entry.get("since_schema"),
                Some(&json!(code.since_schema().as_str())),
                "{code}"
            );
        }
    }

    #[test]
    fn hcl_pages_have_plain_titles_and_headings() {
        for (path, content) in &render() {
            if !path.starts_with("docs/pages/") {
                continue;
            }
            let title = content
                .lines()
                .find_map(|l| l.strip_prefix("title: "))
                .expect("frontmatter title");
            assert!(
                content.contains(&format!("\n# {title}\n")),
                "{path}: h1 must match the title `{title}`"
            );
            for line in content.lines() {
                if let Some(desc) = line.strip_prefix("description: ") {
                    assert!(desc.chars().count() <= 160, "{path}: description too long");
                }
                if line.starts_with('#') {
                    assert!(
                        !line.contains(['`', '(']),
                        "{path}: heading has code or parentheses: {line}"
                    );
                }
                for (idx, span) in line.split('`').enumerate() {
                    assert!(
                        idx % 2 == 0 || !span.contains("&lt;") && !span.contains("\\{"),
                        "{path}: HTML entity or MDX escape inside a code span renders literally: {line}"
                    );
                }
            }
        }
    }

    #[test]
    fn summary_overrides_target_live_blocks_and_builtins() {
        for (kind, _) in BLOCK_SUMMARIES {
            assert!(
                BLOCK_SCHEMAS.iter().any(|s| s.kind == *kind),
                "stale block summary override `{kind}`"
            );
        }
        for (name, _) in BUILTIN_SUMMARIES {
            assert!(
                BUILTIN_SPECS.iter().any(|b| b.name == *name),
                "stale builtin summary override `{name}`"
            );
        }
        for (code, summary) in DIAG_SUMMARIES {
            assert!(
                DiagCode::ALL.iter().any(|c| c.as_str() == *code),
                "stale diagnostic summary override `{code}`"
            );
            assert!(
                !summary.contains('|'),
                "diagnostic summary override `{code}` breaks its table row"
            );
            for (idx, part) in summary.split('`').enumerate() {
                assert!(
                    idx % 2 == 1 || !part.contains(['<', '>', '{', '}']),
                    "diagnostic summary override `{code}` needs `<` or `{{` inside a code span"
                );
            }
        }
    }

    #[test]
    fn diagnostics_prose_omits_internal_type_names() {
        const INTERNAL: [&str; 7] = [
            "::",
            "Stage",
            "RiskMandate",
            "AfterReceipt",
            "InTx",
            "AssetId",
            "Transaction",
        ];
        let files = render();
        let page = files
            .get("docs/pages/reference/hcl/diagnostics.mdx")
            .expect("diagnostics page generated");
        for line in page.lines().filter(|l| l.starts_with("| `")) {
            let prose: String = line
                .split('`')
                .enumerate()
                .filter(|(idx, _)| idx % 2 == 0)
                .map(|(_, part)| part)
                .collect();
            for term in INTERNAL {
                assert!(
                    !prose.contains(term),
                    "diagnostics row still says `{term}`: {line}"
                );
            }
            assert!(
                !line.contains("--allow-external-quote"),
                "diagnostics row names a flag no command has: {line}"
            );
        }
    }

    #[test]
    fn hcl_reference_prose_omits_internal_names() {
        const INTERNAL: [&str; 9] = [
            "Stage-0",
            "Stage-1",
            "Mode A",
            "Mode B",
            "Mode C",
            "RiskMandate",
            "AsyncBoundary",
            "hpm-kernel",
            "zero floats",
        ];
        let files = render();
        for path in [
            "docs/pages/reference/hcl/index.mdx",
            "docs/pages/reference/hcl/builtins.mdx",
        ] {
            let content = files.get(path).expect("HCL reference page generated");
            for term in INTERNAL {
                assert!(!content.contains(term), "{path} still says `{term}`");
            }
        }
    }

    #[test]
    fn signature_block_wraps_only_long_signatures() {
        assert_eq!(
            signature_block("bps(value: uint)", "Bps").expect("short signature"),
            "```text\nbps(value: uint) -> Bps\n```\n\n",
            "a short signature stays on one line"
        );
        assert_eq!(
            signature_block(
                "plan(reward_pool, marginal_deposit_gas, max_fee_drag_bps, max_recipients, f(a, b))",
                "Map<K, V>"
            )
            .expect("long signature"),
            "```text\nplan(\n    reward_pool,\n    marginal_deposit_gas,\n    max_fee_drag_bps,\n    max_recipients,\n    f(a, b),\n) -> Map<K, V>\n```\n\n",
            "a long signature puts one top-level parameter per line"
        );
        let long_single = format!("only({})", "x".repeat(100));
        assert_eq!(
            signature_block(&long_single, "Map").expect("one parameter"),
            format!("```text\n{long_single} -> Map\n```\n\n"),
            "a single parameter is never split"
        );
        let at_limit = format!("f({}, b)", "a".repeat(MAX_SIGNATURE_LINE - 11));
        assert_eq!(
            signature_block(&at_limit, "R").expect("at the limit"),
            format!("```text\n{at_limit} -> R\n```\n\n"),
            "a signature of exactly MAX_SIGNATURE_LINE characters stays on one line"
        );
        let over = format!("f({}, b)", "a".repeat(MAX_SIGNATURE_LINE - 10));
        assert_eq!(
            signature_block(&over, "R").expect("over the limit"),
            format!(
                "```text\nf(\n    {},\n    b,\n) -> R\n```\n\n",
                "a".repeat(MAX_SIGNATURE_LINE - 10)
            ),
            "one character more wraps"
        );
    }

    #[test]
    fn every_builtin_signature_fits_a_phone_line() {
        for spec in BUILTIN_SPECS {
            let block = signature_block(spec.signature, spec.return_type)
                .expect("builtin signatures are balanced");
            for line in block.lines().filter(|line| !line.starts_with("```")) {
                assert!(
                    line.chars().count() <= MAX_SIGNATURE_LINE,
                    "`{}`: `{line}` is longer than a phone shows",
                    spec.name
                );
            }
        }
    }

    #[test]
    fn signature_block_rejects_unbalanced_brackets() {
        let err = signature_block("f(a))", "u256").expect_err("stray bracket rejected");
        assert!(err.contains("`f`"), "the error names the builtin: {err}");
        let err = signature_block("f(a, g(b)", "u256").expect_err("unclosed bracket rejected");
        assert!(err.contains("unclosed bracket"), "{err}");
        let err = signature_block("f(a[0), b])", "u256").expect_err("mismatched pair rejected");
        assert!(err.contains("unbalanced `)`"), "{err}");
        let err = signature_block("f(a: Map<K, V), b)", "u256").expect_err("open generic rejected");
        assert!(err.contains("unbalanced `)`"), "{err}");
    }

    #[test]
    fn signature_parts_keep_arrows_and_comparisons_in_one_parameter() {
        assert_eq!(
            signature_parts("apply(f: fn(a) -> b, x)").expect("arrow parses"),
            Some(("apply", vec!["f: fn(a) -> b", "x"])),
            "`->` is not a closing bracket"
        );
        assert_eq!(
            signature_parts("clamp(n >= 1, m <= 2, a < b)").expect("comparisons parse"),
            Some(("clamp", vec!["n >= 1", "m <= 2", "a < b"])),
            "comparisons are plain text"
        );
        assert_eq!(
            signature_parts("units(a: Quantity<AssetId, X>, b: Map<K, V>)")
                .expect("generics parse"),
            Some(("units", vec!["a: Quantity<AssetId, X>", "b: Map<K, V>"])),
            "commas inside generics do not split"
        );
    }

    #[test]
    fn group_thousands_inserts_commas() {
        assert_eq!(group_thousands(0), "0", "zero");
        assert_eq!(group_thousands(16), "16", "two digits");
        assert_eq!(group_thousands(4_096), "4,096", "four digits");
        assert_eq!(group_thousands(65_536), "65,536", "five digits");
        assert_eq!(group_thousands(1_234_567), "1,234,567", "seven digits");
    }

    #[test]
    fn reserved_v2_blocks_are_explicitly_labeled_in_mdx_and_schema() {
        let files = render();
        let page = files
            .get("docs/pages/reference/hcl/index.mdx")
            .expect("blocks page generated");
        let schema: Value = serde_json::from_str(
            files
                .get("docs/public/schemas/hcl.schema.json")
                .expect("hcl.schema.json generated"),
        )
        .expect("valid hcl.schema.json");
        let blocks = schema
            .get("blocks")
            .and_then(Value::as_array)
            .expect("blocks array");

        // `account` supports EOA while explicitly marking Safe / non-EOA as Reserved / Planned (E1208).
        let account_sec = section(page, "account");
        assert!(
            account_sec.contains("Reserved / Planned") && account_sec.contains("`E1208`"),
            "account MDX section must label Safe / non-EOA as Reserved / Planned (E1208): {account_sec}"
        );
        let account_json = blocks
            .iter()
            .find(|b| b.get("kind") == Some(&json!("account")))
            .expect("account schema entry");
        assert_eq!(account_json.get("status"), Some(&json!("partial")));
        assert_eq!(
            account_json.get("reserved_rejected_code"),
            Some(&json!("E1208"))
        );
        let account_summary = account_json
            .get("summary")
            .and_then(Value::as_str)
            .expect("account summary");
        assert!(
            account_summary.contains("Reserved / Planned") && account_summary.contains("E1208"),
            "account JSON summary must mark Safe as Reserved / Planned (E1208): {account_summary}"
        );

        // `recipient`, `policy`, `compound`, `trigger`, `distribute`, `outflow_cap` are Reserved / Planned (E1212).
        for kind in [
            "recipient",
            "policy",
            "compound",
            "trigger",
            "distribute",
            "outflow_cap",
        ] {
            let sec = section(page, kind);
            assert!(
                sec.contains("Reserved / Planned") && sec.contains("`E1212`"),
                "MDX section for `{kind}` must mark Reserved / Planned (`E1212`): {sec}"
            );
            let entry = blocks
                .iter()
                .find(|b| b.get("kind") == Some(&json!(kind)))
                .expect("schema entry");
            assert_eq!(
                entry.get("status"),
                Some(&json!("reserved")),
                "`{kind}` status"
            );
            assert_eq!(
                entry.get("rejected_code"),
                Some(&json!("E1212")),
                "`{kind}` rejected_code"
            );
            let summary = entry
                .get("summary")
                .and_then(Value::as_str)
                .expect("summary");
            assert!(
                summary.contains("Reserved / Planned") && summary.contains("E1212"),
                "JSON summary for `{kind}` must mark Reserved / Planned (E1212): {summary}"
            );
        }
    }
}
