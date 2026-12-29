//! Generates the HCL block/attribute, builtin, and diagnostic reference pages, plus the
//! machine-readable `/schemas/{hcl.schema,diagnostics}.json`, directly from Rust constants.

use std::collections::BTreeMap;

use hpm_domain::diag::DiagSchema;
use hpm_domain::{DiagCode, SCHEMA_VERSION, Severity};
use hpm_hcl::{
    BLOCK_SCHEMAS, BUILTIN_SPECS, BlockSchemaSpec, BuiltinSpec, MAX_COMPREHENSION_ITEMS,
    MAX_EXPANDED_NODES, MAX_TEMPLATE_DEPTH,
};
use serde::Serialize;
use serde::ser::{SerializeSeq as _, Serializer};

use super::{GeneratedFiles, SearchIndexing};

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

/// Alphabetically ordered JSON schema entry for one HCL block (matches `serde_json::Map` key order).
#[derive(Serialize)]
struct BlockSchemaJson<'a> {
    allowed_attrs: &'a [&'a str],
    category: &'a str,
    kind: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    rejected_code: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reserved_rejected_code: Option<&'static str>,
    status: &'static str,
    summary: &'a str,
}

/// Alphabetically ordered JSON schema entry for one HCL builtin.
#[derive(Serialize)]
struct BuiltinSpecJson<'a> {
    name: &'a str,
    return_type: &'a str,
    signature: &'a str,
    stage: &'a str,
    summary: &'a str,
}

/// Alphabetically ordered compiler limit object.
#[derive(Serialize)]
struct HclLimitsJson {
    #[serde(rename = "max_comprehension_items")]
    comprehension_items: usize,
    #[serde(rename = "max_expanded_nodes")]
    expanded_nodes: usize,
    #[serde(rename = "max_template_depth")]
    template_depth: usize,
}

struct BlockSchemasSeq;

impl Serialize for BlockSchemasSeq {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(BLOCK_SCHEMAS.len()))?;
        for spec in BLOCK_SCHEMAS {
            let entry = match block_status(spec.kind) {
                BlockStatus::Supported => BlockSchemaJson {
                    allowed_attrs: spec.allowed_attrs,
                    category: spec.category,
                    kind: spec.kind,
                    rejected_code: None,
                    reserved_rejected_code: None,
                    status: "supported",
                    summary: spec.summary,
                },
                BlockStatus::Partial(code) => BlockSchemaJson {
                    allowed_attrs: spec.allowed_attrs,
                    category: spec.category,
                    kind: spec.kind,
                    rejected_code: None,
                    reserved_rejected_code: Some(code.as_str()),
                    status: "partial",
                    summary: spec.summary,
                },
                BlockStatus::Reserved(code) => BlockSchemaJson {
                    allowed_attrs: spec.allowed_attrs,
                    category: spec.category,
                    kind: spec.kind,
                    rejected_code: Some(code.as_str()),
                    reserved_rejected_code: None,
                    status: "reserved",
                    summary: spec.summary,
                },
            };
            seq.serialize_element(&entry)?;
        }
        seq.end()
    }
}

struct BuiltinSpecsSeq;

impl Serialize for BuiltinSpecsSeq {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(BUILTIN_SPECS.len()))?;
        for b in BUILTIN_SPECS {
            let entry = BuiltinSpecJson {
                name: b.name,
                return_type: b.return_type,
                signature: b.signature,
                stage: b.stage,
                summary: b.summary,
            };
            seq.serialize_element(&entry)?;
        }
        seq.end()
    }
}

/// Alphabetically ordered root document matching `serde_json::Map` key order verbatim.
#[derive(Serialize)]
struct HclSchemaDoc {
    #[serde(rename = "$schema")]
    schema: &'static str,
    async_strategies: &'static [&'static str],
    blocks: BlockSchemasSeq,
    builtins: BuiltinSpecsSeq,
    chains: &'static [&'static str],
    contract_binding_modes: &'static [&'static str],
    execution_backends: &'static [&'static str],
    limits: HclLimitsJson,
    proxy_kinds: &'static [&'static str],
    schema_version: &'static str,
    title: &'static str,
}

const SCHEMA_CHAINS: &[&str] = &["mainnet", "base", "optimism", "arbitrum"];
const SCHEMA_EXECUTION_BACKENDS: &[&str] = &[
    "weiroll",
    "makina",
    "makina_core_v2",
    "makina_medici_v1",
    "makina_x",
    "multicall3",
    "raw",
    "raw_calldata",
];
const SCHEMA_ASYNC_STRATEGIES: &[&str] = &["parallel_pre_async", "sequential_source_first"];
const SCHEMA_CONTRACT_BINDING_MODES: &[&str] = &[
    "JsonAbi (Mode A)",
    "RawBytecode (Mode B)",
    "VerifiedHash (Mode C)",
];
const SCHEMA_PROXY_KINDS: &[&str] = &[
    "none",
    "eip1967",
    "eip1967_beacon",
    "eip1167_clone",
    "compound_mtoken_delegator",
    "compound_unitroller",
    "eip2535_diamond",
    "eip7702_delegated_eoa",
];

fn encode_pretty_json_line<T: Serialize>(
    doc: &T,
    capacity: usize,
    label: &str,
) -> Result<String, String> {
    let mut buf = Vec::with_capacity(capacity);
    serde_json::to_writer_pretty(&mut buf, doc)
        .map_err(|e| format!("failed encoding {label}: {e}"))?;
    buf.push(b'\n');
    String::from_utf8(buf).map_err(|e| format!("non-UTF-8 output encoding {label}: {e}"))
}

fn emit_hcl_schema_json(files: &mut GeneratedFiles) -> Result<(), String> {
    let schema = HclSchemaDoc {
        schema: "https://json-schema.org/draft/2020-12/schema",
        async_strategies: SCHEMA_ASYNC_STRATEGIES,
        blocks: BlockSchemasSeq,
        builtins: BuiltinSpecsSeq,
        chains: SCHEMA_CHAINS,
        contract_binding_modes: SCHEMA_CONTRACT_BINDING_MODES,
        execution_backends: SCHEMA_EXECUTION_BACKENDS,
        limits: HclLimitsJson {
            comprehension_items: MAX_COMPREHENSION_ITEMS,
            expanded_nodes: MAX_EXPANDED_NODES,
            template_depth: MAX_TEMPLATE_DEPTH,
        },
        proxy_kinds: SCHEMA_PROXY_KINDS,
        schema_version: SCHEMA_VERSION,
        title: "HCL Position Manager (hpm) Strategy Language Schema",
    };

    let json_str = encode_pretty_json_line(&schema, 32_768, "hcl.schema.json")?;
    super::insert_unique(
        files,
        String::from("docs/public/schemas/hcl.schema.json"),
        json_str,
    )?;
    Ok(())
}

/// Alphabetically ordered JSON entry for one diagnostic code.
#[derive(Serialize)]
struct DiagnosticEntryJson {
    category: &'static str,
    code: &'static str,
    severity: Severity,
    since_schema: &'static str,
    summary: &'static str,
}

struct DiagnosticsSeq;

impl Serialize for DiagnosticsSeq {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(DiagCode::ALL.len()))?;
        for code in DiagCode::ALL {
            let entry = DiagnosticEntryJson {
                category: code.category(),
                code: code.as_str(),
                severity: code.default_severity(),
                since_schema: code.since_schema().as_str(),
                summary: code.summary(),
            };
            seq.serialize_element(&entry)?;
        }
        seq.end()
    }
}

/// Alphabetically ordered root diagnostics JSON document.
#[derive(Serialize)]
struct DiagnosticsDoc {
    count: usize,
    diagnostics: DiagnosticsSeq,
    schema_version: &'static str,
}

fn emit_diagnostics_json(files: &mut GeneratedFiles) -> Result<(), String> {
    let doc = DiagnosticsDoc {
        count: DiagCode::ALL.len(),
        diagnostics: DiagnosticsSeq,
        schema_version: SCHEMA_VERSION,
    };
    let json_str = encode_pretty_json_line(&doc, 40_960, "diagnostics.json")?;
    files.insert(
        String::from("docs/public/schemas/diagnostics.json"),
        json_str,
    );
    Ok(())
}

/// Appends page frontmatter directly into `out` without allocating an intermediate `String`.
fn push_frontmatter(
    out: &mut String,
    title: &str,
    description: Option<&str>,
    search: SearchIndexing,
) {
    out.push_str("---\ntitle: ");
    out.push_str(title);
    out.push('\n');
    if let Some(description) = description {
        out.push_str("description: ");
        out.push_str(description);
        out.push('\n');
    }
    out.push_str("showAskAi: false\n");
    if matches!(search, SearchIndexing::Unindexed) {
        out.push_str("searchPriority: 0\n");
    }
    out.push_str("---\n\n");
}

/// Escapes inline Markdown table text directly into `out` without allocating.
fn push_mdx_escaped_cell(out: &mut String, raw: &str) {
    let needs_escape = raw
        .bytes()
        .any(|b| matches!(b, b'|' | b'\n' | b'\r' | b'<' | b'>' | b'{' | b'}'));
    if !needs_escape {
        out.push_str(raw);
        return;
    }
    for ch in raw.chars() {
        match ch {
            '|' => out.push_str("\\|"),
            '\n' | '\r' => out.push(' '),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '{' => out.push_str("\\{"),
            '}' => out.push_str("\\}"),
            other => out.push(other),
        }
    }
}

/// Writes `n` with comma thousands separators (`65536` -> `65,536`) directly into `out` with zero
/// heap allocations.
fn push_grouped_thousands(out: &mut String, mut n: usize) {
    if n == 0 {
        out.push('0');
        return;
    }
    let mut digits = [0u8; 24];
    let mut len = 0usize;
    while n > 0 {
        if let Some(slot) = digits.get_mut(len) {
            *slot = b'0'.saturating_add(u8::try_from(n % 10).unwrap_or(0));
            len = len.saturating_add(1);
        }
        n /= 10;
    }
    let mut pos = len;
    while pos > 0 {
        if pos < len && pos.is_multiple_of(3) {
            out.push(',');
        }
        pos = pos.saturating_sub(1);
        if let Some(&b) = digits.get(pos) {
            out.push(char::from(b));
        }
    }
}

/// Formats `n` with comma thousands separators (`65536` -> `65,536`).
#[cfg(test)]
fn group_thousands(n: usize) -> String {
    let mut out = String::with_capacity(28);
    push_grouped_thousands(&mut out, n);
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

fn push_block_summary(out: &mut String, spec: &BlockSchemaSpec) {
    if let Some((_, summary)) = BLOCK_SUMMARIES.iter().find(|(kind, _)| *kind == spec.kind) {
        out.push_str(summary);
    } else {
        push_mdx_escaped_cell(out, spec.summary);
    }
}

/// Appends literal names formatted as `` `a`, `b`, and `c` `` directly into `out`.
fn push_and_list(out: &mut String, names: &[&str]) {
    match names {
        [] => {}
        [one] => {
            out.push('`');
            out.push_str(one);
            out.push('`');
        }
        [first, second] => {
            out.push('`');
            out.push_str(first);
            out.push_str("` and `");
            out.push_str(second);
            out.push('`');
        }
        [init @ .., last] => {
            for (idx, name) in init.iter().enumerate() {
                if idx > 0 {
                    out.push_str(", ");
                }
                out.push('`');
                out.push_str(name);
                out.push('`');
            }
            out.push_str(", and `");
            out.push_str(last);
            out.push('`');
        }
    }
}

/// Populates `shared` with attributes every block in `specs` allows, in the first block's order.
/// Empty for fewer than three blocks, or when they share at most one attribute, so short sections
/// stay self-contained.
fn fill_shared_attrs<'a>(specs: &[&'a BlockSchemaSpec], shared: &mut Vec<&'a str>) {
    shared.clear();
    let Some(first) = specs.first() else {
        return;
    };
    if specs.len() < 3 {
        return;
    }
    for &attr in first.allowed_attrs {
        if specs.iter().all(|s| s.allowed_attrs.contains(&attr)) {
            shared.push(attr);
        }
    }
    if shared.len() <= 1 {
        shared.clear();
    }
}

/// Writes one `### kind` section. Attributes in `shared` are listed once in the section intro.
fn push_block(out: &mut String, spec: &BlockSchemaSpec, shared: &[&str]) {
    out.push_str("### ");
    out.push_str(spec.kind);
    out.push_str("\n\n");
    push_block_summary(out, spec);
    out.push_str("\n\n");
    if spec.allowed_attrs.is_empty() {
        out.push_str("Attributes: any name.\n\n");
        return;
    }
    let mut wrote_any = false;
    for &attr in spec.allowed_attrs {
        if shared.contains(&attr) {
            continue;
        }
        if wrote_any {
            out.push_str(", `");
        } else {
            out.push_str("Attributes: `");
            wrote_any = true;
        }
        out.push_str(attr);
        out.push('`');
    }
    if wrote_any {
        out.push_str(".\n\n");
    } else {
        out.push_str("Attributes: only the shared ones above.\n\n");
    }
}

fn emit_hcl_blocks_mdx(files: &mut GeneratedFiles) {
    let mut out = String::with_capacity(16_384);
    push_frontmatter(
        &mut out,
        "HCL Blocks",
        Some("Every block the hpm HCL compiler accepts, with the attributes each block allows."),
        SearchIndexing::Indexed,
    );
    out.push_str("import { StaticAssetLink } from '../../../../src/components/RustdocLink'\n\n");
    out.push_str("# HCL Blocks\n\n");
    out.push_str("Each block lists the attributes the compiler allows. Any other attribute fails compilation with `");
    out.push_str(DiagCode::E1002.as_str());
    out.push_str("`.\n\n");
    out.push_str(
        "Machine-readable schema: <StaticAssetLink path=\"/schemas/hcl.schema.json\">`/schemas/hcl.schema.json`</StaticAssetLink>\n\n",
    );

    let mut specs: Vec<&BlockSchemaSpec> = Vec::with_capacity(BLOCK_SCHEMAS.len());
    let mut shared: Vec<&str> = Vec::with_capacity(16);

    for (cat, heading, noun) in BLOCK_SECTIONS {
        specs.clear();
        for spec in BLOCK_SCHEMAS {
            if spec.category == cat {
                specs.push(spec);
            }
        }
        if specs.is_empty() {
            continue;
        }
        out.push_str("## ");
        out.push_str(heading);
        out.push_str("\n\n");
        fill_shared_attrs(&specs, &mut shared);
        if !shared.is_empty() {
            out.push_str("Every ");
            out.push_str(noun);
            out.push_str(" block also accepts ");
            push_and_list(&mut out, &shared);
            out.push_str(".\n\n");
        }
        for &spec in &specs {
            push_block(&mut out, spec, &shared);
        }
    }

    let mut wrote_other_heading = false;
    for spec in BLOCK_SCHEMAS {
        if BLOCK_SECTIONS
            .iter()
            .all(|(cat, _, _)| *cat != spec.category)
        {
            if !wrote_other_heading {
                out.push_str("## Other blocks\n\n");
                wrote_other_heading = true;
            }
            push_block(&mut out, spec, &[]);
        }
    }

    out.push_str("## Limits\n\n| Limit | Value | Diagnostic |\n| :--- | ---: | :--- |\n");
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
        out.push_str("| ");
        out.push_str(limit);
        out.push_str(" | ");
        push_grouped_thousands(&mut out, value);
        out.push_str(" | `");
        out.push_str(code.as_str());
        out.push_str("` |\n");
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

fn push_builtin_summary(out: &mut String, spec: &BuiltinSpec) {
    if let Some((_, summary)) = BUILTIN_SUMMARIES
        .iter()
        .find(|(name, _)| *name == spec.name)
    {
        out.push_str(summary);
    } else {
        push_mdx_escaped_cell(out, spec.summary);
    }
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

/// Populates `params` with top-level parameter slices of `name(p1, p2)`, splitting on commas
/// outside `()`, `[]` and generic `<>`. Returns `Ok(Some(name))` when `signature` has `name(...)`
/// shape or `Ok(None)` otherwise; fails on unbalanced or mismatched brackets.
fn parse_signature_parts<'a>(
    signature: &'a str,
    params: &mut Vec<&'a str>,
) -> Result<Option<&'a str>, String> {
    params.clear();
    let Some((name, rest)) = signature.split_once('(') else {
        return Ok(None);
    };
    let Some(inner) = rest.strip_suffix(')') else {
        return Ok(None);
    };
    let name = name.trim();
    let unbalanced = |ch: char| format!("builtin `{name}`: unbalanced `{ch}` in `{signature}`");
    let mut stack = ['\0'; 32];
    let mut depth = 0usize;
    let mut spill: Vec<char> = Vec::new();
    let mut start = 0_usize;
    let mut prev = ' ';
    for (idx, ch) in inner.char_indices() {
        match ch {
            '(' | '[' => {
                if let Some(slot) = stack.get_mut(depth) {
                    *slot = ch;
                } else {
                    spill.push(ch);
                }
                depth = depth.saturating_add(1);
            }
            '<' if prev.is_ascii_alphanumeric() || prev == '_' => {
                if let Some(slot) = stack.get_mut(depth) {
                    *slot = ch;
                } else {
                    spill.push(ch);
                }
                depth = depth.saturating_add(1);
            }
            '>' => {
                let top = if !spill.is_empty() {
                    spill.last().copied()
                } else if depth > 0 {
                    stack.get(depth.saturating_sub(1)).copied()
                } else {
                    None
                };
                if top == Some('<') {
                    if !spill.is_empty() {
                        spill.pop();
                    }
                    depth = depth.saturating_sub(1);
                }
            }
            ')' | ']' => {
                let popped = if !spill.is_empty() {
                    depth = depth.saturating_sub(1);
                    spill.pop()
                } else if depth > 0 {
                    depth = depth.saturating_sub(1);
                    stack.get(depth).copied()
                } else {
                    None
                };
                if popped.map(closing_bracket) != Some(ch) {
                    return Err(unbalanced(ch));
                }
            }
            ',' if depth == 0 => {
                params.push(inner.get(start..idx).unwrap_or("").trim());
                start = idx.saturating_add(1);
            }
            _ => {}
        }
        prev = ch;
    }
    if depth != 0 {
        return Err(format!(
            "builtin `{name}`: unclosed bracket in `{signature}`"
        ));
    }
    params.push(inner.get(start..).unwrap_or("").trim());
    Ok(Some(name))
}

#[cfg(test)]
fn signature_parts(signature: &str) -> Result<Option<(&str, Vec<&str>)>, String> {
    let mut params = Vec::new();
    Ok(parse_signature_parts(signature, &mut params)?.map(|name| (name, params)))
}

/// Appends a builtin's signature as a `text` code block directly into `out`. Signatures longer
/// than [`MAX_SIGNATURE_LINE`] put one parameter per line, rustfmt style, so no literal ever has
/// to wrap.
fn push_signature_block<'a>(
    out: &mut String,
    signature: &'a str,
    return_type: &str,
    params: &mut Vec<&'a str>,
) -> Result<(), String> {
    let one_line_len = signature
        .chars()
        .count()
        .saturating_add(4)
        .saturating_add(return_type.chars().count());
    let parsed_name = parse_signature_parts(signature, params)?;
    out.push_str("```text\n");
    if let Some(name) = parsed_name
        && one_line_len > MAX_SIGNATURE_LINE
        && params.len() >= 2
    {
        out.push_str(name);
        out.push_str("(\n");
        for &param in params.iter() {
            out.push_str("    ");
            out.push_str(param);
            out.push_str(",\n");
        }
        out.push_str(") -> ");
    } else {
        out.push_str(signature);
        out.push_str(" -> ");
    }
    out.push_str(return_type);
    out.push_str("\n```\n\n");
    Ok(())
}

#[cfg(test)]
fn signature_block(signature: &str, return_type: &str) -> Result<String, String> {
    let mut out = String::with_capacity(
        signature
            .len()
            .saturating_add(return_type.len())
            .saturating_add(32),
    );
    let mut params = Vec::with_capacity(8);
    push_signature_block(&mut out, signature, return_type, &mut params)?;
    Ok(out)
}

fn push_builtin<'a>(
    out: &mut String,
    spec: &'a BuiltinSpec,
    stage_note: StageNote,
    params: &mut Vec<&'a str>,
) -> Result<(), String> {
    out.push_str("### ");
    out.push_str(spec.name);
    out.push_str("\n\n");
    push_signature_block(out, spec.signature, spec.return_type, params)?;
    push_builtin_summary(out, spec);
    out.push_str("\n\n");
    if stage_note == StageNote::PerBuiltin {
        out.push_str("Stage: ");
        push_mdx_escaped_cell(out, spec.stage);
        out.push_str(".\n\n");
    }
    Ok(())
}

fn emit_hcl_builtins_mdx(files: &mut GeneratedFiles) -> Result<(), String> {
    let stage_note = if BUILTIN_SPECS.iter().all(|b| b.stage == CONST_STAGE) {
        StageNote::Shared
    } else {
        StageNote::PerBuiltin
    };

    let mut out = String::with_capacity(6_144);
    push_frontmatter(
        &mut out,
        "HCL Builtins",
        Some(
            "Pure builtin functions for exact integer math, asset units, hex values, and compounding in hpm strategies.",
        ),
        SearchIndexing::Indexed,
    );
    out.push_str(
        "import { StaticAssetLink } from '../../../../src/components/RustdocLink'\n\n# HCL Builtins\n\n",
    );
    if stage_note == StageNote::Shared {
        out.push_str("Every builtin is pure and runs at compile time. ");
    }
    out.push_str(
        "Arithmetic is checked and integer-only, with no floating point.\n\nMachine-readable schema: <StaticAssetLink path=\"/schemas/hcl.schema.json\">`/schemas/hcl.schema.json`</StaticAssetLink>\n\n",
    );

    let mut params: Vec<&str> = Vec::with_capacity(8);
    for (heading, intro, names) in BUILTIN_GROUPS {
        let mut wrote_heading = false;
        for spec in BUILTIN_SPECS {
            if !names.contains(&spec.name) {
                continue;
            }
            if !wrote_heading {
                out.push_str("## ");
                out.push_str(heading);
                out.push_str("\n\n");
                if !intro.is_empty() {
                    out.push_str(intro);
                    out.push_str("\n\n");
                }
                wrote_heading = true;
            }
            push_builtin(&mut out, spec, stage_note, &mut params)?;
        }
    }
    let mut wrote_other = false;
    for spec in BUILTIN_SPECS {
        if BUILTIN_GROUPS
            .iter()
            .all(|(_, _, names)| !names.contains(&spec.name))
        {
            if !wrote_other {
                out.push_str("## Other builtins\n\n");
                wrote_other = true;
            }
            push_builtin(&mut out, spec, stage_note, &mut params)?;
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

fn push_diag_summary(out: &mut String, code: DiagCode) {
    let code_str = code.as_str();
    if let Some((_, summary)) = DIAG_SUMMARIES.iter().find(|(c, _)| *c == code_str) {
        out.push_str(summary);
    } else {
        push_mdx_escaped_cell(out, code.summary());
    }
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum SeverityColumn {
    Hidden,
    Shown,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DiagRolloutFilter {
    Released,
    RollingOut,
}

impl DiagRolloutFilter {
    fn matches(self, code: DiagCode) -> bool {
        match self {
            Self::Released => code.since_schema() != ROLLOUT_SCHEMA,
            Self::RollingOut => code.since_schema() == ROLLOUT_SCHEMA,
        }
    }
}

fn emit_hcl_diagnostics_mdx(files: &mut GeneratedFiles) {
    let severity_col = if shows_severity() {
        SeverityColumn::Shown
    } else {
        SeverityColumn::Hidden
    };
    let has_rolling_out = DiagCode::ALL
        .iter()
        .any(|c| c.since_schema() == ROLLOUT_SCHEMA);

    let mut out = String::with_capacity(16_384);
    push_frontmatter(
        &mut out,
        "Diagnostic Codes",
        Some("Every hpm diagnostic code with a short summary, grouped by category."),
        SearchIndexing::Indexed,
    );
    out.push_str(
        "import { StaticAssetLink, StatusPill } from '../../../../src/components/RustdocLink'\n\n# Diagnostic Codes\n\n",
    );
    if severity_col == SeverityColumn::Shown {
        out.push_str("Each code lists its default severity.\n\n");
    } else {
        out.push_str(
            "By default, codes starting with `E` are errors and codes starting with `W` are warnings.\n\n",
        );
    }
    out.push_str(
        "Machine-readable registry: <StaticAssetLink path=\"/schemas/diagnostics.json\">`/schemas/diagnostics.json`</StaticAssetLink>\n",
    );
    push_diag_sections(&mut out, DiagRolloutFilter::Released, severity_col, "##");

    if has_rolling_out {
        let schema = ROLLOUT_SCHEMA.as_str();
        out.push_str("\n## Schema ");
        out.push_str(schema);
        out.push_str("\n\n<StatusPill kind=\"roadmap\" label=\"");
        out.push_str(ROLLOUT_BANNER);
        out.push_str(
            "\" />\n\nThese codes apply to desired-state strategies (`schema_version = \"",
        );
        out.push_str(schema);
        out.push_str("\"`). Each one is reported once the part of schema ");
        out.push_str(schema);
        out.push_str(" that checks it ships.\n");
        push_diag_sections(&mut out, DiagRolloutFilter::RollingOut, severity_col, "###");
    }
    out.push_str("\nGenerated from the diagnostic code registry.\n");

    files.insert(
        String::from("docs/pages/reference/hcl/diagnostics.mdx"),
        out,
    );
}

fn push_diag_table_header(
    out: &mut String,
    level: &str,
    heading: &str,
    severity_col: SeverityColumn,
) {
    out.push('\n');
    out.push_str(level);
    out.push(' ');
    out.push_str(heading);
    out.push_str("\n\n");
    if severity_col == SeverityColumn::Shown {
        out.push_str("| Code | Severity | Summary |\n| :--- | :--- | :--- |\n");
    } else {
        out.push_str("| Code | Summary |\n| :--- | :--- |\n");
    }
}

fn push_diag_row(out: &mut String, code: DiagCode, severity_col: SeverityColumn) {
    out.push_str("| `");
    out.push_str(code.as_str());
    out.push_str("` |");
    if severity_col == SeverityColumn::Shown {
        out.push(' ');
        out.push_str(severity_label(code.default_severity()));
        out.push_str(" |");
    }
    out.push(' ');
    push_diag_summary(out, code);
    out.push_str(" |\n");
}

/// Appends one `{level} {heading}` table per category, in [`DIAG_SECTIONS`] order, then any
/// category the page does not know yet.
fn push_diag_sections(
    out: &mut String,
    filter: DiagRolloutFilter,
    severity_col: SeverityColumn,
    level: &str,
) {
    let mut section_present = [false; DIAG_SECTIONS.len()];
    let mut has_unknown = false;
    for &code in DiagCode::ALL {
        if !filter.matches(code) {
            continue;
        }
        let cat = code.category();
        if let Some(pos) = DIAG_SECTIONS.iter().position(|&(known, _)| known == cat) {
            if let Some(flag) = section_present.get_mut(pos) {
                *flag = true;
            }
        } else {
            has_unknown = true;
        }
    }

    for (pos, &(cat, heading)) in DIAG_SECTIONS.iter().enumerate() {
        if !section_present.get(pos).copied().unwrap_or(false) {
            continue;
        }
        push_diag_table_header(out, level, heading, severity_col);
        for &code in DiagCode::ALL {
            if filter.matches(code) && code.category() == cat {
                push_diag_row(out, code, severity_col);
            }
        }
    }

    if has_unknown {
        let mut unknown: BTreeMap<&'static str, Vec<DiagCode>> = BTreeMap::new();
        for &code in DiagCode::ALL {
            if !filter.matches(code) {
                continue;
            }
            let cat = code.category();
            if DIAG_SECTIONS.iter().all(|&(known, _)| known != cat) {
                unknown.entry(cat).or_default().push(code);
            }
        }
        for (cat, codes) in unknown {
            out.push('\n');
            out.push_str(level);
            out.push(' ');
            push_mdx_escaped_cell(out, cat);
            out.push_str("\n\n");
            if severity_col == SeverityColumn::Shown {
                out.push_str("| Code | Severity | Summary |\n| :--- | :--- | :--- |\n");
            } else {
                out.push_str("| Code | Summary |\n| :--- | :--- |\n");
            }
            for code in codes {
                push_diag_row(out, code, severity_col);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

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

    #[test]
    fn streaming_json_and_mdx_helpers_match_canonical_value_and_edge_cases() {
        let files = render();

        // 1. Streaming Serialize structs must match `serde_json::Value` alphabetical BTreeMap
        //    pretty-serialization byte-for-byte on both JSON artifacts.
        for path in [
            "docs/public/schemas/hcl.schema.json",
            "docs/public/schemas/diagnostics.json",
        ] {
            let emitted = files.get(path).expect("json artifact emitted");
            let parsed: Value = serde_json::from_str(emitted).expect("valid JSON");
            let mut canonical =
                serde_json::to_string_pretty(&parsed).expect("canonical pretty JSON");
            canonical.push('\n');
            assert_eq!(
                emitted, &canonical,
                "{path} diverged from canonical serde_json::Value pretty output"
            );
        }

        // 2. Stack-buffered `push_grouped_thousands` across boundaries up to `usize::MAX`.
        for (n, expected) in [
            (0usize, "0"),
            (1, "1"),
            (999, "999"),
            (1_000, "1,000"),
            (65_536, "65,536"),
            (1_000_000, "1,000,000"),
        ] {
            assert_eq!(group_thousands(n), expected);
        }
        let max_digits = usize::MAX.to_string();
        let mut expected_max = String::new();
        for (i, ch) in max_digits.chars().enumerate() {
            if i > 0 && max_digits.len().saturating_sub(i).is_multiple_of(3) {
                expected_max.push(',');
            }
            expected_max.push(ch);
        }
        assert_eq!(group_thousands(usize::MAX), expected_max);

        // 3. `push_mdx_escaped_cell` matches `super::mdx_escape_cell` on clean and adversarial inputs.
        for sample in [
            "plain ascii text",
            "a | b <c> {d}\nline2\rline3",
            "Quantity<AssetId> -> bps | 100%",
            "unicode \u{2014} \u{00b7} no escapes",
        ] {
            let mut streamed = String::new();
            push_mdx_escaped_cell(&mut streamed, sample);
            assert_eq!(streamed, crate::docs::mdx_escape_cell(sample));
        }

        // 4. `parse_signature_parts` handles >32-level bracket nesting (spill stack) and rejects mismatches.
        let deep_open = "(".repeat(40);
        let deep_close = ")".repeat(40);
        let deep_sig = format!("deep({deep_open}a, b{deep_close}, c)");
        let parsed = signature_parts(&deep_sig)
            .expect("deeply nested signature parses")
            .expect("has parens");
        assert_eq!(parsed.0, "deep");
        assert_eq!(parsed.1.len(), 2);
        assert!(signature_parts("bad(a, [b)").is_err());
        assert!(signature_parts("bad(a, (b)").is_err());
    }
}
