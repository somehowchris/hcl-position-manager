//! Generates the HCL block/attribute, builtin, and diagnostic reference pages, plus the
//! machine-readable `/schemas/{hcl.schema,diagnostics}.json`, directly from Rust constants.

use std::collections::BTreeMap;

use hpm_domain::diag::DiagSchema;
use hpm_domain::{DiagCode, SCHEMA_VERSION, Severity};
use hpm_hcl::{
    BLOCK_SCHEMAS, BUILTIN_SPECS, BlockSchemaSpec, BuiltinSpec, MAX_COMPREHENSION_ITEMS,
    MAX_EXPANDED_NODES, MAX_TEMPLATE_DEPTH,
};

use super::{GeneratedFiles, SearchIndexing};

pub(super) fn generate(files: &mut GeneratedFiles) -> Result<(), String> {
    emit_hcl_schema_json(files)?;
    emit_diagnostics_json_and_mdx(files);
    emit_hcl_blocks_mdx(files);
    emit_hcl_builtins_mdx(files)?;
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

const DEC_DIGITS_LUT: [[u8; 2]; 100] = [
    *b"00", *b"01", *b"02", *b"03", *b"04", *b"05", *b"06", *b"07", *b"08", *b"09", *b"10", *b"11",
    *b"12", *b"13", *b"14", *b"15", *b"16", *b"17", *b"18", *b"19", *b"20", *b"21", *b"22", *b"23",
    *b"24", *b"25", *b"26", *b"27", *b"28", *b"29", *b"30", *b"31", *b"32", *b"33", *b"34", *b"35",
    *b"36", *b"37", *b"38", *b"39", *b"40", *b"41", *b"42", *b"43", *b"44", *b"45", *b"46", *b"47",
    *b"48", *b"49", *b"50", *b"51", *b"52", *b"53", *b"54", *b"55", *b"56", *b"57", *b"58", *b"59",
    *b"60", *b"61", *b"62", *b"63", *b"64", *b"65", *b"66", *b"67", *b"68", *b"69", *b"70", *b"71",
    *b"72", *b"73", *b"74", *b"75", *b"76", *b"77", *b"78", *b"79", *b"80", *b"81", *b"82", *b"83",
    *b"84", *b"85", *b"86", *b"87", *b"88", *b"89", *b"90", *b"91", *b"92", *b"93", *b"94", *b"95",
    *b"96", *b"97", *b"98", *b"99",
];

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// 8-byte SWAR scan finding the first byte requiring RFC 8259 JSON string escaping
/// (`< 0x20`, `'"'`, or `'\\'`).
#[inline]
fn find_json_str_stop(bytes: &[u8]) -> Option<usize> {
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    let (chunks, rem) = bytes.as_chunks::<8>();
    for (idx, &arr) in chunks.iter().enumerate() {
        let w = u64::from_le_bytes(arr);
        let ctrl = !((w | HI).wrapping_sub(0x2020_2020_2020_2020)) & !w;
        let xq = w ^ 0x2222_2222_2222_2222;
        let xb = w ^ 0x5c5c_5c5c_5c5c_5c5c;
        let hit = (ctrl | (xq.wrapping_sub(LO) & !xq) | (xb.wrapping_sub(LO) & !xb)) & HI;
        if hit != 0 {
            let lane = usize::try_from(hit.trailing_zeros() >> 3).unwrap_or(0);
            return Some(idx.saturating_mul(8).saturating_add(lane));
        }
    }
    let base = chunks.len().saturating_mul(8);
    rem.iter()
        .position(|&b| b < 0x20 || b == b'"' || b == b'\\')
        .map(|r| base.saturating_add(r))
}

/// Appends the unquoted JSON-escaped contents of `s` directly into `out`.
#[inline]
fn push_json_str_body(out: &mut String, s: &str) {
    let Some(first_stop) = find_json_str_stop(s.as_bytes()) else {
        out.push_str(s);
        return;
    };
    push_json_str_body_slow(out, s, first_stop);
}

#[cold]
#[inline(never)]
fn push_json_str_body_slow(out: &mut String, s: &str, first_stop: usize) {
    let mut rest = s;
    let mut stop = first_stop;
    loop {
        if let Some(clean) = rest.get(..stop)
            && !clean.is_empty()
        {
            out.push_str(clean);
        }
        let Some(&b) = rest.as_bytes().get(stop) else {
            break;
        };
        match b {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            0x08 => out.push_str("\\b"),
            0x0c => out.push_str("\\f"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            ctrl => {
                let hi = HEX_LOWER
                    .get(usize::from(ctrl >> 4))
                    .copied()
                    .unwrap_or(b'0');
                let lo = HEX_LOWER
                    .get(usize::from(ctrl & 0x0f))
                    .copied()
                    .unwrap_or(b'0');
                out.push_str("\\u00");
                out.push(char::from(hi));
                out.push(char::from(lo));
            }
        }
        rest = rest.get(stop.saturating_add(1)..).unwrap_or("");
        let Some(next_stop) = find_json_str_stop(rest.as_bytes()) else {
            out.push_str(rest);
            break;
        };
        stop = next_stop;
    }
}

/// Appends a quoted JSON string directly into `out` matching `serde_json` byte-for-byte.
#[inline]
fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    push_json_str_body(out, s);
    out.push('"');
}

/// Appends base-10 `n` directly into `out` via stack 2-digit LUT with zero heap allocations.
#[inline]
fn push_usize_dec(out: &mut String, mut n: usize) {
    let mut digits = [0_u8; 20];
    let mut pos = digits.len();
    while n >= 100 {
        let rem = n % 100;
        n /= 100;
        pos = pos.saturating_sub(2);
        if let (Some(dst), Some(pair)) = (
            digits.get_mut(pos..pos.saturating_add(2)),
            DEC_DIGITS_LUT.get(rem),
        ) {
            dst.copy_from_slice(pair);
        }
    }
    if n >= 10 {
        pos = pos.saturating_sub(2);
        if let (Some(dst), Some(pair)) = (
            digits.get_mut(pos..pos.saturating_add(2)),
            DEC_DIGITS_LUT.get(n),
        ) {
            dst.copy_from_slice(pair);
        }
    } else {
        pos = pos.saturating_sub(1);
        if let Some(slot) = digits.get_mut(pos) {
            *slot = b'0'.saturating_add(u8::try_from(n).unwrap_or(0));
        }
    }
    if let Some(slice) = digits.get(pos..)
        && let Ok(text) = core::str::from_utf8(slice)
    {
        out.push_str(text);
    }
}

fn push_json_str_array(out: &mut String, items: &[&str], item_indent: &str, close_indent: &str) {
    if items.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push('[');
    for (idx, &item) in items.iter().enumerate() {
        if idx > 0 {
            out.push_str(",\n");
        } else {
            out.push('\n');
        }
        out.push_str(item_indent);
        out.push('"');
        push_json_str_body(out, item);
        out.push('"');
    }
    out.push('\n');
    out.push_str(close_indent);
    out.push(']');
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

/// Emits `/schemas/hcl.schema.json` directly into one pre-sized `String` matching
/// `serde_json::to_writer_pretty` (alphabetical key order, 2-space indent) byte-for-byte.
fn emit_hcl_schema_json(files: &mut GeneratedFiles) -> Result<(), String> {
    let mut out = String::with_capacity(30_208);
    out.push_str("{\n  \"$schema\": \"https://json-schema.org/draft/2020-12/schema\",\n  \"async_strategies\": ");
    push_json_str_array(&mut out, SCHEMA_ASYNC_STRATEGIES, "    ", "  ");
    out.push_str(",\n  \"blocks\": ");
    if BLOCK_SCHEMAS.is_empty() {
        out.push_str("[]");
    } else {
        out.push('[');
        for (idx, spec) in BLOCK_SCHEMAS.iter().enumerate() {
            if idx > 0 {
                out.push_str(",\n    {\n      \"allowed_attrs\": ");
            } else {
                out.push_str("\n    {\n      \"allowed_attrs\": ");
            }
            push_json_str_array(&mut out, spec.allowed_attrs, "        ", "      ");
            out.push_str(",\n      \"category\": \"");
            push_json_str_body(&mut out, spec.category);
            out.push_str("\",\n      \"kind\": \"");
            push_json_str_body(&mut out, spec.kind);
            match block_status(spec.kind) {
                BlockStatus::Supported => {
                    out.push_str("\",\n      \"status\": \"supported\",\n      \"summary\": \"");
                }
                BlockStatus::Partial(code) => {
                    out.push_str("\",\n      \"reserved_rejected_code\": \"");
                    out.push_str(code.as_str());
                    out.push_str("\",\n      \"status\": \"partial\",\n      \"summary\": \"");
                }
                BlockStatus::Reserved(code) => {
                    out.push_str("\",\n      \"rejected_code\": \"");
                    out.push_str(code.as_str());
                    out.push_str("\",\n      \"status\": \"reserved\",\n      \"summary\": \"");
                }
            }
            push_json_str_body(&mut out, spec.summary);
            out.push_str("\"\n    }");
        }
        out.push_str("\n  ]");
    }
    out.push_str(",\n  \"builtins\": ");
    if BUILTIN_SPECS.is_empty() {
        out.push_str("[]");
    } else {
        out.push('[');
        for (idx, b) in BUILTIN_SPECS.iter().enumerate() {
            if idx > 0 {
                out.push_str(",\n    {\n      \"name\": \"");
            } else {
                out.push_str("\n    {\n      \"name\": \"");
            }
            push_json_str_body(&mut out, b.name);
            out.push_str("\",\n      \"return_type\": \"");
            push_json_str_body(&mut out, b.return_type);
            out.push_str("\",\n      \"signature\": \"");
            push_json_str_body(&mut out, b.signature);
            out.push_str("\",\n      \"stage\": \"");
            push_json_str_body(&mut out, b.stage);
            out.push_str("\",\n      \"summary\": \"");
            push_json_str_body(&mut out, b.summary);
            out.push_str("\"\n    }");
        }
        out.push_str("\n  ]");
    }
    out.push_str(",\n  \"chains\": ");
    push_json_str_array(&mut out, SCHEMA_CHAINS, "    ", "  ");
    out.push_str(",\n  \"contract_binding_modes\": ");
    push_json_str_array(&mut out, SCHEMA_CONTRACT_BINDING_MODES, "    ", "  ");
    out.push_str(",\n  \"execution_backends\": ");
    push_json_str_array(&mut out, SCHEMA_EXECUTION_BACKENDS, "    ", "  ");
    out.push_str(",\n  \"limits\": {\n    \"max_comprehension_items\": ");
    push_usize_dec(&mut out, MAX_COMPREHENSION_ITEMS);
    out.push_str(",\n    \"max_expanded_nodes\": ");
    push_usize_dec(&mut out, MAX_EXPANDED_NODES);
    out.push_str(",\n    \"max_template_depth\": ");
    push_usize_dec(&mut out, MAX_TEMPLATE_DEPTH);
    out.push_str("\n  },\n  \"proxy_kinds\": ");
    push_json_str_array(&mut out, SCHEMA_PROXY_KINDS, "    ", "  ");
    out.push_str(",\n  \"schema_version\": ");
    push_json_str(&mut out, SCHEMA_VERSION);
    out.push_str(",\n  \"title\": \"HCL Position Manager (hpm) Strategy Language Schema\"\n}\n");

    super::insert_unique(
        files,
        String::from("docs/public/schemas/hcl.schema.json"),
        out,
    )?;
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

/// 8-byte SWAR scan finding the first byte requiring Markdown/MDX cell escaping
/// (`'|'`, `'\n'`, `'\r'`, `'<'`, `'>'`, `'{'`, or `'}'`).
#[inline]
fn find_mdx_escape_stop(bytes: &[u8]) -> Option<usize> {
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    let (chunks, rem) = bytes.as_chunks::<8>();
    for (idx, &arr) in chunks.iter().enumerate() {
        let w = u64::from_le_bytes(arr);
        let m = |c: u64| {
            let x = w ^ c;
            x.wrapping_sub(LO) & !x
        };
        let hit = (m(0x7c7c_7c7c_7c7c_7c7c)
            | m(0x0a0a_0a0a_0a0a_0a0a)
            | m(0x0d0d_0d0d_0d0d_0d0d)
            | m(0x3c3c_3c3c_3c3c_3c3c)
            | m(0x3e3e_3e3e_3e3e_3e3e)
            | m(0x7b7b_7b7b_7b7b_7b7b)
            | m(0x7d7d_7d7d_7d7d_7d7d))
            & HI;
        if hit != 0 {
            let lane = usize::try_from(hit.trailing_zeros() >> 3).unwrap_or(0);
            return Some(idx.saturating_mul(8).saturating_add(lane));
        }
    }
    let base = chunks.len().saturating_mul(8);
    rem.iter()
        .position(|&b| matches!(b, b'|' | b'\n' | b'\r' | b'<' | b'>' | b'{' | b'}'))
        .map(|r| base.saturating_add(r))
}

/// Escapes inline Markdown table text directly into `out` without allocating, scanning 8 bytes at
/// a time via SWAR and bulk-copying clean runs.
#[inline]
fn push_mdx_escaped_cell(out: &mut String, raw: &str) {
    let Some(first_stop) = find_mdx_escape_stop(raw.as_bytes()) else {
        out.push_str(raw);
        return;
    };
    push_mdx_escaped_cell_slow(out, raw, first_stop);
}

#[cold]
#[inline(never)]
fn push_mdx_escaped_cell_slow(out: &mut String, raw: &str, first_stop: usize) {
    let mut rest = raw;
    let mut stop = first_stop;
    loop {
        if let Some(clean) = rest.get(..stop)
            && !clean.is_empty()
        {
            out.push_str(clean);
        }
        let Some(&b) = rest.as_bytes().get(stop) else {
            break;
        };
        match b {
            b'|' => out.push_str("\\|"),
            b'\n' | b'\r' => out.push(' '),
            b'<' => out.push_str("&lt;"),
            b'>' => out.push_str("&gt;"),
            b'{' => out.push_str("\\{"),
            b'}' => out.push_str("\\}"),
            other => out.push(char::from(other)),
        }
        rest = rest.get(stop.saturating_add(1)..).unwrap_or("");
        let Some(next_stop) = find_mdx_escape_stop(rest.as_bytes()) else {
            out.push_str(rest);
            break;
        };
        stop = next_stop;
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
fn block_summary_override(kind: &str) -> Option<&'static str> {
    match kind {
        "workspace" => Some("Portfolio-wide execution defaults. Also accepted as `portfolio`."),
        "input" => Some("Typed strategy input parameter. Also accepted as `var`."),
        "locals" => Some("Pure constant bindings evaluated at compile time."),
        "asset" => Some("Declares an ERC-20 or native asset on a specific chain."),
        "module" => Some("Imports a protocol or template module pinned by its SHA-256 digest."),
        "contract" => Some(
            "Onchain contract binding pinned by a JSON ABI, runtime bytecode, or a verified hash.",
        ),
        "protocol" => {
            Some("Declares a protocol: its archetype, chains, receipt standard, and yield kinds.")
        }
        "discovery" => {
            Some("RPC-only pool and market discovery hints nested in a `protocol` block.")
        }
        "risk_mandate" => Some(
            "Fail-closed execution guardrail for allowed chains and protocols, slippage, drain cap, and borrow authority.",
        ),
        "read" => {
            Some("Reads a `view` or `pure` function over RPC at a pinned block during planning.")
        }
        "position" => {
            Some("Declares a DeFi position. Positions can nest, composed by receipt standard.")
        }
        "use" => Some(
            "Instantiates a declared `template`. Set `template` to its name and pass parameters as attributes or inside `params`.",
        ),
        "output" => Some("Named strategy output exported in plan and simulation reports."),
        "withdraw" => {
            Some("Redeem shares or unwind a position back toward its underlying or base assets.")
        }
        "swap" => Some(
            "Swap assets through the local convex multi-hop router or an opt-in verified external quote.",
        ),
        "claim" => Some(
            "Claim protocol incentives or gauge rewards, with an optional sweep into the base currency.",
        ),
        "borrow" => {
            Some("Borrow a debt asset within the risk mandate's borrow authority and health band.")
        }
        "bridge" => {
            Some("Cross-chain asset transfer that adds an explicit async boundary checkpoint.")
        }
        "call" => Some(
            "Typed ABI contract call such as `contract::fn(...)`, or a policy-gated raw calldata call.",
        ),
        "account" => Some(
            "Schema 2.0.0 holder account. EOA accounts (`kind = \"eoa\"`) are supported; Safe accounts (`kind = \"safe\"`, `submitter`) and other non-EOA kinds are **Reserved / Planned** (rejected by current compiler with `E1208`).",
        ),
        "recipient" => Some(
            "**Reserved / Planned** (rejected by current compiler with `E1212`). Schema 2.0.0 external address a compound policy may pay when listed with an outflow cap.",
        ),
        "policy" => Some(
            "**Reserved / Planned** (rejected by current compiler with `E1212`). Schema 2.0.0 top-level compound policy (`policy \"compound\" \"name\"`) attached to positions via `compound`.",
        ),
        "compound" => Some(
            "**Reserved / Planned** (rejected by current compiler with `E1212`). Nested inside a schema 2.0.0 `position` to attach a compound policy by reference or declare one inline.",
        ),
        "trigger" => Some(
            "**Reserved / Planned** (rejected by current compiler with `E1212` as part of `policy` or `compound`). Defines when a compound policy is due (`mode = \"threshold_optimal\"`).",
        ),
        "distribute" => Some(
            "**Reserved / Planned** (rejected by current compiler with `E1212` as part of `policy` or `compound`). One leg of a compound policy: a share of proceeds and its destination.",
        ),
        "outflow_cap" => Some(
            "**Reserved / Planned** (rejected by current compiler with `E1212`). Caps what a `risk_mandate` lets a policy pay one recipient in one asset per period.",
        ),
        _ => None,
    }
}

fn push_block_summary(out: &mut String, spec: &BlockSchemaSpec) {
    if let Some(summary) = block_summary_override(spec.kind) {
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

fn block_section_index(cat: &str) -> Option<usize> {
    match cat {
        "top_level" => Some(0),
        "nested" => Some(1),
        "action" => Some(2),
        "desired_state" => Some(3),
        "provider" => Some(4),
        _ => None,
    }
}

/// Populates `shared` with attributes every block in `specs` allows, in the first block's order,
/// returning the count written (0 for `< 3` blocks or `<= 1` shared attribute) with zero heap
/// allocations.
fn fill_shared_attrs_opt<'a>(
    specs: &[Option<&'a BlockSchemaSpec>],
    shared: &mut [&'a str; 16],
) -> usize {
    let Some(Some(first)) = specs.first() else {
        return 0;
    };
    if specs.len() < 3 {
        return 0;
    }
    let mut len = 0_usize;
    for &attr in first.allowed_attrs {
        if specs
            .iter()
            .flatten()
            .all(|s| s.allowed_attrs.contains(&attr))
            && let Some(slot) = shared.get_mut(len)
        {
            *slot = attr;
            len = len.saturating_add(1);
        }
    }
    if len <= 1 { 0 } else { len }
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
    let mut out = String::with_capacity(13_312);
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

    let mut bucket_counts = [0_usize; BLOCK_SECTIONS.len()];
    let mut other_count = 0_usize;
    for spec in BLOCK_SCHEMAS {
        match block_section_index(spec.category) {
            Some(idx) => {
                if let Some(c) = bucket_counts.get_mut(idx) {
                    *c = c.saturating_add(1);
                }
            }
            None => other_count = other_count.saturating_add(1),
        }
    }

    let mut starts = [0_usize; BLOCK_SECTIONS.len()];
    let mut total_known = 0_usize;
    for (slot, &cnt) in starts.iter_mut().zip(bucket_counts.iter()) {
        *slot = total_known;
        total_known = total_known.saturating_add(cnt);
    }
    let mut cursors = starts;
    let total_all = total_known.saturating_add(other_count);
    let mut stack_buf = [BLOCK_SCHEMAS.first(); 64];
    let mut spill_buf: Vec<Option<&BlockSchemaSpec>> = Vec::new();
    let ordered: &mut [Option<&BlockSchemaSpec>] = if total_all <= stack_buf.len() {
        stack_buf.get_mut(..total_all).unwrap_or(&mut [])
    } else {
        spill_buf.resize(total_all, None);
        spill_buf.as_mut_slice()
    };
    let mut other_cursor = total_known;
    for spec in BLOCK_SCHEMAS {
        if let Some(idx) = block_section_index(spec.category) {
            if let Some(pos_ref) = cursors.get_mut(idx) {
                if let Some(dst) = ordered.get_mut(*pos_ref) {
                    *dst = Some(spec);
                }
                *pos_ref = pos_ref.saturating_add(1);
            }
        } else {
            if let Some(dst) = ordered.get_mut(other_cursor) {
                *dst = Some(spec);
            }
            other_cursor = other_cursor.saturating_add(1);
        }
    }

    push_block_sections(
        &mut out,
        ordered,
        &starts,
        &cursors,
        total_known,
        other_cursor,
    );
    push_block_limits_table(&mut out);

    files.insert(String::from("docs/pages/reference/hcl/index.mdx"), out);
}

fn push_block_sections(
    out: &mut String,
    ordered: &[Option<&BlockSchemaSpec>],
    starts: &[usize; BLOCK_SECTIONS.len()],
    cursors: &[usize; BLOCK_SECTIONS.len()],
    total_known: usize,
    other_cursor: usize,
) {
    let mut shared_buf = [""; 16];
    for (sec_idx, &(_, heading, noun)) in BLOCK_SECTIONS.iter().enumerate() {
        let start = starts.get(sec_idx).copied().unwrap_or(0);
        let end = cursors.get(sec_idx).copied().unwrap_or(0);
        if start >= end {
            continue;
        }
        let section_slice = ordered.get(start..end).unwrap_or(&[]);
        out.push_str("## ");
        out.push_str(heading);
        out.push_str("\n\n");
        let shared_len = fill_shared_attrs_opt(section_slice, &mut shared_buf);
        let shared = shared_buf.get(..shared_len).unwrap_or(&[]);
        if !shared.is_empty() {
            out.push_str("Every ");
            out.push_str(noun);
            out.push_str(" block also accepts ");
            push_and_list(out, shared);
            out.push_str(".\n\n");
        }
        for spec in section_slice.iter().flatten() {
            push_block(out, spec, shared);
        }
    }

    if other_cursor > total_known {
        out.push_str("## Other blocks\n\n");
        for spec in ordered
            .get(total_known..other_cursor)
            .unwrap_or(&[])
            .iter()
            .flatten()
        {
            push_block(out, spec, &[]);
        }
    }
}

fn push_block_limits_table(out: &mut String) {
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
        push_grouped_thousands(out, value);
        out.push_str(" | `");
        out.push_str(code.as_str());
        out.push_str("` |\n");
    }
    out.push_str("\nGenerated from the HCL compiler's block schema.\n");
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
/// [`block_summary_override`]. Builtins without an entry use the registry summary.
fn builtin_summary_override(name: &str) -> Option<&'static str> {
    match name {
        "units" => Some(
            "Scales an exact decimal string to the asset's smallest units. Rejects excess precision.",
        ),
        "raw" => Some(
            "Parses an exact decimal or `0x` hex integer into a Uint256, or into an asset-tagged Quantity when an asset is given.",
        ),
        "add" => Some("Checked 256-bit addition."),
        "sub" => Some("Checked 256-bit subtraction. Fails on underflow."),
        "mul_div_down" => Some("Computes `floor(a * b / denom)` with a 512-bit intermediate."),
        "mul_div_up" => Some("Computes `ceil(a * b / denom)` with a 512-bit intermediate."),
        "apply_bps_down" => {
            Some("Applies a basis-point multiplier, rounded down: `floor(amount * bps / 10_000)`.")
        }
        "apply_bps_up" => {
            Some("Applies a basis-point multiplier, rounded up: `ceil(amount * bps / 10_000)`.")
        }
        "min" => Some("Returns the smaller operand."),
        "max" => Some("Returns the larger operand."),
        "address" => Some("Parses and validates a `0x`-prefixed, EIP-55 checksummed EVM address."),
        "bytes" => Some("Parses an even-length `0x`-prefixed hex byte string."),
        "bytes32" => Some("Parses a 32-byte `0x` hex word, such as a codehash, pool id, or salt."),
        "tick" => {
            Some("Validates a Uniswap v3 or Slipstream CLMM tick within `-887_272..=887_272`.")
        }
        "optimal_compound_cadence" => Some(
            "Finds the yearly compounding cadence that maximizes net yield, in integer math. Returns a map with keys such as `optimal_compounds_per_year`, `optimal_interval_hours`, and `optimal_net_apy_bps`.",
        ),
        "plan_compound_sweep" => Some(
            "Splits a reward pool across target legs. `strategy_mode` is one of `underweight_rebalance`, `proportional`, `highest_apy`, or `per_position`.\n\nEach leg is an object with `id`, `current_value`, and `target_weight_bps`, plus optional `max_weight_bps` and `net_apy_bps`. The result map includes `allocations` keyed by leg `id`, `total_allocated`, and an `execute` flag.",
        ),
        _ => None,
    }
}

fn push_builtin_summary(out: &mut String, spec: &BuiltinSpec) {
    if let Some(summary) = builtin_summary_override(spec.name) {
        out.push_str(summary);
    } else {
        push_mdx_escaped_cell(out, spec.summary);
    }
}

fn builtin_group_index(name: &str) -> Option<usize> {
    match name {
        "units" | "raw" | "bps" => Some(0),
        "add" | "sub" | "mul_div_down" | "mul_div_up" | "apply_bps_down" | "apply_bps_up"
        | "min" | "max" | "isqrt" => Some(1),
        "address" | "bytes" | "bytes32" | "tick" => Some(2),
        "compound_apy_bps" | "optimal_compound_cadence" | "plan_compound_sweep" => Some(3),
        _ => None,
    }
}

/// Stack-backed parameter slice collector avoiding heap allocations for normal signatures.
struct StackParams<'a> {
    inline: [&'a str; 16],
    inline_len: usize,
    spill: Vec<&'a str>,
}

impl<'a> StackParams<'a> {
    const fn new() -> Self {
        Self {
            inline: [""; 16],
            inline_len: 0,
            spill: Vec::new(),
        }
    }

    fn clear(&mut self) {
        self.inline_len = 0;
        self.spill.clear();
    }

    fn push(&mut self, item: &'a str) {
        if self.spill.is_empty()
            && let Some(slot) = self.inline.get_mut(self.inline_len)
        {
            *slot = item;
            self.inline_len = self.inline_len.saturating_add(1);
            return;
        }
        if self.spill.is_empty() {
            self.spill.reserve(self.inline_len.saturating_add(1));
            if let Some(slice) = self.inline.get(..self.inline_len) {
                self.spill.extend_from_slice(slice);
            }
        }
        self.spill.push(item);
    }

    fn as_slice(&self) -> &[&'a str] {
        if self.spill.is_empty() {
            self.inline.get(..self.inline_len).unwrap_or(&[])
        } else {
            self.spill.as_slice()
        }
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
    params: &mut StackParams<'a>,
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
    let mut params = StackParams::new();
    Ok(parse_signature_parts(signature, &mut params)?
        .map(|name| (name, params.as_slice().to_vec())))
}

/// Appends a builtin's signature as a `text` code block directly into `out`. Signatures longer
/// than [`MAX_SIGNATURE_LINE`] put one parameter per line, rustfmt style, so no literal ever has
/// to wrap.
fn push_signature_block<'a>(
    out: &mut String,
    signature: &'a str,
    return_type: &str,
    params: &mut StackParams<'a>,
) -> Result<(), String> {
    let sig_chars = if signature.is_ascii() {
        signature.len()
    } else {
        signature.chars().count()
    };
    let ret_chars = if return_type.is_ascii() {
        return_type.len()
    } else {
        return_type.chars().count()
    };
    let one_line_len = sig_chars.saturating_add(4).saturating_add(ret_chars);
    let parsed_name = parse_signature_parts(signature, params)?;
    let param_slice = params.as_slice();
    out.push_str("```text\n");
    if let Some(name) = parsed_name
        && one_line_len > MAX_SIGNATURE_LINE
        && param_slice.len() >= 2
    {
        out.push_str(name);
        out.push_str("(\n");
        for &param in param_slice {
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
    let mut params = StackParams::new();
    push_signature_block(&mut out, signature, return_type, &mut params)?;
    Ok(out)
}

fn push_builtin<'a>(
    out: &mut String,
    spec: &'a BuiltinSpec,
    stage_note: StageNote,
    params: &mut StackParams<'a>,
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

    let mut out = String::with_capacity(4_608);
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

    let mut counts = [0_usize; BUILTIN_GROUPS.len()];
    let mut other_count = 0_usize;
    for spec in BUILTIN_SPECS {
        match builtin_group_index(spec.name) {
            Some(idx) => {
                if let Some(c) = counts.get_mut(idx) {
                    *c = c.saturating_add(1);
                }
            }
            None => other_count = other_count.saturating_add(1),
        }
    }
    let mut starts = [0_usize; BUILTIN_GROUPS.len()];
    let mut total_known = 0_usize;
    for (slot, &cnt) in starts.iter_mut().zip(counts.iter()) {
        *slot = total_known;
        total_known = total_known.saturating_add(cnt);
    }
    let mut cursors = starts;
    let total_all = total_known.saturating_add(other_count);
    let mut stack_buf = [BUILTIN_SPECS.first(); 32];
    let mut spill_buf: Vec<Option<&BuiltinSpec>> = Vec::new();
    let ordered: &mut [Option<&BuiltinSpec>] = if total_all <= stack_buf.len() {
        stack_buf.get_mut(..total_all).unwrap_or(&mut [])
    } else {
        spill_buf.resize(total_all, None);
        spill_buf.as_mut_slice()
    };
    let mut other_cursor = total_known;
    for spec in BUILTIN_SPECS {
        if let Some(idx) = builtin_group_index(spec.name) {
            if let Some(pos_ref) = cursors.get_mut(idx) {
                if let Some(dst) = ordered.get_mut(*pos_ref) {
                    *dst = Some(spec);
                }
                *pos_ref = pos_ref.saturating_add(1);
            }
        } else {
            if let Some(dst) = ordered.get_mut(other_cursor) {
                *dst = Some(spec);
            }
            other_cursor = other_cursor.saturating_add(1);
        }
    }

    let mut params = StackParams::new();
    for (grp_idx, &(heading, intro, _)) in BUILTIN_GROUPS.iter().enumerate() {
        let start = starts.get(grp_idx).copied().unwrap_or(0);
        let end = cursors.get(grp_idx).copied().unwrap_or(0);
        if start >= end {
            continue;
        }
        out.push_str("## ");
        out.push_str(heading);
        out.push_str("\n\n");
        if !intro.is_empty() {
            out.push_str(intro);
            out.push_str("\n\n");
        }
        for spec in ordered.get(start..end).unwrap_or(&[]).iter().flatten() {
            push_builtin(&mut out, spec, stage_note, &mut params)?;
        }
    }
    if other_count > 0 {
        out.push_str("## Other builtins\n\n");
        for spec in ordered
            .get(total_known..other_cursor)
            .unwrap_or(&[])
            .iter()
            .flatten()
        {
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
/// [`block_summary_override`]: `/schemas/diagnostics.json` keeps the registry wording verbatim,
/// while these lines replace internal type names with plain language on the reference page. They
/// are Markdown and are not escaped, so `<` and `{` may only appear inside code spans.
fn diag_summary_override(code: &str) -> Option<&'static str> {
    match code {
        "E0102" => Some("Unquoted integer above `u64::MAX`; quote it or use `units()` / `raw()`."),
        "E3020" => Some("Values of different assets mixed in arithmetic or composition."),
        "E4002" => Some("Compile-time math applied to a value only known during the transaction."),
        "E4003" => {
            Some("Offchain snapshot read depends on a value only known during the transaction.")
        }
        "E4005" => Some(
            "The selected execution backend lacks a capability the plan needs, such as passing one call's return value into another.",
        ),
        "E4007" => Some(
            "A value available only after a receipt is used inside an atomic batch, or a call result is used outside its batch.",
        ),
        "E4021" => Some(
            "`router = \"one_inch_v6\"` needs explicit opt-in with `hpm plan --compare-1inch`; otherwise use `router = \"convex\"`.",
        ),
        "E5002" => Some(
            "A borrow is not allowed by the risk mandate, for example under `borrow = \"forbidden\"`.",
        ),
        "E5005" => Some("Raw calldata is not allowed by the current risk mandate."),
        "E6001" => Some("A required observation is unknown, unavailable, or too stale to accept."),
        _ => None,
    }
}

fn diag_section_index(cat: &str) -> Option<usize> {
    match cat {
        "Parse & Lex" => Some(0),
        "Schema" => Some(1),
        "Resolution & Templates" => Some(2),
        "Types, ABI & Contracts" => Some(3),
        "Stage, Availability & Effects" => Some(4),
        "Risk Mandate & Policy" => Some(5),
        "Offchain Runtime & Routing" => Some(6),
        "Simulation & Fork Proofs" => Some(7),
        "I/O, CLI & Execution" => Some(8),
        _ => None,
    }
}

const fn severity_label(severity: Severity) -> &'static str {
    match severity {
        Severity::Error => "error",
        Severity::Warning => "warning",
        Severity::Note => "note",
    }
}

/// Schema whose codes the diagnostics page lists under a rollout banner until DS-6.
const ROLLOUT_SCHEMA: DiagSchema = DiagSchema::V2;

/// Status label of the rollout banner (design §5.12 "Docs").
const ROLLOUT_BANNER: &str = "Schema 2.0.0, rolling out in DS-1 to DS-4b";

#[derive(Clone, Copy, PartialEq, Eq)]
enum SeverityColumn {
    Hidden,
    Shown,
}

/// Pre-resolved metadata for one [`DiagCode`], fetched once during JSON emission and reused
/// verbatim by MDX table generation so every cross-crate 182-arm `DiagCode` lookup runs once.
#[derive(Clone, Copy)]
struct ResolvedDiag {
    code_str: &'static str,
    summary: &'static str,
    severity: Severity,
    bucket: u8,
}

const UNKNOWN_BUCKET: u8 = u8::MAX;

/// Zero-heap-allocation container for unknown diagnostic categories (fast-pathing 0 or 1 unknown
/// category on the stack and spilling to `BTreeMap` only if multiple unknown categories appear).
enum UnknownDiagBuckets {
    Empty,
    Single {
        cat: &'static str,
        indices: [u16; 32],
        len: usize,
    },
    Many(BTreeMap<&'static str, Vec<u16>>),
}

impl UnknownDiagBuckets {
    fn push(&mut self, cat: &'static str, diag_idx: u16) {
        match self {
            Self::Empty => {
                let mut indices = [0_u16; 32];
                if let Some(slot) = indices.first_mut() {
                    *slot = diag_idx;
                }
                *self = Self::Single {
                    cat,
                    indices,
                    len: 1,
                };
            }
            Self::Single {
                cat: cur_cat,
                indices,
                len,
            } if *cur_cat == cat && *len < indices.len() => {
                if let Some(slot) = indices.get_mut(*len) {
                    *slot = diag_idx;
                    *len = len.saturating_add(1);
                }
            }
            Self::Single {
                cat: cur_cat,
                indices,
                len,
            } => {
                let mut map: BTreeMap<&'static str, Vec<u16>> = BTreeMap::new();
                let mut existing = Vec::with_capacity(len.saturating_add(1));
                if let Some(slice) = indices.get(..*len) {
                    existing.extend_from_slice(slice);
                }
                map.insert(*cur_cat, existing);
                map.entry(cat).or_default().push(diag_idx);
                *self = Self::Many(map);
            }
            Self::Many(map) => {
                map.entry(cat).or_default().push(diag_idx);
            }
        }
    }
}

/// Fuses `/schemas/diagnostics.json` and `/reference/hcl/diagnostics.mdx` into a single pass over
/// [`DiagCode::ALL`], calling each cross-crate `DiagCode` metadata accessor once per code and
/// bucketing MDX sections via compact `u16` stack counting-sort with zero auxiliary heap allocations.
#[expect(
    clippy::too_many_lines,
    reason = "single-pass fused diagnostics JSON and MDX emitter avoiding duplicate DiagCode lookups"
)]
fn emit_diagnostics_json_and_mdx(files: &mut GeneratedFiles) {
    const N_SEC: usize = DIAG_SECTIONS.len();
    let total_codes = DiagCode::ALL.len();
    let mut json_out = String::with_capacity(total_codes.saturating_mul(216).saturating_add(128));
    json_out.push_str("{\n  \"count\": ");
    push_usize_dec(&mut json_out, total_codes);
    json_out.push_str(",\n  \"diagnostics\": ");
    if total_codes > 0 {
        json_out.push('[');
    } else {
        json_out.push_str("[]");
    }

    let empty_diag = ResolvedDiag {
        code_str: "",
        summary: "",
        severity: Severity::Error,
        bucket: UNKNOWN_BUCKET,
    };
    let mut stack_resolved = [empty_diag; 256];
    let mut spill_resolved: Vec<ResolvedDiag> = Vec::new();
    let resolved: &mut [ResolvedDiag] = if total_codes <= stack_resolved.len() {
        stack_resolved.get_mut(..total_codes).unwrap_or(&mut [])
    } else {
        spill_resolved.resize(total_codes, empty_diag);
        spill_resolved.as_mut_slice()
    };

    let mut all_match_prefix = true;
    let mut has_rolling_out = false;
    let mut bucket_counts = [0_usize; N_SEC * 2];
    let mut released_unknown = UnknownDiagBuckets::Empty;
    let mut rolling_unknown = UnknownDiagBuckets::Empty;

    for (idx, &code) in DiagCode::ALL.iter().enumerate() {
        let cat = code.category();
        let code_str = code.as_str();
        let severity = code.default_severity();
        let sev_str = severity_label(severity);
        let since = code.since_schema();
        let summary = code.summary();

        if idx > 0 {
            json_out.push_str(",\n    {\n      \"category\": \"");
        } else {
            json_out.push_str("\n    {\n      \"category\": \"");
        }
        push_json_str_body(&mut json_out, cat);
        json_out.push_str("\",\n      \"code\": \"");
        json_out.push_str(code_str);
        json_out.push_str("\",\n      \"severity\": \"");
        json_out.push_str(sev_str);
        json_out.push_str("\",\n      \"since_schema\": \"");
        json_out.push_str(since.as_str());
        json_out.push_str("\",\n      \"summary\": \"");
        push_json_str_body(&mut json_out, summary);
        json_out.push_str("\"\n    }");

        if all_match_prefix {
            let matches_prefix = match severity {
                Severity::Error => code_str.starts_with('E'),
                Severity::Warning => code_str.starts_with('W'),
                Severity::Note => false,
            };
            if !matches_prefix {
                all_match_prefix = false;
            }
        }
        let is_rolling = since == ROLLOUT_SCHEMA;
        if is_rolling {
            has_rolling_out = true;
        }
        let bucket = diag_section_index(cat).map_or(UNKNOWN_BUCKET, |sec| {
            let b_idx = if is_rolling {
                N_SEC.saturating_add(sec)
            } else {
                sec
            };
            if let Some(cnt) = bucket_counts.get_mut(b_idx) {
                *cnt = cnt.saturating_add(1);
            }
            u8::try_from(b_idx).unwrap_or(UNKNOWN_BUCKET)
        });
        if bucket == UNKNOWN_BUCKET
            && let Ok(diag_idx) = u16::try_from(idx)
        {
            if is_rolling {
                rolling_unknown.push(cat, diag_idx);
            } else {
                released_unknown.push(cat, diag_idx);
            }
        }
        if let Some(slot) = resolved.get_mut(idx) {
            *slot = ResolvedDiag {
                code_str,
                summary,
                severity,
                bucket,
            };
        }
    }

    if total_codes > 0 {
        json_out.push_str("\n  ]");
    }
    json_out.push_str(",\n  \"schema_version\": ");
    push_json_str(&mut json_out, SCHEMA_VERSION);
    json_out.push_str("\n}\n");
    files.insert(
        String::from("docs/public/schemas/diagnostics.json"),
        json_out,
    );

    let mut starts = [0_usize; N_SEC * 2];
    let mut total_known = 0_usize;
    for (slot, &cnt) in starts.iter_mut().zip(bucket_counts.iter()) {
        *slot = total_known;
        total_known = total_known.saturating_add(cnt);
    }
    let mut cursors = starts;
    let mut stack_known = [0_u16; 256];
    let mut spill_known: Vec<u16> = Vec::new();
    let sorted_known: &mut [u16] = if total_known <= stack_known.len() {
        stack_known.get_mut(..total_known).unwrap_or(&mut [])
    } else {
        spill_known.resize(total_known, 0);
        spill_known.as_mut_slice()
    };
    for (idx, &entry) in resolved.iter().enumerate() {
        if entry.bucket == UNKNOWN_BUCKET {
            continue;
        }
        let b_idx = usize::from(entry.bucket);
        if let Some(pos_ref) = cursors.get_mut(b_idx)
            && let Ok(diag_idx) = u16::try_from(idx)
        {
            let pos = *pos_ref;
            if let Some(dst) = sorted_known.get_mut(pos) {
                *dst = diag_idx;
            }
            *pos_ref = pos.saturating_add(1);
        }
    }

    let severity_col = if all_match_prefix {
        SeverityColumn::Hidden
    } else {
        SeverityColumn::Shown
    };

    let mut out = String::with_capacity(15_360);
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
    push_bucketed_diag_sections(
        &mut out,
        resolved,
        sorted_known,
        &starts,
        &cursors,
        0,
        &released_unknown,
        severity_col,
        "##",
    );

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
        push_bucketed_diag_sections(
            &mut out,
            resolved,
            sorted_known,
            &starts,
            &cursors,
            N_SEC,
            &rolling_unknown,
            severity_col,
            "###",
        );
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

#[inline]
fn push_diag_row(out: &mut String, entry: ResolvedDiag, severity_col: SeverityColumn) {
    out.push_str("| `");
    out.push_str(entry.code_str);
    out.push_str("` | ");
    if severity_col == SeverityColumn::Shown {
        out.push_str(severity_label(entry.severity));
        out.push_str(" | ");
    }
    if let Some(summary) = diag_summary_override(entry.code_str) {
        out.push_str(summary);
    } else {
        push_mdx_escaped_cell(out, entry.summary);
    }
    out.push_str(" |\n");
}

#[expect(
    clippy::too_many_arguments,
    reason = "private zero-alloc slice emitter over flat counting-sorted diagnostic buckets"
)]
fn push_bucketed_diag_sections(
    out: &mut String,
    resolved: &[ResolvedDiag],
    sorted_known: &[u16],
    starts: &[usize],
    ends: &[usize],
    bucket_offset: usize,
    unknown: &UnknownDiagBuckets,
    severity_col: SeverityColumn,
    level: &str,
) {
    for (pos, &(_, heading)) in DIAG_SECTIONS.iter().enumerate() {
        let idx = bucket_offset.saturating_add(pos);
        let start = starts.get(idx).copied().unwrap_or(0);
        let end = ends.get(idx).copied().unwrap_or(0);
        if start >= end {
            continue;
        }
        push_diag_table_header(out, level, heading, severity_col);
        if let Some(slice) = sorted_known.get(start..end) {
            for &diag_idx in slice {
                if let Some(&entry) = resolved.get(usize::from(diag_idx)) {
                    push_diag_row(out, entry, severity_col);
                }
            }
        }
    }

    let emit_unknown_table = |out: &mut String, cat: &str, indices: &[u16]| {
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
        for &diag_idx in indices {
            if let Some(&entry) = resolved.get(usize::from(diag_idx)) {
                push_diag_row(out, entry, severity_col);
            }
        }
    };

    match unknown {
        UnknownDiagBuckets::Empty => {}
        UnknownDiagBuckets::Single { cat, indices, len } => {
            if let Some(slice) = indices.get(..*len) {
                emit_unknown_table(out, cat, slice);
            }
        }
        UnknownDiagBuckets::Many(map) => {
            for (cat, indices) in map {
                emit_unknown_table(out, cat, indices);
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
        for code in DiagCode::ALL {
            if let Some(summary) = diag_summary_override(code.as_str()) {
                assert!(
                    page.contains(&format!("| `{}` | {summary} |", code.as_str())),
                    "diagnostics page misses the plain summary for {}",
                    code.as_str()
                );
            }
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
        const BLOCK_OVERRIDE_KINDS: &[&str] = &[
            "workspace",
            "input",
            "locals",
            "asset",
            "module",
            "contract",
            "protocol",
            "discovery",
            "risk_mandate",
            "read",
            "position",
            "use",
            "output",
            "withdraw",
            "swap",
            "claim",
            "borrow",
            "bridge",
            "call",
            "account",
            "recipient",
            "policy",
            "compound",
            "trigger",
            "distribute",
            "outflow_cap",
        ];
        const BUILTIN_OVERRIDE_NAMES: &[&str] = &[
            "units",
            "raw",
            "add",
            "sub",
            "mul_div_down",
            "mul_div_up",
            "apply_bps_down",
            "apply_bps_up",
            "min",
            "max",
            "address",
            "bytes",
            "bytes32",
            "tick",
            "optimal_compound_cadence",
            "plan_compound_sweep",
        ];
        const DIAG_OVERRIDE_CODES: &[&str] = &[
            "E0102", "E3020", "E4002", "E4003", "E4005", "E4007", "E4021", "E5002", "E5005",
            "E6001",
        ];
        for &kind in BLOCK_OVERRIDE_KINDS {
            assert!(
                block_summary_override(kind).is_some(),
                "missing block override `{kind}`"
            );
            assert!(
                BLOCK_SCHEMAS.iter().any(|s| s.kind == kind),
                "stale block summary override `{kind}`"
            );
        }
        for &name in BUILTIN_OVERRIDE_NAMES {
            assert!(
                builtin_summary_override(name).is_some(),
                "missing builtin override `{name}`"
            );
            assert!(
                BUILTIN_SPECS.iter().any(|b| b.name == name),
                "stale builtin summary override `{name}`"
            );
        }
        for &code in DIAG_OVERRIDE_CODES {
            let summary = diag_summary_override(code).expect("diag override present");
            assert!(
                DiagCode::ALL.iter().any(|c| c.as_str() == code),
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
            "unicode — · no escapes",
        ] {
            let mut streamed = String::new();
            push_mdx_escaped_cell(&mut streamed, sample);
            assert_eq!(streamed, crate::docs::mdx_escape_cell(sample));
        }

        // 4. `parse_signature_parts` handles >32-level bracket nesting (spill stack), >16 params
        //    (`StackParams` spill), and rejects mismatched brackets.
        let deep_open = "(".repeat(40);
        let deep_close = ")".repeat(40);
        let deep_sig = format!("deep({deep_open}a, b{deep_close}, c)");
        let parsed = signature_parts(&deep_sig)
            .expect("deeply nested signature parses")
            .expect("has parens");
        assert_eq!(parsed.0, "deep");
        assert_eq!(parsed.1.len(), 2);
        let many_params = (0..20)
            .map(|i| format!("p{i}"))
            .collect::<Vec<_>>()
            .join(", ");
        let many_sig = format!("many({many_params})");
        let parsed_many = signature_parts(&many_sig)
            .expect("20-param signature parses")
            .expect("has parens");
        assert_eq!(parsed_many.0, "many");
        assert_eq!(parsed_many.1.len(), 20);
        assert!(signature_parts("bad(a, [b)").is_err());
        assert!(signature_parts("bad(a, (b)").is_err());
    }

    #[test]
    fn swar_json_string_and_unknown_diag_buckets_cover_edge_cases() {
        let mut ctrl_sample = String::from("prefix_1234567890\"quote\\slash");
        for code in 0u8..0x20 {
            ctrl_sample.push(char::from(code));
        }
        ctrl_sample.push_str("_tail_abcdefgh");
        for sample in [
            "",
            "plain",
            "long_clean_ascii_segment_over_16_bytes",
            ctrl_sample.as_str(),
        ] {
            let mut streamed = String::new();
            push_json_str(&mut streamed, sample);
            let expected = serde_json::to_string(sample).expect("serde_json string");
            assert_eq!(
                streamed,
                expected,
                "JSON string mismatch for len={}",
                sample.len()
            );
        }
        let mut empty_arr = String::new();
        push_json_str_array(&mut empty_arr, &[], "  ", "");
        assert_eq!(empty_arr, "[]");

        let mut buckets = UnknownDiagBuckets::Empty;
        for idx in 0_u16..34 {
            buckets.push("Alpha", idx);
        }
        buckets.push("Beta", 99);
        let spilled = match &buckets {
            UnknownDiagBuckets::Many(map) => Some((
                map.get("Alpha").map(Vec::len),
                map.get("Beta").map(Vec::as_slice),
            )),
            _ => None,
        };
        assert_eq!(spilled, Some((Some(34), Some(&[99_u16][..]))));

        let mut two_cat = UnknownDiagBuckets::Empty;
        two_cat.push("Zeta", 1);
        two_cat.push("Alpha", 2);
        let keys: Option<Vec<&str>> = match &two_cat {
            UnknownDiagBuckets::Many(map) => Some(map.keys().copied().collect()),
            _ => None,
        };
        assert_eq!(keys, Some(vec!["Alpha", "Zeta"]));
    }
}
