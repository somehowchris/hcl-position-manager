//! Generates the protocol modules page (grouped by module kind, with the modules each one builds
//! on), the contracts page (grouped by chain), and
//! `/schemas/{protocols-catalog,contracts-manifest}.json` directly from manifests and registries.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use hpm_cli::workspace::WorkspaceRegistries;
use serde::Deserialize;
use serde_json::Value;

use super::{GeneratedFiles, SearchIndexing, mdx_escape_cell, page_frontmatter};

#[derive(Debug, Deserialize)]
struct ProtocolManifest<'a> {
    schema_version: Cow<'a, str>,
    hash_algorithm: Cow<'a, str>,
    modules: Vec<ProtocolManifestEntry<'a>>,
}

#[derive(Debug, Default, Deserialize)]
struct ProtocolManifestEntry<'a> {
    id: Cow<'a, str>,
    kind: Cow<'a, str>,
    path: Cow<'a, str>,
    version: Cow<'a, str>,
    sha256: Cow<'a, str>,
    #[serde(default)]
    depends_on: Vec<Cow<'a, str>>,
    #[serde(default)]
    protocols: Vec<Cow<'a, str>>,
}

/// Parses `protocols/manifest.toml` via a zero-copy canonical fast path, falling back to
/// `toml::from_str` on any escape, standalone `\r`, unknown key, duplicate key, or syntax quirk.
fn parse_protocol_manifest(raw: &str) -> Result<ProtocolManifest<'_>, String> {
    if let Some(fast) = try_parse_protocol_manifest_fast(raw) {
        return Ok(fast);
    }
    toml::from_str::<ProtocolManifest<'static>>(raw)
        .map_err(|e| format!("failed parsing protocols/manifest.toml: {e}"))
}

#[inline]
fn trim_toml_ws(s: &str) -> &str {
    s.trim_matches([' ', '\t'])
}

#[inline]
fn trailing_toml_comment_ok(rest: &str) -> bool {
    let trimmed = trim_toml_ws(rest);
    trimmed.is_empty()
        || (trimmed.starts_with('#')
            && !trimmed
                .bytes()
                .any(|b| (b < 0x20 && b != b'\t') || b == 0x7F))
}

/// Scans `bytes` for the first `b'"'`, `b'\\'`, or ASCII control byte `< 0x20` (and optionally
/// `0x7F` when `REJECT_DEL` is set) using an 8-byte SWAR loop (zero `unsafe`, zero `as`).
#[inline]
fn find_plain_str_stop<const REJECT_DEL: bool>(bytes: &[u8]) -> Option<usize> {
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    const QUOTE_SPLAT: u64 = 0x2222_2222_2222_2222;
    const BS_SPLAT: u64 = 0x5C5C_5C5C_5C5C_5C5C;
    const DEL_SPLAT: u64 = 0x7F7F_7F7F_7F7F_7F7F;

    let (chunks, _) = bytes.as_chunks::<8>();
    let mut idx = 0_usize;
    for &chunk in chunks {
        let w = u64::from_ne_bytes(chunk);
        let has_ctrl = w.wrapping_sub(0x20 * LO) & !w & HI;
        let xq = w ^ QUOTE_SPLAT;
        let has_quote = xq.wrapping_sub(LO) & !xq & HI;
        let xb = w ^ BS_SPLAT;
        let has_bs = xb.wrapping_sub(LO) & !xb & HI;
        let mut mask = has_ctrl | has_quote | has_bs;
        if REJECT_DEL {
            let xd = w ^ DEL_SPLAT;
            mask |= xd.wrapping_sub(LO) & !xd & HI;
        }
        if mask != 0 {
            break;
        }
        idx = idx.saturating_add(8);
    }
    let tail = bytes.get(idx..)?;
    for (off, &b) in tail.iter().enumerate() {
        if b == b'"' || b == b'\\' || b < 0x20 || (REJECT_DEL && b == 0x7F) {
            return Some(idx.saturating_add(off));
        }
    }
    None
}

/// Parses a plain single-line TOML basic string (`"..."`) with zero escapes and zero control chars.
#[inline]
fn parse_toml_plain_string(val: &str) -> Option<(&str, &str)> {
    let rest = val.strip_prefix('"')?;
    let idx = find_plain_str_stop::<true>(rest.as_bytes())?;
    (rest.as_bytes().get(idx) == Some(&b'"'))
        .then(|| Some((rest.get(..idx)?, rest.get(idx.saturating_add(1)..)?)))
        .flatten()
}

/// Consumes one line of a TOML plain-string array; returns `Ok(true)` if `]` closed the array.
fn consume_toml_array_line<'a>(mut cur: &'a str, out: &mut Vec<Cow<'a, str>>) -> Result<bool, ()> {
    loop {
        if let Some(after) = cur.strip_prefix(']') {
            return trailing_toml_comment_ok(after).then_some(true).ok_or(());
        }
        if cur.is_empty() || cur.starts_with('#') {
            return trailing_toml_comment_ok(cur).then_some(false).ok_or(());
        }
        let (item, tail) = parse_toml_plain_string(cur).ok_or(())?;
        out.push(Cow::Borrowed(item));
        cur = trim_toml_ws(tail);
        if let Some(after_comma) = cur.strip_prefix(',') {
            cur = trim_toml_ws(after_comma);
        } else if !cur.starts_with(']') {
            return Err(());
        }
    }
}

#[derive(Clone, Copy)]
enum OpenArrayField {
    DependsOn,
    Protocols,
}

fn assign_toml_str<'a>(
    seen: &mut u8,
    bit: u8,
    slot: &mut Cow<'a, str>,
    val: &'a str,
) -> Option<()> {
    if (*seen & bit) != 0 {
        return None;
    }
    let (s, tail) = parse_toml_plain_string(val)?;
    trailing_toml_comment_ok(tail).then(|| {
        *slot = Cow::Borrowed(s);
        *seen |= bit;
    })
}

fn try_parse_protocol_manifest_fast(raw: &str) -> Option<ProtocolManifest<'_>> {
    let (mut top_seen, mut schema_version, mut hash_algorithm) =
        (0_u8, Cow::Borrowed(""), Cow::Borrowed(""));
    let mut modules = Vec::with_capacity((raw.len() / 220).max(8));
    let mut current: Option<(ProtocolManifestEntry<'_>, u8)> = None;
    let mut open_array: Option<OpenArrayField> = None;

    for raw_line in raw.split_inclusive('\n') {
        let line_no_nl = raw_line
            .strip_suffix('\n')
            .map_or(raw_line, |s| s.strip_suffix('\r').unwrap_or(s));
        if line_no_nl.as_bytes().contains(&b'\r') {
            return None;
        }
        let line = trim_toml_ws(line_no_nl);
        if line.is_empty() || line.starts_with('#') {
            if !trailing_toml_comment_ok(line) {
                return None;
            }
            continue;
        }
        if let Some(arr_field) = open_array {
            let (cur_mod, _) = current.as_mut()?;
            let target = match arr_field {
                OpenArrayField::DependsOn => &mut cur_mod.depends_on,
                OpenArrayField::Protocols => &mut cur_mod.protocols,
            };
            if consume_toml_array_line(line, target).ok()? {
                open_array = None;
            }
            continue;
        }
        if let Some(after_header) = line.strip_prefix("[[modules]]") {
            if !trailing_toml_comment_ok(after_header) {
                return None;
            }
            if let Some((prev, seen)) = current.take() {
                if (seen & 0b0001_1111) != 0b0001_1111 {
                    return None;
                }
                modules.push(prev);
            }
            current = Some((ProtocolManifestEntry::default(), 0));
            continue;
        }
        let (k, v) = line.split_once('=')?;
        let (key, val) = (trim_toml_ws(k), trim_toml_ws(v));
        if let Some((m, seen)) = current.as_mut() {
            match key {
                "id" => assign_toml_str(seen, 1, &mut m.id, val)?,
                "kind" => assign_toml_str(seen, 2, &mut m.kind, val)?,
                "path" => assign_toml_str(seen, 4, &mut m.path, val)?,
                "version" => assign_toml_str(seen, 8, &mut m.version, val)?,
                "sha256" => assign_toml_str(seen, 16, &mut m.sha256, val)?,
                "depends_on" | "protocols" => {
                    let (bit, field, target) = if key == "depends_on" {
                        (32, OpenArrayField::DependsOn, &mut m.depends_on)
                    } else {
                        (64, OpenArrayField::Protocols, &mut m.protocols)
                    };
                    if (*seen & bit) != 0 {
                        return None;
                    }
                    *seen |= bit;
                    if !consume_toml_array_line(trim_toml_ws(val.strip_prefix('[')?), target)
                        .ok()?
                    {
                        open_array = Some(field);
                    }
                }
                _ => return None,
            }
        } else {
            match key {
                "schema_version" => assign_toml_str(&mut top_seen, 1, &mut schema_version, val)?,
                "hash_algorithm" => assign_toml_str(&mut top_seen, 2, &mut hash_algorithm, val)?,
                _ => return None,
            }
        }
    }

    if open_array.is_some() || top_seen != 0b11 {
        return None;
    }
    let (last, seen) = current.take()?;
    if (seen & 0b0001_1111) != 0b0001_1111 {
        return None;
    }
    modules.push(last);
    Some(ProtocolManifest {
        schema_version,
        hash_algorithm,
        modules,
    })
}

#[derive(Default)]
struct ContractJsonEntry<'a> {
    id: Option<Cow<'a, str>>,
    address: Option<Cow<'a, str>>,
    chain_id: Option<u64>,
    has_chain_name: bool,
    chain_name: Option<Cow<'a, str>>,
    chain: Option<Cow<'a, str>>,
    proxy_kind: Option<Cow<'a, str>>,
    proxy_mode: Option<Cow<'a, str>>,
}

#[derive(Default)]
struct StandardJsonEntry<'a> {
    id: Option<Cow<'a, str>>,
    abi_path: Option<Cow<'a, str>>,
}

#[derive(Default)]
struct ContractsManifestDoc<'a> {
    contracts: Vec<ContractJsonEntry<'a>>,
    standards: Vec<StandardJsonEntry<'a>>,
}

struct JsonCursor<'a> {
    raw: &'a str,
    pos: usize,
}

impl<'a> JsonCursor<'a> {
    #[inline]
    fn peek(&self) -> Option<u8> {
        self.raw.as_bytes().get(self.pos).copied()
    }

    #[inline]
    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\n' | b'\r' | b'\t')) {
            self.pos = self.pos.saturating_add(1);
        }
    }

    #[inline]
    fn eat(&mut self, expected: u8) -> Option<()> {
        (self.peek() == Some(expected)).then(|| self.pos = self.pos.saturating_add(1))
    }

    #[inline]
    fn eat_literal(&mut self, lit: &[u8]) -> Option<()> {
        self.raw
            .as_bytes()
            .get(self.pos..)?
            .starts_with(lit)
            .then(|| self.pos = self.pos.saturating_add(lit.len()))
    }

    #[inline]
    fn next_delim(&mut self, close: u8) -> Option<bool> {
        self.skip_ws();
        match self.peek()? {
            b',' => {
                self.pos = self.pos.saturating_add(1);
                self.skip_ws();
                Some(true)
            }
            b if b == close => {
                self.pos = self.pos.saturating_add(1);
                Some(false)
            }
            _ => None,
        }
    }

    #[inline]
    fn parse_object<F: FnMut(&mut Self, &'a str) -> Option<()>>(&mut self, mut f: F) -> Option<()> {
        self.skip_ws();
        self.eat(b'{')?;
        self.skip_ws();
        if self.eat(b'}').is_some() {
            return Some(());
        }
        loop {
            let key = self.parse_plain_str()?;
            self.skip_ws();
            self.eat(b':')?;
            f(self, key)?;
            if !self.next_delim(b'}')? {
                return Some(());
            }
        }
    }

    #[inline]
    fn parse_array<F: FnMut(&mut Self) -> Option<()>>(&mut self, mut f: F) -> Option<()> {
        self.skip_ws();
        self.eat(b'[')?;
        self.skip_ws();
        if self.eat(b']').is_some() {
            return Some(());
        }
        loop {
            f(self)?;
            if !self.next_delim(b']')? {
                return Some(());
            }
        }
    }

    /// Parses an unescaped RFC 8259 JSON string directly as `&'a str` using 8-byte SWAR scan.
    #[inline]
    fn parse_plain_str(&mut self) -> Option<&'a str> {
        self.eat(b'"')?;
        let start = self.pos;
        let rest = self.raw.as_bytes().get(start..)?;
        let offset = find_plain_str_stop::<false>(rest)?;
        if rest.get(offset) != Some(&b'"') {
            return None;
        }
        let end = start.saturating_add(offset);
        self.pos = end.saturating_add(1);
        self.raw.get(start..end)
    }

    #[inline]
    fn parse_opt_str_field(
        &mut self,
        seen: &mut u8,
        bit: u8,
        slot: &mut Option<Cow<'a, str>>,
    ) -> Option<()> {
        if (*seen & bit) != 0 {
            return None;
        }
        *seen |= bit;
        self.skip_ws();
        *slot = match self.peek()? {
            b'"' => Some(Cow::Borrowed(self.parse_plain_str()?)),
            b'n' => {
                self.eat_literal(b"null")?;
                None
            }
            _ => return None,
        };
        Some(())
    }

    /// Parses a strict non-negative RFC 8259 integer starting at `self.pos` (no leading ws).
    #[inline]
    fn parse_u64_digits(&mut self) -> Option<u64> {
        let first = self.peek()?;
        if !first.is_ascii_digit() {
            return None;
        }
        let mut val = u64::from(first.saturating_sub(b'0'));
        self.pos = self.pos.saturating_add(1);
        if first == b'0' {
            return self
                .peek()
                .is_none_or(|b| !b.is_ascii_digit() && !matches!(b, b'.' | b'e' | b'E'))
                .then_some(0);
        }
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                val = val
                    .checked_mul(10)?
                    .checked_add(u64::from(b.saturating_sub(b'0')))?;
                self.pos = self.pos.saturating_add(1);
            } else if matches!(b, b'.' | b'e' | b'E') {
                return None;
            } else {
                break;
            }
        }
        Some(val)
    }

    /// Strictly skips a valid RFC 8259 JSON value with zero allocations (falling back on escapes
    /// or floating-point numbers so `serde_json` handles them).
    fn skip_value(&mut self, depth: usize) -> Option<()> {
        if depth > 16 {
            return None;
        }
        self.skip_ws();
        match self.peek()? {
            b'"' => self.parse_plain_str().map(|_| ()),
            b'{' => self.parse_object(|c, _| c.skip_value(depth.saturating_add(1))),
            b'[' => self.parse_array(|c| c.skip_value(depth.saturating_add(1))),
            b't' => self.eat_literal(b"true"),
            b'f' => self.eat_literal(b"false"),
            b'n' => self.eat_literal(b"null"),
            b'-' => {
                self.pos = self.pos.saturating_add(1);
                self.parse_u64_digits().map(|_| ())
            }
            b'0'..=b'9' => self.parse_u64_digits().map(|_| ()),
            _ => None,
        }
    }

    fn parse_contract_entry(&mut self) -> Option<ContractJsonEntry<'a>> {
        let (mut e, mut seen) = (ContractJsonEntry::default(), 0_u8);
        self.parse_object(|c, key| match key {
            "id" => c.parse_opt_str_field(&mut seen, 1, &mut e.id),
            "address" => c.parse_opt_str_field(&mut seen, 2, &mut e.address),
            "chain_id" if (seen & 4) == 0 => {
                seen |= 4;
                c.skip_ws();
                e.chain_id = Some(c.parse_u64_digits()?);
                Some(())
            }
            "chain_id" => None,
            "chain_name" => {
                e.has_chain_name = true;
                c.parse_opt_str_field(&mut seen, 8, &mut e.chain_name)
            }
            "chain" => c.parse_opt_str_field(&mut seen, 16, &mut e.chain),
            "proxy_kind" => c.parse_opt_str_field(&mut seen, 32, &mut e.proxy_kind),
            "proxy_mode" => c.parse_opt_str_field(&mut seen, 64, &mut e.proxy_mode),
            _ => c.skip_value(0),
        })?;
        Some(e)
    }

    fn parse_standard_entry(&mut self) -> Option<StandardJsonEntry<'a>> {
        let (mut e, mut seen) = (StandardJsonEntry::default(), 0_u8);
        self.parse_object(|c, key| match key {
            "id" => c.parse_opt_str_field(&mut seen, 1, &mut e.id),
            "abi_path" => c.parse_opt_str_field(&mut seen, 2, &mut e.abi_path),
            _ => c.skip_value(0),
        })?;
        Some(e)
    }
}

fn try_parse_contracts_manifest_fast(raw: &str) -> Option<ContractsManifestDoc<'_>> {
    let mut cur = JsonCursor { raw, pos: 0 };
    let mut doc = ContractsManifestDoc::default();
    let (mut seen_contracts, mut seen_standards) = (false, false);
    cur.parse_object(|c, key| match key {
        "contracts" if !seen_contracts => {
            seen_contracts = true;
            doc.contracts.reserve((raw.len() / 700).max(8));
            c.parse_array(|inner| {
                doc.contracts.push(inner.parse_contract_entry()?);
                Some(())
            })
        }
        "standards" if !seen_standards => {
            seen_standards = true;
            c.parse_array(|inner| {
                doc.standards.push(inner.parse_standard_entry()?);
                Some(())
            })
        }
        "contracts" | "standards" => None,
        _ => c.skip_value(0),
    })?;
    cur.skip_ws();
    (cur.pos == raw.len()).then_some(doc)
}

fn contracts_manifest_from_value(val: &Value) -> ContractsManifestDoc<'static> {
    let s = |o: &Value, k: &str| {
        o.get(k)
            .and_then(Value::as_str)
            .map(|v| Cow::Owned(v.to_owned()))
    };
    let arr = |k: &str| {
        val.get(k)
            .and_then(Value::as_array)
            .map_or(&[][..], Vec::as_slice)
    };
    ContractsManifestDoc {
        contracts: arr("contracts")
            .iter()
            .map(|e| ContractJsonEntry {
                id: s(e, "id"),
                address: s(e, "address"),
                chain_id: e.get("chain_id").and_then(Value::as_u64),
                has_chain_name: e.get("chain_name").is_some(),
                chain_name: s(e, "chain_name"),
                chain: s(e, "chain"),
                proxy_kind: s(e, "proxy_kind"),
                proxy_mode: s(e, "proxy_mode"),
            })
            .collect(),
        standards: arr("standards")
            .iter()
            .map(|e| StandardJsonEntry {
                id: s(e, "id"),
                abi_path: s(e, "abi_path"),
            })
            .collect(),
    }
}

fn parse_contracts_manifest(raw: &str) -> Result<ContractsManifestDoc<'_>, String> {
    if let Some(fast) = try_parse_contracts_manifest_fast(raw) {
        return Ok(fast);
    }
    let val: Value = serde_json::from_str(raw)
        .map_err(|e| format!("failed parsing contracts/manifest.json: {e}"))?;
    Ok(contracts_manifest_from_value(&val))
}

pub(super) fn generate(
    workspace_root: &Path,
    regs: &WorkspaceRegistries,
    files: &mut GeneratedFiles,
) -> Result<(), String> {
    // Verify live registries cleanly with full SHA-256 verification.
    let contracts_dir = workspace_root.join("contracts");
    let verified_summary = regs
        .protocols
        .verify_all_modules(&regs.contracts)
        .map_err(|e| format!("ProtocolModuleRegistry verification failed: {e}"))?;

    // Parse protocols/manifest.toml for full module metadata + depends_on DAG.
    let proto_manifest_raw = fs::read_to_string(workspace_root.join("protocols/manifest.toml"))
        .map_err(|e| format!("failed reading protocols/manifest.toml: {e}"))?;
    let proto_manifest = parse_protocol_manifest(&proto_manifest_raw)?;

    // Exact byte-identical mirror of contracts/manifest.json.
    let contracts_json_raw = fs::read_to_string(contracts_dir.join("manifest.json"))
        .map_err(|e| format!("failed reading contracts/manifest.json: {e}"))?;
    let contracts_doc = parse_contracts_manifest(&contracts_json_raw)?;

    let declared_count = verified_summary.protocols_declared.len();
    let bindings_count = verified_summary.contracts_verified;

    emit_protocols_catalog_json(&proto_manifest, declared_count, bindings_count, files)?;
    emit_protocols_mdx(&proto_manifest, files);
    emit_contracts_mdx(&contracts_doc, files);

    files.insert(
        String::from("docs/public/schemas/contracts-manifest.json"),
        contracts_json_raw,
    );

    Ok(())
}

fn push_json_str(out: &mut String, s: &str) -> Result<(), String> {
    if !s.bytes().any(|b| b < 0x20 || b == b'"' || b == b'\\') {
        out.push('"');
        out.push_str(s);
        out.push('"');
        return Ok(());
    }
    out.push_str(
        &serde_json::to_string(s)
            .map_err(|e| format!("failed encoding protocols-catalog.json: {e}"))?,
    );
    Ok(())
}

fn push_json_str_array(out: &mut String, items: &[Cow<'_, str>]) -> Result<(), String> {
    if items.is_empty() {
        out.push_str("[]");
        return Ok(());
    }
    out.push_str("[\n");
    for (idx, item) in items.iter().enumerate() {
        out.push_str(if idx > 0 { ",\n        " } else { "        " });
        push_json_str(out, item.as_ref())?;
    }
    out.push_str("\n      ]");
    Ok(())
}

fn emit_protocols_catalog_json(
    manifest: &ProtocolManifest<'_>,
    declared_protocols: usize,
    verified_bindings: usize,
    files: &mut GeneratedFiles,
) -> Result<(), String> {
    let mut raw = String::with_capacity(
        manifest
            .modules
            .len()
            .saturating_mul(360)
            .saturating_add(256),
    );
    let _ = write!(
        raw,
        "{{\n  \"declared_protocols\": {declared_protocols},\n  \"hash_algorithm\": "
    );
    push_json_str(&mut raw, manifest.hash_algorithm.as_ref())?;
    let _ = write!(
        raw,
        ",\n  \"module_count\": {},\n  \"modules\": ",
        manifest.modules.len()
    );
    if manifest.modules.is_empty() {
        raw.push_str("[],\n  \"schema_version\": ");
    } else {
        raw.push_str("[\n");
        for (idx, m) in manifest.modules.iter().enumerate() {
            raw.push_str(if idx > 0 {
                ",\n    {\n      \"depends_on\": "
            } else {
                "    {\n      \"depends_on\": "
            });
            push_json_str_array(&mut raw, &m.depends_on)?;
            for (pfx, v) in [
                (",\n      \"id\": ", &m.id),
                (",\n      \"kind\": ", &m.kind),
                (",\n      \"path\": ", &m.path),
            ] {
                raw.push_str(pfx);
                push_json_str(&mut raw, v.as_ref())?;
            }
            raw.push_str(",\n      \"protocols\": ");
            push_json_str_array(&mut raw, &m.protocols)?;
            for (pfx, v) in [
                (",\n      \"sha256\": ", &m.sha256),
                (",\n      \"version\": ", &m.version),
            ] {
                raw.push_str(pfx);
                push_json_str(&mut raw, v.as_ref())?;
            }
            raw.push_str("\n    }");
        }
        raw.push_str("\n  ],\n  \"schema_version\": ");
    }
    push_json_str(&mut raw, manifest.schema_version.as_ref())?;
    let _ = writeln!(raw, ",\n  \"verified_bindings\": {verified_bindings}\n}}");
    files.insert(
        String::from("docs/public/schemas/protocols-catalog.json"),
        raw,
    );
    Ok(())
}

#[inline]
fn mdx_escape_cow(raw: &str) -> Cow<'_, str> {
    if raw
        .bytes()
        .any(|b| matches!(b, b'|' | b'\n' | b'\r' | b'<' | b'>' | b'{' | b'}'))
    {
        Cow::Owned(mdx_escape_cell(raw))
    } else {
        Cow::Borrowed(raw)
    }
}

#[inline]
fn push_mdx_escaped(out: &mut String, raw: &str) {
    out.push_str(&mdx_escape_cow(raw));
}

/// How one known module kind renders on the protocol modules page.
struct ModuleKindSection {
    kind: &'static str,
    heading: &'static str,
    /// Sentence under the heading, or `None` when the module list lead-in already says it.
    intro: Option<&'static str>,
    /// The intro claims each module declares exactly one protocol, so it is left out when a
    /// module of this kind declares none or several.
    intro_needs_single_protocol: bool,
}

/// Display order and wording for each known module kind.
/// Kinds missing from this table still render, after these, under their raw kind name.
const MODULE_KIND_SECTIONS: [ModuleKindSection; 3] = [
    ModuleKindSection {
        kind: "archetype",
        heading: "Archetypes",
        intro: Some("Archetypes are reusable templates that other modules build on."),
        intro_needs_single_protocol: false,
    },
    ModuleKindSection {
        kind: "protocol",
        heading: "Protocols",
        intro: Some("Each of these modules defines one concrete protocol."),
        intro_needs_single_protocol: true,
    },
    ModuleKindSection {
        kind: "catalog",
        heading: "Catalog",
        intro: None,
        intro_needs_single_protocol: false,
    },
];

/// Module kind whose modules are reusable templates; a module built only on these declares its
/// protocols directly from archetypes.
const ARCHETYPE_KIND: &str = "archetype";

fn emit_protocols_mdx(manifest: &ProtocolManifest<'_>, files: &mut GeneratedFiles) {
    let mut out = String::with_capacity(16_384);
    out.push_str(&page_frontmatter(
        "Protocol Modules",
        Some(
            "Built-in HCL protocol modules, the protocols each one declares, and how the modules depend on each other.",
        ),
        SearchIndexing::Indexed,
    ));
    out.push_str(
        "import { StaticAssetLink } from '../../../../src/components/RustdocLink'\n\n\
         # Protocol Modules\n\n\
         Each module is an `.hcl` file pinned by version and SHA-256. \
         The <StaticAssetLink path=\"/schemas/protocols-catalog.json\">catalog JSON</StaticAssetLink> lists the full digest a `module` block needs. \
         [Built-in Protocols](/guides/protocols) shows an import, and [Contracts](/reference/protocols/contracts) lists addresses.\n",
    );

    let modules_by_path: HashMap<&str, &ProtocolManifestEntry<'_>> = manifest
        .modules
        .iter()
        .map(|m| (m.path.as_ref(), m))
        .collect();

    let mut kinds: Vec<&str> = MODULE_KIND_SECTIONS.iter().map(|s| s.kind).collect();
    let extra_kinds: BTreeSet<&str> = manifest
        .modules
        .iter()
        .map(|m| m.kind.as_ref())
        .filter(|k| !kinds.contains(k))
        .collect();
    kinds.extend(extra_kinds);

    let mut group: Vec<&ProtocolManifestEntry<'_>> = Vec::with_capacity(manifest.modules.len());
    for kind in kinds {
        group.clear();
        group.extend(manifest.modules.iter().filter(|m| m.kind.as_ref() == kind));
        if group.is_empty() {
            continue;
        }
        let section = MODULE_KIND_SECTIONS.iter().find(|s| s.kind == kind);
        let heading = section.map_or(kind, |s| s.heading);
        let intro = section
            .filter(|s| {
                !s.intro_needs_single_protocol || group.iter().all(|m| m.protocols.len() == 1)
            })
            .and_then(|s| s.intro);
        out.push_str("\n## ");
        push_mdx_escaped(&mut out, heading);
        out.push_str("\n\n");
        emit_module_group(&group, intro, &modules_by_path, &mut out);
    }

    out.push_str(
        "\nGenerated from `protocols/manifest.toml` after verifying each module's SHA-256 pin.\n",
    );

    files.insert(
        String::from("docs/pages/reference/protocols/index.mdx"),
        out,
    );
}

/// Returns true when `module` lives at `protocols/<module id>/protocol.hcl`.
fn has_conventional_source(module: &ProtocolManifestEntry<'_>) -> bool {
    module
        .path
        .as_ref()
        .strip_prefix("protocols/")
        .and_then(|rest| rest.strip_suffix("/protocol.hcl"))
        .is_some_and(|dir| dir == module.id.as_ref())
}

/// Module IDs that `module` depends on, sorted and MDX-escaped. The manifest records dependencies
/// as module paths, so each one is mapped back to the ID of the module at that path; a path that
/// matches no module is shown as written.
fn dependency_ids<'a>(
    module: &'a ProtocolManifestEntry<'a>,
    modules_by_path: &HashMap<&str, &'a ProtocolManifestEntry<'a>>,
) -> Vec<Cow<'a, str>> {
    let mut ids: Vec<Cow<'a, str>> = module
        .depends_on
        .iter()
        .map(|dep| {
            let raw = modules_by_path
                .get(dep.as_ref())
                .map_or_else(|| dep.as_ref(), |m| m.id.as_ref());
            mdx_escape_cow(raw)
        })
        .collect();
    ids.sort_unstable();
    ids.dedup();
    ids
}

/// Joins prose list items as "a, b and c".
pub(super) fn join_with_and(items: &[String]) -> String {
    match items {
        [] => String::new(),
        [only] => only.clone(),
        [init @ .., last] => format!("{} and {last}", init.join(", ")),
    }
}

fn push_csv(out: &mut String, items: &[Cow<'_, str>]) {
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push_str(item.as_ref());
    }
}

/// The sentence that replaces a Protocol column: each tabled module declares the protocol named
/// after its own ID, except the renamed ones and those that declare none, which it names. When no
/// module keeps its own ID, it names only the exceptions.
fn protocol_sentence(tabled: &[&ProtocolManifestEntry<'_>]) -> String {
    let (mut renamed, mut bare, mut keeps_own_id) = (Vec::new(), Vec::new(), false);
    for m in tabled {
        match m.protocols.first() {
            Some(p) if p.as_ref() == m.id.as_ref() => keeps_own_id = true,
            Some(p) => renamed.push(format!("`{}` declares `{}`", m.id, mdx_escape_cow(p))),
            None => bare.push(format!("`{}`", m.id)),
        }
    }
    let mut out = String::new();
    if keeps_own_id {
        out.push_str("Each module declares the protocol with its own ID");
        if !renamed.is_empty() {
            out.push_str(", except that ");
            out.push_str(&join_with_and(&renamed));
        }
        out.push('.');
    } else if !renamed.is_empty() {
        out.push_str(&join_with_and(&renamed));
        out.push('.');
    }
    if !bare.is_empty() {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(&join_with_and(&bare));
        out.push_str(if bare.len() > 1 {
            " declare no protocol."
        } else {
            " declares no protocol."
        });
    }
    out
}

/// Renders one module kind: `intro` (plus the shared source path when every module follows it,
/// and one sentence naming each protocol that differs from its module ID), a short table keyed
/// by module for modules that declare at most one protocol, then a paragraph for each module
/// that declares several, so no table cell ever holds a long list. A module's dependencies are
/// shown as the module IDs it builds on.
fn emit_module_group<'a>(
    modules: &[&'a ProtocolManifestEntry<'a>],
    intro: Option<&str>,
    modules_by_path: &HashMap<&str, &'a ProtocolManifestEntry<'a>>,
    out: &mut String,
) {
    let (listed, tabled): (Vec<_>, Vec<_>) =
        modules.iter().copied().partition(|m| m.protocols.len() > 1);
    let show_protocol = tabled.iter().any(|m| !m.protocols.is_empty());
    let show_builds_on = tabled.iter().any(|m| !m.depends_on.is_empty());
    // The Source column is replaced by one sentence only when every row follows the pattern.
    let conventional_sources = show_protocol && tabled.iter().all(|m| has_conventional_source(m));

    let mut wrote_lead = false;
    let mut push_lead = |out: &mut String, text: &str| {
        if wrote_lead {
            out.push(' ');
        }
        out.push_str(text);
        wrote_lead = true;
    };
    if let Some(text) = intro {
        push_lead(out, text);
    }
    if conventional_sources {
        push_lead(
            out,
            "A module's `source` is `protocols/<module>/protocol.hcl`.",
        );
    }
    if show_protocol {
        push_lead(out, &protocol_sentence(&tabled));
    }
    if wrote_lead {
        out.push_str("\n\n");
    }

    if !tabled.is_empty() {
        out.push_str(match (conventional_sources, show_builds_on) {
            (true, true) => "| Module | Builds on |\n| :--- | :--- |\n",
            (true, false) => "| Module |\n| :--- |\n",
            (false, true) => "| Module | Source | Builds on |\n| :--- | :--- | :--- |\n",
            (false, false) => "| Module | Source |\n| :--- | :--- |\n",
        });
        for m in &tabled {
            out.push_str("| `");
            out.push_str(m.id.as_ref());
            out.push_str("` |");
            if !conventional_sources {
                out.push_str(" `");
                out.push_str(m.path.as_ref());
                out.push_str("` |");
            }
            if show_builds_on {
                out.push(' ');
                let deps = dependency_ids(m, modules_by_path);
                if deps.is_empty() {
                    out.push('—');
                } else {
                    push_csv(out, &deps);
                }
                out.push_str(" |");
            }
            out.push('\n');
        }
    }

    for (idx, m) in listed.iter().enumerate() {
        if idx > 0 || !tabled.is_empty() {
            out.push('\n');
        }
        let deps = dependency_ids(m, modules_by_path);
        let only_archetypes = !m.depends_on.is_empty()
            && m.depends_on.iter().all(|dep| {
                modules_by_path
                    .get(dep.as_ref())
                    .is_some_and(|d| d.kind.as_ref() == ARCHETYPE_KIND)
            });
        let lead = if only_archetypes {
            "declares these protocols directly from archetypes"
        } else {
            "declares these protocols"
        };
        let mut protocols: Vec<Cow<'_, str>> =
            m.protocols.iter().map(|p| mdx_escape_cow(p)).collect();
        protocols.sort_unstable();
        let _ = write!(out, "The `{}` module (`{}`) {lead}: ", m.id, m.path);
        push_csv(out, &protocols);
        out.push_str(".\n");
        if let [init @ .., last] = deps.as_slice() {
            out.push_str("\nIt builds on ");
            if !init.is_empty() {
                push_csv(out, init);
                out.push_str(" and ");
            }
            out.push_str(last.as_ref());
            out.push_str(".\n");
        }
    }
}

/// Uppercases the first character of a manifest chain name for use as a section heading.
fn push_chain_heading(out: &mut String, chain_name: &str) {
    let Some((first_byte, rest)) = chain_name.as_bytes().split_first() else {
        return;
    };
    if first_byte.is_ascii()
        && !matches!(first_byte, b'|' | b'\n' | b'\r' | b'<' | b'>' | b'{' | b'}')
    {
        out.push(char::from(first_byte.to_ascii_uppercase()));
        if let Ok(rest_str) = std::str::from_utf8(rest) {
            push_mdx_escaped(out, rest_str);
        }
        return;
    }
    let mut chars = chain_name.chars();
    let heading: String = chars.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(chars).collect()
    });
    push_mdx_escaped(out, &heading);
}

/// Reader-facing name for a manifest `proxy_kind`, or `None` when the contract is not a proxy.
/// Unknown kinds are shown as written.
fn proxy_label(kind: &str) -> Option<Cow<'_, str>> {
    let label = match kind {
        k if k.is_empty() || k.eq_ignore_ascii_case("none") => return None,
        "Eip1967" => "EIP-1967",
        "Eip1967Beacon" => "EIP-1967 beacon",
        "Eip1167Clone" => "EIP-1167 clone",
        "Eip2535Diamond" => "EIP-2535 diamond",
        "CompoundMTokenDelegator" => "Compound delegator",
        "CompoundUnitroller" => "Compound unitroller",
        other => return Some(mdx_escape_cow(other)),
    };
    Some(Cow::Borrowed(label))
}

/// Proxy label of one contract entry, read from `proxy_kind` (or the older `proxy_mode`).
fn entry_proxy<'a>(entry: &'a ContractJsonEntry<'a>) -> Option<Cow<'a, str>> {
    entry
        .proxy_kind
        .as_deref()
        .or(entry.proxy_mode.as_deref())
        .and_then(proxy_label)
}

/// Component around each chain's address table (`src/components/RustdocLink.tsx`). It renders
/// `div.hpm-address-table`, which `_root.css` stacks as records whenever its column is narrower
/// than the table needs (a tablet's, too), not only below Vocs' md breakpoint like other keyed
/// tables. Its Markdown renderer keeps only the table in the page's Markdown twin.
const ADDRESS_TABLE: &str = "AddressTable";

#[derive(Default)]
struct ChainContractGroup<'a> {
    has_proxy: bool,
    has_non_proxy: bool,
    rows: Vec<(&'a str, &'a str, Option<Cow<'a, str>>)>,
}

fn push_chain_contract_section(
    out: &mut String,
    chain_id: u64,
    chain_name: &str,
    group: &ChainContractGroup<'_>,
) {
    out.push_str("\n## ");
    push_chain_heading(out, chain_name);
    out.push_str("\n\n");

    let (show_proxy, has_id) = (group.has_proxy, chain_id != u64::MAX);
    if has_id {
        let _ = write!(out, "Chain ID {chain_id}.");
    }
    if !show_proxy {
        out.push_str(if has_id {
            " None of these contracts is a proxy."
        } else {
            "None of these contracts is a proxy."
        });
    }
    let _ = write!(out, "\n\n<{ADDRESS_TABLE}>\n\n");
    out.push_str(if show_proxy {
        "| Contract | Address | Proxy |\n| :--- | :--- | :--- |\n"
    } else {
        "| Contract | Address |\n| :--- | :--- |\n"
    });
    for (id, addr, proxy) in &group.rows {
        out.push_str("| `");
        out.push_str(id);
        out.push_str("` | `");
        out.push_str(addr);
        out.push_str("` |");
        if show_proxy {
            out.push(' ');
            if let Some(label) = proxy {
                out.push_str(label.as_ref());
            }
            out.push_str(" |");
        }
        out.push('\n');
    }
    let _ = writeln!(out, "\n</{ADDRESS_TABLE}>");
}

fn emit_contracts_mdx(contracts_doc: &ContractsManifestDoc<'_>, files: &mut GeneratedFiles) {
    // Keyed by numeric chain ID first so sections follow chain order (1, 10, 8453, ...).
    let mut by_chain: BTreeMap<(u64, &str), ChainContractGroup<'_>> = BTreeMap::new();
    for entry in &contracts_doc.contracts {
        let chain_id = entry.chain_id.unwrap_or(u64::MAX);
        let chain_name = if entry.has_chain_name {
            entry.chain_name.as_deref().unwrap_or("unknown")
        } else {
            entry.chain.as_deref().unwrap_or("unknown")
        };
        let proxy = entry_proxy(entry);
        let group = by_chain.entry((chain_id, chain_name)).or_default();
        if proxy.is_some() {
            group.has_proxy = true;
        } else {
            group.has_non_proxy = true;
        }
        group.rows.push((
            entry.id.as_deref().unwrap_or(""),
            entry.address.as_deref().unwrap_or(""),
            proxy,
        ));
    }

    // A chain table shows a Proxy column only when at least one of its contracts is a proxy.
    let has_empty_proxy_cell = by_chain.values().any(|g| g.has_proxy && g.has_non_proxy);
    let mut out = String::with_capacity(24_576);
    out.push_str(&page_frontmatter(
        "Contracts",
        Some(
            "Verified contract addresses and proxy types, grouped by chain, plus the shared standard ABIs.",
        ),
        SearchIndexing::Indexed,
    ));
    out.push_str(
        "import { AddressTable, StaticAssetLink } from '../../../../src/components/RustdocLink'\n\n\
         # Contracts\n\n\
         Addresses are EIP-55 checksummed. ",
    );
    if has_empty_proxy_cell {
        out.push_str("An empty Proxy cell means the contract is not a proxy. ");
    }
    out.push_str(
        "The <StaticAssetLink path=\"/schemas/contracts-manifest.json\">manifest JSON</StaticAssetLink> \
         also records each contract's protocol and pins its codehash and ABI SHA-256.\n",
    );

    for ((chain_id, chain_name), group) in &by_chain {
        push_chain_contract_section(&mut out, *chain_id, chain_name, group);
    }

    if !contracts_doc.standards.is_empty() {
        out.push_str(
            "\n## Standard ABIs\n\n\
             Shared ABIs for common token standards.\n\n\
             | Standard | ABI file |\n| :--- | :--- |\n",
        );
        for std_entry in &contracts_doc.standards {
            out.push_str("| `");
            out.push_str(std_entry.id.as_deref().unwrap_or(""));
            out.push_str("` | `");
            out.push_str(std_entry.abi_path.as_deref().unwrap_or(""));
            out.push_str("` |\n");
        }
    }

    out.push_str("\nGenerated from `contracts/manifest.json`.\n");
    files.insert(
        String::from("docs/pages/reference/protocols/contracts.mdx"),
        out,
    );
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;
    use std::collections::{BTreeMap, HashMap};

    use serde_json::json;

    use super::{
        ProtocolManifestEntry, emit_contracts_mdx, emit_module_group, join_with_and,
        parse_contracts_manifest, parse_protocol_manifest, protocol_sentence, proxy_label,
        push_chain_heading,
    };

    fn chain_heading(chain_name: &str) -> String {
        let mut out = String::with_capacity(chain_name.len());
        push_chain_heading(&mut out, chain_name);
        out
    }

    fn module(id: &str, protocols: &[&str], depends_on: &[&str]) -> ProtocolManifestEntry<'static> {
        ProtocolManifestEntry {
            id: Cow::Owned(id.to_owned()),
            kind: Cow::Borrowed("protocol"),
            path: Cow::Owned(format!("protocols/{id}/protocol.hcl")),
            version: Cow::Borrowed("1.0.0"),
            sha256: Cow::Borrowed("00"),
            depends_on: depends_on
                .iter()
                .map(|d| Cow::Owned((*d).to_owned()))
                .collect(),
            protocols: protocols
                .iter()
                .map(|p| Cow::Owned((*p).to_owned()))
                .collect(),
        }
    }

    #[test]
    fn protocol_tables_are_keyed_by_module() {
        let renamed = module("aerodrome_cl", &["aerodrome_slipstream"], &[]);
        let same = module("weth", &["weth"], &[]);
        let dependent = module("aave_v3", &["aave_v3"], &["protocols/weth/protocol.hcl"]);
        let bare = module("helpers", &[], &[]);
        let modules = [&renamed, &same, &dependent, &bare];
        let by_path: HashMap<&str, &ProtocolManifestEntry<'_>> =
            modules.iter().map(|m| (m.path.as_ref(), *m)).collect();
        let mut out = String::new();
        emit_module_group(&modules, None, &by_path, &mut out);
        assert!(
            out.contains("| Module | Builds on |\n| :--- | :--- |\n"),
            "the table is keyed by module: {out}"
        );
        assert!(!out.contains("| Protocol |"), "no Protocol column: {out}");
        assert!(
            out.contains("| `aave_v3` | weth |"),
            "dependencies show module IDs: {out}"
        );
        assert!(
            out.contains(
                "Each module declares the protocol with its own ID, except that `aerodrome_cl` declares `aerodrome_slipstream`. `helpers` declares no protocol."
            ),
            "the sentence names the renamed pair and the bare module: {out}"
        );
    }

    #[test]
    fn protocol_sentence_uses_the_plural_for_several_bare_modules() {
        let same = module("weth", &["weth"], &[]);
        let helpers = module("helpers", &[], &[]);
        let math = module("math", &[], &[]);
        assert_eq!(
            protocol_sentence(&[&same, &helpers, &math]),
            "Each module declares the protocol with its own ID. `helpers` and `math` declare no protocol.",
            "two bare modules take `declare`"
        );
        assert_eq!(
            protocol_sentence(&[&same]),
            "Each module declares the protocol with its own ID.",
            "no exception, no tail"
        );
    }

    #[test]
    fn protocol_sentence_has_no_lead_when_no_module_keeps_its_id() {
        let helpers = module("helpers", &[], &[]);
        let math = module("math", &[], &[]);
        let renamed = module("aerodrome_cl", &["aerodrome_slipstream"], &[]);
        assert_eq!(
            protocol_sentence(&[&helpers, &math]),
            "`helpers` and `math` declare no protocol.",
            "every module bare"
        );
        assert_eq!(
            protocol_sentence(&[&renamed, &helpers]),
            "`aerodrome_cl` declares `aerodrome_slipstream`. `helpers` declares no protocol.",
            "every protocol renamed"
        );
    }

    #[test]
    fn chain_headings_are_capitalized() {
        assert_eq!(
            chain_heading("ethereum"),
            "Ethereum",
            "first letter is uppercased"
        );
        assert_eq!(chain_heading(""), "", "empty names stay empty");
    }

    #[test]
    fn proxy_labels_are_readable() {
        assert_eq!(proxy_label("None"), None, "non-proxies get an empty cell");
        assert_eq!(proxy_label(""), None, "a missing kind is not a proxy");
        assert_eq!(
            proxy_label("Eip1967Beacon").as_deref(),
            Some("EIP-1967 beacon"),
            "known kinds use their standard name"
        );
        assert_eq!(
            proxy_label("Custom<Kind>").as_deref(),
            Some("Custom&lt;Kind&gt;"),
            "unknown kinds are shown as written, MDX-escaped"
        );
    }

    #[test]
    fn prose_lists_join_with_and() {
        let items = |xs: &[&str]| xs.iter().map(|x| String::from(*x)).collect::<Vec<_>>();
        assert_eq!(join_with_and(&[]), "", "no items");
        assert_eq!(join_with_and(&items(&["a"])), "a", "one item");
        assert_eq!(join_with_and(&items(&["a", "b"])), "a and b", "two items");
        assert_eq!(
            join_with_and(&items(&["a", "b", "c"])),
            "a, b and c",
            "commas before the final and"
        );
    }

    #[test]
    fn address_tables_are_wrapped_for_the_ledger_container() {
        let manifest = json!({
            "contracts": [
                {"id": "pool_eth", "chain_id": 1, "chain_name": "ethereum",
                 "address": "0x00000000000000000000000000000000000000a1", "proxy_kind": "Eip1967"},
                {"id": "router_eth", "chain_id": 1, "chain_name": "ethereum",
                 "address": "0x00000000000000000000000000000000000000a2"},
                {"id": "router_op", "chain_id": 10, "chain_name": "optimism",
                 "address": "0x00000000000000000000000000000000000000a3"}
            ],
            "standards": [{"id": "erc20", "abi_path": "abis/standards/ERC20.json"}]
        });
        let raw = manifest.to_string();
        let doc = parse_contracts_manifest(&raw).expect("parse manifest");
        let mut files = BTreeMap::new();
        emit_contracts_mdx(&doc, &mut files);
        let page = files
            .get("docs/pages/reference/protocols/contracts.mdx")
            .expect("contracts page");
        assert_eq!(
            page.matches("<AddressTable>\n\n| Contract | Address")
                .count(),
            2,
            "both chain tables, with and without a Proxy column, are wrapped:\n{page}"
        );
        assert_eq!(
            page.matches("|\n\n</AddressTable>\n").count(),
            2,
            "a blank line keeps each table Markdown inside its JSX wrapper:\n{page}"
        );
        assert!(
            page.contains("import { AddressTable, StaticAssetLink } from"),
            "the page imports the wrapper:\n{page}"
        );
        assert!(
            page.contains("Shared ABIs for common token standards.\n\n| Standard | ABI file |"),
            "the standard ABI table is a plain lookup, not an address table:\n{page}"
        );
    }

    #[test]
    fn fast_toml_and_json_match_reference_on_live_workspace_manifests() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("workspace root");
        let proto_raw = std::fs::read_to_string(root.join("protocols/manifest.toml"))
            .expect("read protocols/manifest.toml");
        let contracts_raw = std::fs::read_to_string(root.join("contracts/manifest.json"))
            .expect("read contracts/manifest.json");

        let fast_proto = super::try_parse_protocol_manifest_fast(&proto_raw)
            .expect("canonical protocols/manifest.toml hits fast path");
        let ref_proto: super::ProtocolManifest<'static> =
            toml::from_str(&proto_raw).expect("reference toml parse");

        let mut fast_files = BTreeMap::new();
        let mut ref_files = BTreeMap::new();
        super::emit_protocols_catalog_json(&fast_proto, 42, 200, &mut fast_files)
            .expect("fast catalog");
        let ref_modules: Vec<serde_json::Value> = ref_proto
            .modules
            .iter()
            .map(|m| {
                json!({
                    "id": m.id,
                    "kind": m.kind,
                    "path": m.path,
                    "version": m.version,
                    "sha256": m.sha256,
                    "depends_on": m.depends_on,
                    "protocols": m.protocols,
                })
            })
            .collect();
        let ref_catalog = json!({
            "schema_version": ref_proto.schema_version,
            "hash_algorithm": ref_proto.hash_algorithm,
            "module_count": ref_proto.modules.len(),
            "declared_protocols": 42_usize,
            "verified_bindings": 200_usize,
            "modules": ref_modules,
        });
        let mut ref_cat_str =
            serde_json::to_string_pretty(&ref_catalog).expect("reference catalog json");
        ref_cat_str.push('\n');
        ref_files.insert(
            String::from("docs/public/schemas/protocols-catalog.json"),
            ref_cat_str,
        );
        super::emit_protocols_mdx(&fast_proto, &mut fast_files);
        super::emit_protocols_mdx(&ref_proto, &mut ref_files);

        let fast_contracts = super::try_parse_contracts_manifest_fast(&contracts_raw)
            .expect("canonical contracts/manifest.json hits fast path");
        let ref_val: serde_json::Value =
            serde_json::from_str(&contracts_raw).expect("reference json parse");
        let ref_contracts = super::contracts_manifest_from_value(&ref_val);
        emit_contracts_mdx(&fast_contracts, &mut fast_files);
        emit_contracts_mdx(&ref_contracts, &mut ref_files);

        assert_eq!(fast_files, ref_files);
    }

    #[test]
    fn fast_toml_edge_cases_and_standalone_cr_rejection() {
        let crlf = "schema_version = \"1.0.0\"\r\nhash_algorithm = \"sha256\"\r\n\r\n[[modules]]\r\nid = \"weth\"\r\nkind = \"protocol\"\r\npath = \"protocols/weth/protocol.hcl\"\r\nversion = \"1.0.0\"\r\nsha256 = \"aa\"\r\ndepends_on = [\r\n  # comment\r\n  \"protocols/base/protocol.hcl\",\r\n]\r\nprotocols = [\"weth\"]\r\n";
        let parsed = super::try_parse_protocol_manifest_fast(crlf).expect("CRLF hits fast path");
        assert_eq!(parsed.modules.len(), 1);
        assert_eq!(
            parsed.modules.first().expect("first module").depends_on,
            ["protocols/base/protocol.hcl"]
        );

        let bare_cr_eof = "schema_version = \"1.0.0\"\nhash_algorithm = \"sha256\"\n[[modules]]\nid = \"a\"\nkind = \"protocol\"\npath = \"p\"\nversion = \"1\"\nsha256 = \"0\"\r";
        assert!(super::try_parse_protocol_manifest_fast(bare_cr_eof).is_none());
        assert!(parse_protocol_manifest(bare_cr_eof).is_err());

        let escaped = "schema_version = \"1.0.0\"\nhash_algorithm = \"sha256\"\n[[modules]]\nid = \"a\\tb\"\nkind = \"protocol\"\npath = \"p\"\nversion = \"1\"\nsha256 = \"0\"\n";
        assert!(super::try_parse_protocol_manifest_fast(escaped).is_none());
        let parsed_esc = parse_protocol_manifest(escaped).expect("fallback parses escape");
        assert_eq!(parsed_esc.modules.first().expect("first module").id, "a\tb");
    }

    #[test]
    fn fast_json_edge_cases_and_malformed_rejection() {
        let json_raw = r#"{
            "contracts": [
                {"id": "long_utf8_éééé_contract_id", "chain_id": 1, "chain_name": null, "chain": "ethereum", "address": "0x01", "proxy_kind": null, "proxy_mode": "Eip1967", "extra": [true, false, null, -42, {"k": 0}]}
            ],
            "standards": []
        }"#;
        let doc = super::try_parse_contracts_manifest_fast(json_raw)
            .expect("canonical json hits fast path");
        assert_eq!(doc.contracts.len(), 1);
        let first = doc.contracts.first().expect("first contract");
        assert!(first.has_chain_name);
        assert_eq!(first.chain_name, None);
        assert_eq!(first.proxy_mode.as_deref(), Some("Eip1967"));

        let mut files = BTreeMap::new();
        emit_contracts_mdx(&doc, &mut files);
        let page = files
            .get("docs/pages/reference/protocols/contracts.mdx")
            .expect("page");
        assert!(page.contains("## Unknown\n"), "null chain_name: {page}");
        assert!(page.contains("EIP-1967"), "proxy_mode fallback: {page}");

        let ctrl = char::from_u32(7).expect("bell char");
        let with_ctrl = format!("{{\"contracts\": [{{\"id\": \"a{ctrl}b\"}}]}}");
        for bad in [
            r#"{"contracts": [], "bad": - 5}"#,
            r#"{"contracts": [],}"#,
            r#"{"contracts": [{"chain_id": 01}]}"#,
            r#"{"contracts": []} trailing"#,
            with_ctrl.as_str(),
        ] {
            assert!(
                super::try_parse_contracts_manifest_fast(bad).is_none(),
                "fast must reject: {bad}"
            );
            assert!(
                parse_contracts_manifest(bad).is_err(),
                "parser must reject: {bad}"
            );
        }

        let mut special = module("m\"1", &["p\\n"], &[]);
        special.path = Cow::Borrowed("a\nb");
        let manifest = super::ProtocolManifest {
            schema_version: Cow::Borrowed("1.0"),
            hash_algorithm: Cow::Borrowed("sha256"),
            modules: vec![special],
        };
        let mut cat_files = BTreeMap::new();
        super::emit_protocols_catalog_json(&manifest, 1, 2, &mut cat_files).expect("catalog");
        let actual = cat_files
            .get("docs/public/schemas/protocols-catalog.json")
            .expect("catalog file");
        let expected_val = json!({
            "declared_protocols": 1,
            "hash_algorithm": "sha256",
            "module_count": 1,
            "modules": [{
                "depends_on": [],
                "id": "m\"1",
                "kind": "protocol",
                "path": "a\nb",
                "protocols": ["p\\n"],
                "sha256": "00",
                "version": "1.0.0"
            }],
            "schema_version": "1.0",
            "verified_bindings": 2
        });
        let expected = format!(
            "{}\n",
            serde_json::to_string_pretty(&expected_val).expect("pretty")
        );
        assert_eq!(actual, &expected);
    }
}
