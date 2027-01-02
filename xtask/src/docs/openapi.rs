//! Emits canonical `/data/openapi.json` (byte-equal to `fixtures/ui/openapi.json`),
//! cycle-bounded `apps/docs/openapi/openapi.vocs.json` for Vocs native `OpenAPI` rendering, and
//! the `docs/pages/api/` override pages that turn off Ask AI on every `OpenAPI` route.

use std::borrow::Cow;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use super::{GeneratedFiles, SearchIndexing, insert_unique, mdx_escape_cell, page_frontmatter};

/// Vocs' `OpenAPI` method order (`internal/openapi/parser.ts` `methods`).
const VOCS_METHODS: [&str; 8] = [
    "get", "post", "put", "patch", "delete", "head", "options", "trace",
];
/// Tag extensions that change a Vocs group's route, name or kind.
const ROUTE_TAG_EXTENSIONS: [&str; 3] = ["x-traitTag", "x-displayName", "x-pagePath"];
/// Directory of the override pages, relative to `apps/docs/`.
pub(super) const OVERRIDE_DIR: &str = "docs/pages/api";

const MAX_JSON_DEPTH: usize = 128;
const REMOVED_NODE: u32 = u32::MAX;
const COMMA_INDENT_NL: &str = ",\n                                                                ";
const STR_LEN_MASK: u32 = (1u32 << 30) - 1;
const STR_TAG_RAW: u32 = 0 << 30;
const STR_TAG_ESC_RAW: u32 = 1 << 30;
const STR_TAG_OWNED: u32 = 2 << 30;
const CONTAINER_HAS_REF_BIT: u32 = 1u32 << 31;
const OBJ_DIRECT_REF_BIT: u32 = 1u32 << 30;
const CONTAINER_LEN_MASK: u32 = (1u32 << 30) - 1;

const SWAR_LO_64: u64 = 0x0101_0101_0101_0101;
const SWAR_HI_64: u64 = 0x8080_8080_8080_8080;

#[inline]
fn swar_eq_64(v: u64, byte: u8) -> u64 {
    let x = v ^ SWAR_LO_64.wrapping_mul(u64::from(byte));
    x.wrapping_sub(SWAR_LO_64) & !x & SWAR_HI_64
}

#[inline]
fn swar_lane_64(mask: u64) -> usize {
    usize::try_from(mask.trailing_zeros() >> 3).unwrap_or(0)
}

/// 8-byte borrow-free SWAR scan finding the first `"`, `\`, or control byte `< 0x20`.
#[inline]
fn find_json_str_stop(bytes: &[u8]) -> Option<usize> {
    let (chunks, rem) = bytes.as_chunks::<8>();
    for (idx, &arr) in chunks.iter().enumerate() {
        let w = u64::from_le_bytes(arr);
        let ctrl = !((w | SWAR_HI_64).wrapping_sub(0x2020_2020_2020_2020)) & !w & SWAR_HI_64;
        let hit = ctrl | swar_eq_64(w, b'"') | swar_eq_64(w, b'\\');
        if hit != 0 {
            return Some(idx.saturating_mul(8).saturating_add(swar_lane_64(hit)));
        }
    }
    let base = chunks.len().saturating_mul(8);
    rem.iter()
        .position(|&b| b < 0x20 || b == b'"' || b == b'\\')
        .map(|r| base.saturating_add(r))
}

#[inline]
fn find_ts_outer_stop_swar(bytes: &[u8]) -> Option<usize> {
    let (chunks, rem) = bytes.as_chunks::<8>();
    for (idx, &arr) in chunks.iter().enumerate() {
        let w = u64::from_le_bytes(arr);
        let hit =
            swar_eq_64(w, b'"') | swar_eq_64(w, b'\'') | swar_eq_64(w, b'`') | swar_eq_64(w, b'/');
        if hit != 0 {
            return Some(idx.saturating_mul(8).saturating_add(swar_lane_64(hit)));
        }
    }
    let base = chunks.len().saturating_mul(8);
    rem.iter()
        .position(|&b| matches!(b, b'"' | b'\'' | b'`' | b'/'))
        .map(|r| base.saturating_add(r))
}

#[inline]
fn find_ts_quote_stop_swar(bytes: &[u8], open: u8) -> Option<usize> {
    let (chunks, rem) = bytes.as_chunks::<8>();
    for (idx, &arr) in chunks.iter().enumerate() {
        let w = u64::from_le_bytes(arr);
        let hit = swar_eq_64(w, open) | swar_eq_64(w, b'\\');
        if hit != 0 {
            return Some(idx.saturating_mul(8).saturating_add(swar_lane_64(hit)));
        }
    }
    let base = chunks.len().saturating_mul(8);
    rem.iter()
        .position(|&c| c == open || c == b'\\')
        .map(|r| base.saturating_add(r))
}

#[inline]
fn find_byte_swar(bytes: &[u8], needle: u8) -> Option<usize> {
    let (chunks, rem) = bytes.as_chunks::<8>();
    for (idx, &arr) in chunks.iter().enumerate() {
        let hit = swar_eq_64(u64::from_le_bytes(arr), needle);
        if hit != 0 {
            return Some(idx.saturating_mul(8).saturating_add(swar_lane_64(hit)));
        }
    }
    let base = chunks.len().saturating_mul(8);
    rem.iter()
        .position(|&b| b == needle)
        .map(|r| base.saturating_add(r))
}

#[inline]
fn find_block_comment_end_swar(bytes: &[u8]) -> Option<usize> {
    let mut off = 0usize;
    while let Some(rest) = bytes.get(off..) {
        let rel = find_byte_swar(rest, b'*')?;
        let star = off.saturating_add(rel);
        if bytes.get(star.saturating_add(1)) == Some(&b'/') {
            return Some(star);
        }
        off = star.saturating_add(1);
    }
    None
}

#[inline]
fn fnv1a_str(s: &str) -> usize {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in s.as_bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    usize::try_from(h).unwrap_or(0)
}

/// Compact open-addressed index table over `drafts` (`u32::MAX` = empty slot), enabling O(1)
/// group lookup without cloning tag names. Reused as the uniqueness table in `check_vocs_ids`.
struct DraftIndex {
    slots: Vec<u32>,
    active_len: usize,
}

impl DraftIndex {
    fn with_expected(expected_drafts: usize, expected_total_ids: usize) -> Self {
        let reserve_cap = expected_total_ids
            .saturating_mul(2)
            .next_power_of_two()
            .max(16);
        let active_len = if expected_drafts > 8 {
            expected_drafts
                .saturating_mul(2)
                .next_power_of_two()
                .max(32)
        } else {
            0
        };
        let mut slots = Vec::with_capacity(reserve_cap.max(active_len));
        slots.resize(active_len, u32::MAX);
        Self { slots, active_len }
    }

    fn find(&self, drafts: &[GroupDraft<'_>], name: &str) -> Option<usize> {
        if self.active_len == 0 {
            return drafts.iter().position(|d| d.group.name == name);
        }
        let mask = self.active_len.saturating_sub(1);
        let mut slot = fnv1a_str(name) & mask;
        for _ in 0..self.active_len {
            let entry = *self.slots.get(slot)?;
            if entry == u32::MAX {
                return None;
            }
            let idx = usize::try_from(entry).ok()?;
            if drafts.get(idx).is_some_and(|d| d.group.name == name) {
                return Some(idx);
            }
            slot = slot.wrapping_add(1) & mask;
        }
        None
    }

    fn insert(&mut self, drafts: &[GroupDraft<'_>], idx: usize) {
        if drafts.len() <= 8 && self.active_len == 0 {
            return;
        }
        if drafts.len().saturating_mul(2) >= self.active_len {
            let cap = drafts.len().saturating_mul(4).next_power_of_two().max(32);
            self.slots.clear();
            self.slots.resize(cap, u32::MAX);
            self.active_len = cap;
            for existing in 0..drafts.len() {
                self.insert_raw(drafts, existing);
            }
            return;
        }
        self.insert_raw(drafts, idx);
    }

    fn insert_raw(&mut self, drafts: &[GroupDraft<'_>], idx: usize) {
        let (Ok(raw_idx), Some(draft)) = (u32::try_from(idx), drafts.get(idx)) else {
            return;
        };
        if raw_idx == u32::MAX || self.active_len == 0 {
            return;
        }
        let mask = self.active_len.saturating_sub(1);
        let mut slot = fnv1a_str(&draft.group.name) & mask;
        for _ in 0..self.active_len {
            if let Some(cell) = self.slots.get_mut(slot)
                && *cell == u32::MAX
            {
                *cell = raw_idx;
                return;
            }
            slot = slot.wrapping_add(1) & mask;
        }
    }
}

/// Compact 8-byte `Copy` string reference (`RAW`, `ESC_RAW`, or `OWNED` index into `arena.owned`).
#[derive(Clone, Copy, Debug)]
struct StrRef(u32, u32);

impl StrRef {
    const fn tag(self) -> u32 {
        self.1 & !STR_LEN_MASK
    }
    fn span(self) -> (usize, usize) {
        let a = usize::try_from(self.0).unwrap_or(0);
        let l = usize::try_from(self.1 & STR_LEN_MASK).unwrap_or(0);
        (a, a.saturating_add(l))
    }
}

#[derive(Clone, Copy, Debug)]
enum JsonNode {
    Null,
    Bool(bool),
    LoopbackServers,
    CycleStub(u32),
    Num(StrRef),
    Str(StrRef),
    Array { start: u32, len: u32 },
    Object { start: u32, len: u32 },
}

#[derive(Clone, Copy)]
enum KeyOrVal {
    Key,
    Val,
}

/// Flat `Copy`-node arena holding an entire JSON document in contiguous `Vec`s.
struct JsonArena<'a> {
    src: &'a str,
    nodes: Vec<JsonNode>,
    pairs: Vec<(StrRef, u32)>,
    elems: Vec<u32>,
    owned: Vec<String>,
    root: u32,
}

struct JsonParser<'a> {
    arena: JsonArena<'a>,
    bytes: &'a [u8],
    pos: usize,
    scratch_pairs: Vec<(&'a [u8], StrRef, u32)>,
    scratch_elems: Vec<u32>,
    err: Option<&'static str>,
}

#[inline]
fn str_ref_as_plain<'a>(sr: StrRef, src: &'a str, owned: &'a [String]) -> &'a str {
    let (a, end) = sr.span();
    match sr.tag() {
        STR_TAG_RAW => src.get(a..end).unwrap_or(""),
        STR_TAG_OWNED => owned.get(a).map_or("", String::as_str),
        _ => "",
    }
}

impl<'a> JsonArena<'a> {
    fn parse(src: &'a str) -> Result<Self, String> {
        if src.len() > usize::try_from(STR_LEN_MASK).unwrap_or(usize::MAX) {
            return Err(String::from("JSON input exceeds arena limit"));
        }
        let mut p = JsonParser {
            arena: Self {
                src,
                nodes: Vec::with_capacity((src.len() / 40).max(32)),
                pairs: Vec::with_capacity((src.len() / 50).max(32)),
                elems: Vec::with_capacity((src.len() / 200).max(16)),
                owned: Vec::with_capacity(32),
                root: 0,
            },
            bytes: src.as_bytes(),
            pos: 0,
            scratch_pairs: Vec::with_capacity(128),
            scratch_elems: Vec::with_capacity(64),
            err: None,
        };
        p.skip_ws();
        let Some(tagged) = p.parse_value(0) else {
            return Err(String::from(p.err.unwrap_or("invalid JSON")));
        };
        p.skip_ws();
        if p.pos != p.bytes.len() {
            return Err(format!("trailing JSON bytes at offset {}", p.pos));
        }
        p.arena.root = tagged & !CONTAINER_HAS_REF_BIT;
        Ok(p.arena)
    }

    #[inline]
    fn push_node(&mut self, node: JsonNode) -> Option<u32> {
        let id = u32::try_from(self.nodes.len())
            .ok()
            .filter(|&n| n <= CONTAINER_LEN_MASK)?;
        self.nodes.push(node);
        Some(id)
    }

    fn push_owned_str(&mut self, s: String) -> Option<StrRef> {
        let id = u32::try_from(self.owned.len()).ok()?;
        self.owned.push(s);
        Some(StrRef(id, STR_TAG_OWNED))
    }

    fn set_str(&mut self, id: u32, s: String) {
        if let Some(sr) = self.push_owned_str(s)
            && let Some(slot) = usize::try_from(id).ok().and_then(|i| self.nodes.get_mut(i))
        {
            *slot = JsonNode::Str(sr);
        }
    }

    #[inline]
    fn node(&self, id: u32) -> Option<JsonNode> {
        self.nodes.get(usize::try_from(id).ok()?).copied()
    }

    #[inline]
    fn key_str(&self, sr: StrRef) -> &str {
        str_ref_as_plain(sr, self.src, &self.owned)
    }

    fn read_str_cow(&self, id: u32) -> Option<Cow<'_, str>> {
        let JsonNode::Str(sr) = self.node(id)? else {
            return None;
        };
        if sr.tag() != STR_TAG_ESC_RAW {
            return Some(Cow::Borrowed(self.key_str(sr)));
        }
        let (a, end) = sr.span();
        let q = self.src.get(a.checked_sub(1)?..end.saturating_add(1))?;
        serde_json::from_str::<String>(q).ok().map(Cow::Owned)
    }

    #[inline]
    fn obj_range(&self, id: u32) -> Option<(usize, usize)> {
        let JsonNode::Object { start, len } = self.node(id)? else {
            return None;
        };
        let (s, l) = (
            usize::try_from(start).ok()?,
            usize::try_from(len & CONTAINER_LEN_MASK).ok()?,
        );
        Some((s, s.saturating_add(l)))
    }

    #[inline]
    fn arr_slice(&self, id: u32) -> Option<&[u32]> {
        let JsonNode::Array { start, len } = self.node(id)? else {
            return None;
        };
        let (s, l) = (
            usize::try_from(start).ok()?,
            usize::try_from(len & CONTAINER_LEN_MASK).ok()?,
        );
        self.elems.get(s..s.saturating_add(l))
    }

    #[inline]
    fn obj_find_pair(&self, id: u32, key: &str) -> Option<usize> {
        let (s, e) = self.obj_range(id)?;
        let rel = self
            .pairs
            .get(s..e)?
            .binary_search_by(|(k, _)| self.key_str(*k).cmp(key))
            .ok()?;
        Some(s.saturating_add(rel))
    }

    #[inline]
    fn obj_get(&self, id: u32, key: &str) -> Option<u32> {
        let &(_, val) = self.pairs.get(self.obj_find_pair(id, key)?)?;
        (val != REMOVED_NODE).then_some(val)
    }

    fn obj_remove(&mut self, id: u32, key: &str) {
        if let Some(idx) = self.obj_find_pair(id, key)
            && let Some(entry) = self.pairs.get_mut(idx)
        {
            entry.1 = REMOVED_NODE;
        }
    }

    fn obj_set_owned(&mut self, id: u32, key: &str, val: u32) -> Result<(), String> {
        let (s, e) = self.obj_range(id).ok_or("cannot set key on non-object")?;
        let slice = self.pairs.get(s..e).ok_or("invalid object range")?;
        match slice.binary_search_by(|(k, _)| self.key_str(*k).cmp(key)) {
            Ok(rel) => {
                if let Some(p) = self.pairs.get_mut(s.saturating_add(rel)) {
                    p.1 = val;
                }
            }
            Err(rel) => {
                let ksr = self.push_owned_str(key.to_owned()).ok_or("overflow")?;
                let ns = u32::try_from(self.pairs.len()).map_err(|_| "overflow")?;
                let sp = s.saturating_add(rel);
                self.pairs.extend_from_within(s..sp);
                self.pairs.push((ksr, val));
                self.pairs.extend_from_within(sp..e);
                let nl =
                    u32::try_from(e.saturating_sub(s).saturating_add(1)).map_err(|_| "overflow")?;
                if let Some(n) = usize::try_from(id).ok().and_then(|i| self.nodes.get_mut(i)) {
                    *n = JsonNode::Object { start: ns, len: nl };
                }
            }
        }
        Ok(())
    }

    fn emit_pretty(&self, out: &mut String) {
        if let Some(root) = self.node(self.root) {
            self.emit_node_val(root, 0, out);
        }
    }

    #[inline]
    fn emit_str_ref(&self, sr: StrRef, out: &mut String) {
        let (a, end) = sr.span();
        if sr.tag() == STR_TAG_OWNED {
            if let Some(t) = self.owned.get(a)
                && let Ok(esc) = serde_json::to_string(t)
            {
                out.push_str(&esc);
            }
        } else if let Some(qs) = a.checked_sub(1)
            && let Some(q) = self.src.get(qs..end.saturating_add(1))
        {
            out.push_str(q);
        }
    }

    #[inline]
    fn emit_key_and_val(&self, k: StrRef, v: JsonNode, depth: usize, out: &mut String) {
        let (ka, kend) = k.span();
        let k_qend = kend.saturating_add(1);
        let colon_end = k_qend.saturating_add(2);
        if k.tag() != STR_TAG_OWNED
            && let Some(k_qstart) = ka.checked_sub(1)
            && self.src.as_bytes().get(k_qend..colon_end) == Some(b": ")
        {
            let fused_end = match v {
                JsonNode::Str(vsr) if vsr.tag() != STR_TAG_OWNED => {
                    let (va, vend) = vsr.span();
                    (va == colon_end.saturating_add(1)).then(|| vend.saturating_add(1))
                }
                JsonNode::Num(vsr) if vsr.tag() == STR_TAG_RAW => {
                    let (va, vend) = vsr.span();
                    (va == colon_end).then_some(vend)
                }
                _ => None,
            };
            if let Some(end) = fused_end
                && let Some(slice) = self.src.get(k_qstart..end)
            {
                out.push_str(slice);
                return;
            }
            if let Some(kc) = self.src.get(k_qstart..colon_end) {
                out.push_str(kc);
                self.emit_node_val(v, depth, out);
                return;
            }
        }
        self.emit_str_ref(k, out);
        out.push_str(": ");
        self.emit_node_val(v, depth, out);
    }

    fn emit_node_val(&self, node: JsonNode, depth: usize, out: &mut String) {
        let cd = depth.saturating_add(1);
        match node {
            JsonNode::Null => out.push_str("null"),
            JsonNode::Bool(true) => out.push_str("true"),
            JsonNode::Bool(false) => out.push_str("false"),
            JsonNode::LoopbackServers => {
                out.push_str("[\n    {\n      \"url\": \"http://127.0.0.1:8080\"\n    }\n  ]");
            }
            JsonNode::CycleStub(idx) => {
                out.push('{');
                push_sep_nl_indent(out, cd, 0);
                out.push_str("\"description\": ");
                self.emit_str_ref(StrRef(idx, STR_TAG_OWNED), out);
                push_sep_nl_indent(out, cd, 1);
                out.push_str("\"type\": \"object\"");
                push_sep_nl_indent(out, depth, 0);
                out.push('}');
            }
            JsonNode::Num(sr) => out.push_str(self.key_str(sr)),
            JsonNode::Str(sr) => self.emit_str_ref(sr, out),
            JsonNode::Array { start, len } => {
                let s = usize::try_from(start).unwrap_or(0);
                let l = usize::try_from(len & CONTAINER_LEN_MASK).unwrap_or(0);
                let items = self.elems.get(s..s.saturating_add(l)).unwrap_or(&[]);
                if items.is_empty() {
                    return out.push_str("[]");
                }
                out.push('[');
                for (i, &child) in items.iter().enumerate() {
                    push_sep_nl_indent(out, cd, i);
                    if let Some(cn) = self.node(child) {
                        self.emit_node_val(cn, cd, out);
                    }
                }
                push_sep_nl_indent(out, depth, 0);
                out.push(']');
            }
            JsonNode::Object { start, len } => {
                let s = usize::try_from(start).unwrap_or(0);
                let l = usize::try_from(len & CONTAINER_LEN_MASK).unwrap_or(0);
                let mut wrote = 0usize;
                for &(k, v) in self.pairs.get(s..s.saturating_add(l)).unwrap_or(&[]) {
                    if let Some(vn) = (v != REMOVED_NODE).then(|| self.node(v)).flatten() {
                        if wrote == 0 {
                            out.push('{');
                        }
                        push_sep_nl_indent(out, cd, wrote);
                        wrote = wrote.saturating_add(1);
                        self.emit_key_and_val(k, vn, cd, out);
                    }
                }
                if wrote == 0 {
                    out.push_str("{}");
                } else {
                    push_sep_nl_indent(out, depth, 0);
                    out.push('}');
                }
            }
        }
    }
}

#[inline]
fn push_sep_nl_indent(out: &mut String, depth: usize, item_idx: usize) {
    let (start, end) = (
        usize::from(item_idx == 0),
        depth.saturating_mul(2).saturating_add(2),
    );
    if let Some(chunk) = COMMA_INDENT_NL.get(start..end) {
        return out.push_str(chunk);
    }
    out.push_str(COMMA_INDENT_NL.get(start..).unwrap_or(""));
    let mut rem = end.saturating_sub(COMMA_INDENT_NL.len());
    while rem > 0 {
        let take = rem.min(COMMA_INDENT_NL.len().saturating_sub(2));
        out.push_str(COMMA_INDENT_NL.get(2..take.saturating_add(2)).unwrap_or(""));
        rem = rem.saturating_sub(take);
    }
}

impl<'a> JsonParser<'a> {
    #[cold]
    const fn fail<T>(&mut self, msg: &'static str) -> Option<T> {
        self.err = Some(msg);
        None
    }

    #[inline]
    fn skip_ws(&mut self) {
        let mut p = self.pos;
        while let Some(&b) = self.bytes.get(p) {
            if b == b'\n' {
                p = p.saturating_add(1);
                while self.bytes.get(p..p.saturating_add(8)) == Some(b"        ") {
                    p = p.saturating_add(8);
                }
            } else if matches!(b, b' ' | b'\r' | b'\t') {
                p = p.saturating_add(1);
            } else {
                break;
            }
        }
        self.pos = p;
    }

    fn parse_value(&mut self, depth: usize) -> Option<u32> {
        if depth > MAX_JSON_DEPTH {
            return self.fail("JSON recursion depth limit exceeded");
        }
        match self.bytes.get(self.pos).copied() {
            Some(b'{') => self.parse_object(depth.saturating_add(1)),
            Some(b'[') => self.parse_array(depth.saturating_add(1)),
            Some(b'"') => {
                let sr = self.parse_string(KeyOrVal::Val)?;
                self.arena.push_node(JsonNode::Str(sr))
            }
            Some(b't') => self.parse_literal(b"true", JsonNode::Bool(true)),
            Some(b'f') => self.parse_literal(b"false", JsonNode::Bool(false)),
            Some(b'n') => self.parse_literal(b"null", JsonNode::Null),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            Some(_) => self.fail("unexpected JSON token"),
            None => self.fail("unexpected EOF in JSON"),
        }
    }

    #[inline]
    fn parse_literal(&mut self, lit: &[u8], node: JsonNode) -> Option<u32> {
        let end = self.pos.saturating_add(lit.len());
        if self.bytes.get(self.pos..end) != Some(lit) {
            return self.fail("invalid JSON literal");
        }
        self.pos = end;
        self.arena.push_node(node)
    }

    fn parse_object(&mut self, depth: usize) -> Option<u32> {
        self.pos = self.pos.saturating_add(1);
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos = self.pos.saturating_add(1);
            return self.arena.push_node(JsonNode::Object { start: 0, len: 0 });
        }
        let (base, mut flags, mut ref_bits, mut prev_raw) =
            (self.scratch_pairs.len(), 3u8, 0u32, &b""[..]);
        loop {
            if self.bytes.get(self.pos) != Some(&b'"') {
                return self.fail("expected JSON object key");
            }
            let key = self.parse_string(KeyOrVal::Key)?;
            let raw_key: &'a [u8] = if key.tag() == STR_TAG_RAW {
                let (s, e) = key.span();
                self.bytes.get(s..e).unwrap_or(&[])
            } else {
                flags &= !2;
                &[]
            };
            if (key.tag() == STR_TAG_RAW && raw_key == b"$ref")
                || (key.tag() != STR_TAG_RAW && self.arena.key_str(key) == "$ref")
            {
                ref_bits |= OBJ_DIRECT_REF_BIT | CONTAINER_HAS_REF_BIT;
            }
            if self.bytes.get(self.pos) != Some(&b':') {
                self.skip_ws();
                if self.bytes.get(self.pos) != Some(&b':') {
                    return self.fail("expected ':' in JSON object");
                }
            }
            self.pos = self.pos.saturating_add(1);
            self.pos = self
                .pos
                .saturating_add(usize::from(self.bytes.get(self.pos) == Some(&b' ')));
            if self.bytes.get(self.pos).is_some_and(|&b| b <= b' ') {
                self.skip_ws();
            }
            let tagged = self.parse_value(depth)?;
            ref_bits |= tagged & CONTAINER_HAS_REF_BIT;
            if (flags & 1) != 0 && self.scratch_pairs.len() > base {
                let ord = if (flags & 2) != 0 {
                    prev_raw < raw_key
                } else {
                    self.scratch_pairs
                        .last()
                        .is_some_and(|&(_, p, _)| self.arena.key_str(p) < self.arena.key_str(key))
                };
                if !ord {
                    flags &= !1;
                }
            }
            prev_raw = raw_key;
            self.scratch_pairs
                .push((raw_key, key, tagged & !CONTAINER_HAS_REF_BIT));
            if !self.step_delim(b'}')? {
                break;
            }
        }
        Some(self.finalize_object(base, ref_bits, flags)? | (ref_bits & CONTAINER_HAS_REF_BIT))
    }

    #[inline]
    fn step_delim(&mut self, close: u8) -> Option<bool> {
        if self.bytes.get(self.pos).is_some_and(|&b| b <= b' ') {
            self.skip_ws();
        }
        match self.bytes.get(self.pos).copied() {
            Some(b',') => {
                self.pos = self.pos.saturating_add(1);
                self.skip_ws();
                Some(true)
            }
            Some(b) if b == close => {
                self.pos = self.pos.saturating_add(1);
                Some(false)
            }
            _ => self.fail("expected ',' or closing delimiter"),
        }
    }

    fn finalize_object(&mut self, base: usize, ref_bits: u32, flags: u8) -> Option<u32> {
        let start = u32::try_from(self.arena.pairs.len()).ok()?;
        let (src, owned) = (self.arena.src, self.arena.owned.as_slice());
        if let Some(slice) = self.scratch_pairs.get_mut(base..) {
            self.arena.pairs.reserve(slice.len());
            if (flags & 1) != 0 {
                self.arena
                    .pairs
                    .extend(slice.iter().map(|&(_, k, v)| (k, v)));
            } else {
                let raw = (flags & 2) != 0;
                if raw {
                    slice.sort_by(|a, b| a.0.cmp(b.0));
                } else {
                    slice.sort_by(|a, b| {
                        str_ref_as_plain(a.1, src, owned).cmp(str_ref_as_plain(b.1, src, owned))
                    });
                }
                for (i, &(ks, k, v)) in slice.iter().enumerate() {
                    let dup = slice.get(i.saturating_add(1)).is_some_and(|&(nk, nkr, _)| {
                        if raw {
                            nk == ks
                        } else {
                            str_ref_as_plain(nkr, src, owned) == str_ref_as_plain(k, src, owned)
                        }
                    });
                    if !dup {
                        self.arena.pairs.push((k, v));
                    }
                }
            }
        }
        self.scratch_pairs.truncate(base);
        let cnt = self
            .arena
            .pairs
            .len()
            .saturating_sub(usize::try_from(start).unwrap_or(0));
        let raw_len = u32::try_from(cnt)
            .ok()
            .filter(|&n| n <= CONTAINER_LEN_MASK)?;
        self.arena.push_node(JsonNode::Object {
            start,
            len: raw_len | ref_bits,
        })
    }

    fn parse_array(&mut self, depth: usize) -> Option<u32> {
        self.pos = self.pos.saturating_add(1);
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos = self.pos.saturating_add(1);
            return self.arena.push_node(JsonNode::Array { start: 0, len: 0 });
        }
        let (base, mut ref_bit) = (self.scratch_elems.len(), 0u32);
        loop {
            let tagged = self.parse_value(depth)?;
            ref_bit |= tagged & CONTAINER_HAS_REF_BIT;
            self.scratch_elems.push(tagged & !CONTAINER_HAS_REF_BIT);
            if !self.step_delim(b']')? {
                break;
            }
        }
        let start = u32::try_from(self.arena.elems.len()).ok()?;
        let cnt = self.scratch_elems.len().saturating_sub(base);
        let raw_len = u32::try_from(cnt)
            .ok()
            .filter(|&n| n <= CONTAINER_LEN_MASK)?;
        self.arena
            .elems
            .extend_from_slice(self.scratch_elems.get(base..).unwrap_or(&[]));
        self.scratch_elems.truncate(base);
        Some(
            self.arena.push_node(JsonNode::Array {
                start,
                len: raw_len | ref_bit,
            })? | ref_bit,
        )
    }

    #[inline]
    fn parse_string(&mut self, role: KeyOrVal) -> Option<StrRef> {
        let start = self.pos.saturating_add(1);
        let rel = self.bytes.get(start..).and_then(find_json_str_stop)?;
        let stop = start.saturating_add(rel);
        match self.bytes.get(stop).copied().unwrap_or(0) {
            b'"' => {
                self.pos = stop.saturating_add(1);
                let (s, l) = (u32::try_from(start).ok()?, u32::try_from(rel).ok()?);
                Some(StrRef(s, STR_TAG_RAW | l))
            }
            b'\\' => self.parse_escaped_string(start, stop, role),
            _ => self.fail("unescaped control byte in JSON string"),
        }
    }

    fn parse_escaped_string(&mut self, start: usize, esc: usize, role: KeyOrVal) -> Option<StrRef> {
        let (mut i, mut verbatim) = (esc, matches!(role, KeyOrVal::Val));
        let end_quote = loop {
            match self.bytes.get(i).copied() {
                Some(b'"') => break i,
                Some(b'\\') => match self.bytes.get(i.saturating_add(1)).copied() {
                    Some(b'"' | b'\\' | b'b' | b'f' | b'n' | b'r' | b't') => {
                        i = i.saturating_add(2);
                    }
                    Some(b'/' | b'u') => {
                        verbatim = false;
                        i = i.saturating_add(2);
                    }
                    _ => return self.fail("invalid JSON escape"),
                },
                Some(0..=0x1f) => return self.fail("unescaped control byte in JSON string"),
                Some(_) => i = i.saturating_add(self.bytes.get(i..).and_then(find_json_str_stop)?),
                None => return self.fail("unterminated JSON string"),
            }
        };
        self.pos = end_quote.saturating_add(1);
        if verbatim {
            let s = u32::try_from(start).ok()?;
            let l = u32::try_from(end_quote.saturating_sub(start)).ok()?;
            return Some(StrRef(s, STR_TAG_ESC_RAW | l));
        }
        let quoted = self.arena.src.get(start.checked_sub(1)?..=end_quote)?;
        let Ok(decoded) = serde_json::from_str::<String>(quoted) else {
            return self.fail("invalid JSON string escape");
        };
        self.arena.push_owned_str(decoded)
    }

    fn parse_number(&mut self) -> Option<u32> {
        let start = self.pos;
        let mut i = start.saturating_add(usize::from(self.bytes.get(start) == Some(&b'-')));
        let (d0, mut int_ok) = (i, true);
        while let Some(&b) = self.bytes.get(i) {
            if !b.is_ascii_digit() {
                if !matches!(b, b'.' | b'e' | b'E' | b'+' | b'-') {
                    break;
                }
                int_ok = false;
            }
            i = i.saturating_add(1);
        }
        let raw = self.arena.src.get(start..i)?;
        self.pos = i;
        let lead0 = i.saturating_sub(d0) > 1 && self.bytes.get(d0) == Some(&b'0');
        let plain = int_ok
            && !lead0
            && raw != "-0"
            && (raw.parse::<u64>().is_ok() || raw.parse::<i64>().is_ok());
        let sr = if plain {
            let (s, l) = (u32::try_from(start).ok()?, u32::try_from(raw.len()).ok()?);
            StrRef(s, STR_TAG_RAW | l)
        } else {
            let Ok(num) = serde_json::from_str::<serde_json::Number>(raw) else {
                return self.fail("invalid JSON number");
            };
            self.arena
                .push_owned_str(serde_json::to_string(&num).ok()?)?
        };
        self.arena.push_node(JsonNode::Num(sr))
    }
}

pub(super) fn generate(workspace_root: &Path, files: &mut GeneratedFiles) -> Result<(), String> {
    let fixture_path = workspace_root
        .join("fixtures")
        .join("ui")
        .join("openapi.json");
    let canonical_raw = fs::read_to_string(&fixture_path)
        .map_err(|e| format!("failed reading {}: {e}", fixture_path.display()))?;
    let vocs_json = (|| -> Result<String, String> {
        let mut arena = JsonArena::parse(&canonical_raw)?;
        prepare_paths_and_pin_server_arena(&mut arena)?;
        break_schema_cycles_arena(&mut arena);
        emit_override_pages_arena(&arena, files)?;
        let mut out = String::with_capacity(canonical_raw.len().saturating_add(4096));
        arena.emit_pretty(&mut out);
        out.push('\n');
        Ok(out)
    })()
    .map_err(|e| format!("failed parsing {}: {e}", fixture_path.display()))?;
    insert_unique(
        files,
        String::from("docs/public/data/openapi.json"),
        canonical_raw,
    )?;
    insert_unique(files, String::from("openapi/openapi.vocs.json"), vocs_json)?;
    Ok(())
}

/// Fused single `/paths` pass: pins playground servers to loopback and cleans operation summaries
/// and descriptions for Vocs rendering without touching `/data/openapi.json`.
fn prepare_paths_and_pin_server_arena(arena: &mut JsonArena<'_>) -> Result<(), String> {
    let paths_id = arena
        .obj_get(arena.root, "paths")
        .ok_or("missing OpenAPI paths")?;
    let (p_start, p_end) = arena.obj_range(paths_id).ok_or("missing OpenAPI paths")?;
    let mut scratch = OpTextScratch::default();
    for p_idx in p_start..p_end {
        let Some(&(path_sr, item_id)) = arena.pairs.get(p_idx) else {
            continue;
        };
        if item_id == REMOVED_NODE {
            continue;
        }
        let path_key = arena.key_str(path_sr);
        if !path_key.starts_with('/') || path_key.starts_with("//") || path_key.contains('\\') {
            return Err(format!("invalid local API path {path_key}"));
        }
        let (o_start, o_end) = arena
            .obj_range(item_id)
            .ok_or("invalid OpenAPI path item")?;
        arena.obj_remove(item_id, "servers");
        for o_idx in o_start..o_end {
            let Some(&(msr, op_id)) = arena.pairs.get(o_idx) else {
                continue;
            };
            if op_id == REMOVED_NODE || arena.obj_range(op_id).is_none() {
                continue;
            }
            if VOCS_METHODS.contains(&arena.key_str(msr)) {
                arena.obj_remove(op_id, "servers");
            }
            clean_operation_summary(arena, op_id, &mut scratch);
            clean_operation_description(arena, op_id, &mut scratch);
        }
    }
    let srv_node = arena
        .push_node(JsonNode::LoopbackServers)
        .ok_or("arena overflow")?;
    arena.obj_set_owned(arena.root, "servers", srv_node)
}

#[derive(Debug)]
struct ApiGroup<'a> {
    name: Cow<'a, str>,
    description: Option<Cow<'a, str>>,
}

struct GroupDraft<'a> {
    group: ApiGroup<'a>,
    operations: usize,
}

/// Emits Vocs override pages carrying `showAskAi: false` and `searchPriority: 0`.
fn emit_override_pages_arena(
    arena: &JsonArena<'_>,
    files: &mut GeneratedFiles,
) -> Result<(), String> {
    let title = info_text_arena(arena, "title")?;
    let description = info_text_arena(arena, "description")?;
    let mut index = page_frontmatter(frontmatter_scalar(&title)?, None, SearchIndexing::Unindexed);
    let _ = write!(
        index,
        "import {{ OpenApi }} from 'vocs'\n\n# {} [{}]\n\n<OpenApi.Endpoints />\n",
        subheading(&title)?,
        subheading(&description)?
    );
    insert_unique(files, format!("{OVERRIDE_DIR}/index.mdx"), index)?;

    for group in api_groups_arena(arena)? {
        let page_title = format!("{} · {title}", group.name);
        let mut page = page_frontmatter(
            frontmatter_scalar(&page_title)?,
            None,
            SearchIndexing::Unindexed,
        );
        let _ = write!(page, "# {} API", group.name);
        if let Some(text) = group.description {
            let _ = write!(page, " [{}]", subheading(&text)?);
        }
        page.push('\n');
        insert_unique(files, format!("{OVERRIDE_DIR}/{}.mdx", group.name), page)?;
    }
    Ok(())
}

/// Strips JS/TS `// ...` and `/* ... */` comments outside quoted strings/template literals.
pub(super) fn strip_ts_comments(source: &str) -> String {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let (mut copy_start, mut i) = (0_usize, 0_usize);
    while let Some(rest) = bytes.get(i..) {
        let Some(offset) = find_ts_outer_stop_swar(rest) else {
            break;
        };
        i = i.saturating_add(offset);
        match bytes.get(i).copied() {
            Some(open @ (b'"' | b'\'' | b'`')) => {
                i = i.saturating_add(1);
                while let Some(qrest) = bytes.get(i..) {
                    let Some(qoff) = find_ts_quote_stop_swar(qrest, open) else {
                        i = len;
                        break;
                    };
                    i = i.saturating_add(qoff);
                    if bytes.get(i) == Some(&b'\\') {
                        i = i.saturating_add(2).min(len);
                    } else {
                        i = i.saturating_add(1);
                        break;
                    }
                }
            }
            Some(b'/') if bytes.get(i.saturating_add(1)) == Some(&b'/') => {
                out.push_str(source.get(copy_start..i).unwrap_or(""));
                let body = i.saturating_add(2);
                if let Some(rel_nl) = bytes.get(body..).and_then(|b| find_byte_swar(b, b'\n')) {
                    copy_start = body.saturating_add(rel_nl);
                    i = copy_start.saturating_add(1);
                } else {
                    copy_start = len;
                    break;
                }
            }
            Some(b'/') if bytes.get(i.saturating_add(1)) == Some(&b'*') => {
                out.push_str(source.get(copy_start..i).unwrap_or(""));
                out.push(' ');
                let body = i.saturating_add(2);
                if let Some(rel_end) = bytes.get(body..).and_then(find_block_comment_end_swar) {
                    i = body.saturating_add(rel_end).saturating_add(2);
                    copy_start = i;
                } else {
                    copy_start = len;
                    break;
                }
            }
            _ => i = i.saturating_add(1),
        }
    }
    out.push_str(source.get(copy_start..).unwrap_or(""));
    out
}

/// Validates what [`api_groups_arena`] assumes about the `openapi` entry of `vocs.config.ts`.
pub(super) fn vocs_config_violations(vocs_config: &str) -> Vec<String> {
    let stripped = strip_ts_comments(vocs_config);
    let vocs_config = stripped.as_str();
    let Some(entries) = vocs_config.match_indices("openapi").find_map(|(idx, _)| {
        let after = vocs_config.get(idx.saturating_add("openapi".len())..)?;
        let list = after
            .trim_start()
            .strip_prefix(':')?
            .trim_start()
            .strip_prefix('[')?;
        let mut depth = 0_usize;
        for (at, ch) in list.char_indices() {
            match ch {
                '[' | '{' | '(' => depth = depth.saturating_add(1),
                ']' if depth == 0 => return list.get(..at),
                ']' | '}' | ')' => depth = depth.saturating_sub(1),
                _ => {}
            }
        }
        None
    }) else {
        return vec![String::from(
            "no `openapi: [...]` entry, but the OpenAPI override pages under docs/pages/api assume one",
        )];
    };
    let mut violations = Vec::new();
    if entries.matches("spec:").count() != 1 {
        violations.push(String::from(
            "the `openapi` entry must mount exactly one spec; `api_groups` derives the override pages for one",
        ));
    }
    if !(entries.contains("path: '/api'") || entries.contains("path: \"/api\"")) {
        violations.push(String::from(
            "the `openapi` entry must mount at `path: '/api'`, where the override pages live (docs/pages/api)",
        ));
    }
    let has_exclude = entries.match_indices("exclude").any(|(idx, _)| {
        let before = entries.get(..idx).and_then(|t| t.chars().next_back());
        let after = entries
            .get(idx.saturating_add(7)..)
            .and_then(|t| t.chars().next());
        !before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
            && !after.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
    });
    if has_exclude {
        violations.push(String::from(
            "the `openapi` entry sets `exclude`, which drops operations before Vocs builds its groups, so an override page could lose its group; extend `api_groups` first",
        ));
    }
    violations
}

fn info_text_arena<'a>(arena: &'a JsonArena<'_>, field: &str) -> Result<Cow<'a, str>, String> {
    arena
        .obj_get(arena.root, "info")
        .and_then(|info| arena.obj_get(info, field))
        .and_then(|v| arena.read_str_cow(v))
        .ok_or_else(|| format!("openapi.json: `info.{field}` must be a string"))
}

fn api_groups_arena<'a>(arena: &'a JsonArena<'_>) -> Result<Vec<ApiGroup<'a>>, String> {
    if arena.obj_get(arena.root, "webhooks").is_some() {
        return Err(String::from(
            "openapi.json: top-level `webhooks` add Vocs groups this derivation does not model; extend `api_groups`",
        ));
    }
    let tags = arena
        .obj_get(arena.root, "tags")
        .and_then(|id| arena.arr_slice(id))
        .unwrap_or(&[]);
    let paths_range = arena
        .obj_get(arena.root, "paths")
        .and_then(|i| arena.obj_range(i));
    let paths_len = paths_range.map_or(0, |(ps, pe)| pe.saturating_sub(ps));
    let mut draft_index = DraftIndex::with_expected(
        tags.len(),
        tags.len().saturating_add(paths_len.saturating_mul(2)),
    );
    let mut drafts = declared_groups_arena(arena, tags, &mut draft_index)?;
    let operation_ids = assign_operations_arena(arena, paths_range, &mut drafts, &mut draft_index)?;
    drafts.retain(|d| d.operations > 0);
    let groups: Vec<ApiGroup<'a>> = drafts.into_iter().map(|d| d.group).collect();
    check_vocs_ids(&groups, &operation_ids, &mut draft_index.slots)?;
    Ok(groups)
}

fn declared_groups_arena<'a>(
    arena: &'a JsonArena<'_>,
    tags: &[u32],
    draft_index: &mut DraftIndex,
) -> Result<Vec<GroupDraft<'a>>, String> {
    let mut drafts: Vec<GroupDraft<'a>> = Vec::with_capacity(tags.len());
    for &tag_id in tags {
        let Some((ts, te)) = arena.obj_range(tag_id) else {
            continue;
        };
        let (mut name_id, mut desc_id, mut route_ext_idx): (
            Option<u32>,
            Option<u32>,
            Option<usize>,
        ) = (None, None, None);
        for &(k, v) in arena.pairs.get(ts..te).unwrap_or(&[]) {
            if v == REMOVED_NODE {
                continue;
            }
            let key = arena.key_str(k);
            match key {
                "name" => name_id = Some(v),
                "description" => desc_id = Some(v),
                _ => {
                    if let Some(ext_idx) = ROUTE_TAG_EXTENSIONS.iter().position(|&ext| ext == key)
                        && route_ext_idx.is_none_or(|cur| ext_idx < cur)
                    {
                        route_ext_idx = Some(ext_idx);
                    }
                }
            }
        }
        let Some(name) = name_id
            .and_then(|i| arena.read_str_cow(i))
            .filter(|n| !n.is_empty())
        else {
            continue;
        };
        if let Some(ext) = route_ext_idx.and_then(|idx| ROUTE_TAG_EXTENSIONS.get(idx)) {
            return Err(format!(
                "openapi.json: tag `{name}` sets `{ext}`, which changes its Vocs route; extend `api_groups`"
            ));
        }
        if draft_index.find(&drafts, &name).is_none() {
            let description = desc_id
                .and_then(|i| arena.read_str_cow(i))
                .filter(|d| !d.trim().is_empty());
            let idx = drafts.len();
            drafts.push(GroupDraft {
                group: ApiGroup { name, description },
                operations: 0,
            });
            draft_index.insert(&drafts, idx);
        }
    }
    Ok(drafts)
}

#[inline]
fn vocs_method_slot(key: &str) -> Option<usize> {
    match key {
        "get" => Some(0),
        "post" => Some(1),
        "put" => Some(2),
        "patch" => Some(3),
        "delete" => Some(4),
        "head" => Some(5),
        "options" => Some(6),
        "trace" => Some(7),
        _ => None,
    }
}

fn assign_operations_arena<'a>(
    arena: &'a JsonArena<'_>,
    paths_range: Option<(usize, usize)>,
    drafts: &mut Vec<GroupDraft<'a>>,
    draft_index: &mut DraftIndex,
) -> Result<Vec<Cow<'a, str>>, String> {
    let Some((ps, pe)) = paths_range else {
        return Ok(Vec::new());
    };
    let paths = arena.pairs.get(ps..pe).unwrap_or(&[]);
    let mut operation_ids = Vec::with_capacity(paths.len());
    for &(path_sr, item_id) in paths {
        if item_id == REMOVED_NODE {
            continue;
        }
        let pathname = arena.key_str(path_sr);
        let Some((is, ie)) = arena.obj_range(item_id) else {
            continue;
        };
        let mut method_ops: [Option<u32>; 8] = [None; 8];
        for &(k, v) in arena.pairs.get(is..ie).unwrap_or(&[]) {
            if v == REMOVED_NODE {
                continue;
            }
            let key = arena.key_str(k);
            if key == "$ref" {
                return Err(format!(
                    "openapi.json: path `{pathname}` is a `$ref` path item, which Vocs dereferences before grouping and this derivation does not; extend `api_groups`"
                ));
            }
            if let Some(slot) = vocs_method_slot(key)
                && !matches!(arena.node(v), Some(JsonNode::Null))
                && let Some(cell) = method_ops.get_mut(slot)
            {
                *cell = Some(v);
            }
        }
        for (slot, op_opt) in method_ops.into_iter().enumerate() {
            if let (Some(op_id), Some(&method)) = (op_opt, VOCS_METHODS.get(slot)) {
                record_operation_arena(
                    arena,
                    pathname,
                    method,
                    op_id,
                    drafts,
                    draft_index,
                    &mut operation_ids,
                )?;
            }
        }
    }
    Ok(operation_ids)
}

fn record_operation_arena<'a>(
    arena: &'a JsonArena<'_>,
    pathname: &str,
    method: &str,
    op_id: u32,
    drafts: &mut Vec<GroupDraft<'a>>,
    draft_index: &mut DraftIndex,
    operation_ids: &mut Vec<Cow<'a, str>>,
) -> Result<(), String> {
    let label = || format!("{} {pathname}", method.to_ascii_uppercase());
    let (mut has_openrpc, mut op_name_id, mut tags_id) = (false, None, None);
    if let Some((os, oe)) = arena.obj_range(op_id) {
        for &(k, v) in arena.pairs.get(os..oe).unwrap_or(&[]) {
            if v == REMOVED_NODE {
                continue;
            }
            match arena.key_str(k) {
                "x-openrpc" => has_openrpc = true,
                "operationId" => op_name_id = Some(v),
                "tags" => tags_id = Some(v),
                _ => {}
            }
        }
    }
    if has_openrpc {
        return Err(format!(
            "openapi.json: {} sets `x-openrpc`, which expands into Vocs operations this derivation does not model; extend `api_groups`",
            label()
        ));
    }
    let id = op_name_id
        .and_then(|v| arena.read_str_cow(v))
        .ok_or_else(|| {
            format!(
                "openapi.json: {} has no `operationId`, so its Vocs id is derived from the path; extend `api_groups`",
                label()
            )
        })?;
    operation_ids.push(id);
    let first_tag = tags_id
        .and_then(|t| arena.arr_slice(t))
        .and_then(|s| s.first().copied());
    let group = match first_tag {
        None => Cow::Borrowed("default"),
        Some(f) => arena.read_str_cow(f).ok_or_else(|| {
            format!(
                "openapi.json: {} has a first tag that is not a string",
                label()
            )
        })?,
    };
    if let Some(idx) = draft_index.find(drafts, &group)
        && let Some(draft) = drafts.get_mut(idx)
    {
        draft.operations = draft.operations.saturating_add(1);
    } else {
        let idx = drafts.len();
        drafts.push(GroupDraft {
            group: ApiGroup {
                name: group,
                description: None,
            },
            operations: 1,
        });
        draft_index.insert(drafts, idx);
    }
    Ok(())
}

fn check_vocs_ids(
    groups: &[ApiGroup<'_>],
    operation_ids: &[Cow<'_, str>],
    seen_slots: &mut Vec<u32>,
) -> Result<(), String> {
    let is_slug = |text: &str, underscore: bool| {
        !text.is_empty()
            && text.bytes().all(|b| {
                b.is_ascii_lowercase()
                    || b.is_ascii_digit()
                    || b == b'-'
                    || (underscore && b == b'_')
            })
    };
    if let Some(id) = operation_ids.iter().find(|id| !is_slug(id, true)) {
        return Err(format!(
            "openapi.json: operationId `{id}` is not a github-slugger fixed point ([a-z0-9_-]+); extend `api_groups`"
        ));
    }
    if let Some(group) = groups.iter().find(|g| !is_slug(&g.name, false)) {
        return Err(format!(
            "openapi.json: tag `{}` is not a github-slugger fixed point ([a-z0-9-]+), so its Vocs route differs from its name; extend `api_groups`",
            group.name
        ));
    }
    let op_len = operation_ids.len();
    let total = op_len.saturating_add(groups.len());
    let name_at = |idx: usize| -> Option<&str> {
        if idx < op_len {
            operation_ids.get(idx).map(Cow::as_ref)
        } else {
            groups
                .get(idx.saturating_sub(op_len))
                .map(|g| g.name.as_ref())
        }
    };
    let cap = total.saturating_mul(2).next_power_of_two().max(16);
    seen_slots.clear();
    seen_slots.resize(cap, u32::MAX);
    let mask = cap.saturating_sub(1);
    for idx in 0..total {
        let Some(name) = name_at(idx) else {
            continue;
        };
        let Ok(raw_idx) = u32::try_from(idx) else {
            break;
        };
        if raw_idx == u32::MAX {
            break;
        }
        let mut slot = fnv1a_str(name) & mask;
        for _ in 0..cap {
            let Some(&entry) = seen_slots.get(slot) else {
                break;
            };
            if entry == u32::MAX {
                if let Some(cell) = seen_slots.get_mut(slot) {
                    *cell = raw_idx;
                }
                break;
            }
            if usize::try_from(entry)
                .ok()
                .and_then(name_at)
                .is_some_and(|existing| existing == name)
            {
                return Err(format!(
                    "openapi.json: `{name}` is used twice among operation ids and tags, so Vocs suffixes its slug; extend `api_groups`"
                ));
            }
            slot = slot.wrapping_add(1) & mask;
        }
    }
    Ok(())
}

fn subheading(text: &str) -> Result<String, String> {
    if text.contains(['[', ']', '\n', '\r']) {
        return Err(format!(
            "openapi.json: `{text}` cannot be a Vocs subtitle (brackets or line breaks)"
        ));
    }
    Ok(mdx_escape_cell(text))
}

fn frontmatter_scalar(text: &str) -> Result<&str, String> {
    const INDICATORS: &[char] = &[
        '-', '?', ':', ',', '[', ']', '{', '}', '#', '&', '*', '!', '|', '>', '\'', '"', '%', '@',
        '`',
    ];
    let bad = text.trim().is_empty()
        || text.trim() != text
        || text.starts_with(INDICATORS)
        || text.ends_with(':')
        || text.contains(": ")
        || text.contains(" #")
        || text.contains(['\'', '"', '\n', '\r']);
    if bad {
        return Err(format!(
            "openapi.json: `{text}` is not a plain YAML scalar for a page title"
        ));
    }
    Ok(text)
}

#[derive(Default)]
struct OpTextScratch {
    a: String,
    b: String,
    c: String,
    out: String,
}

fn clean_operation_summary(arena: &mut JsonArena<'_>, op_id: u32, s: &mut OpTextScratch) {
    let Some(sum_id) = arena.obj_get(op_id, "summary") else {
        return;
    };
    let Some(raw_cow) = arena.read_str_cow(sum_id) else {
        return;
    };
    let raw = raw_cow.as_ref();
    if !raw.contains(['\n', '\r', '\t', '`', '['])
        && !raw.contains("  ")
        && !raw.contains(" (")
        && !raw.ends_with('.')
        && raw.trim() == raw
    {
        return;
    }
    s.a.clear();
    for (idx, word) in raw.split_whitespace().enumerate() {
        if idx > 0 {
            s.a.push(' ');
        }
        s.a.push_str(word);
    }
    let before =
        s.a.split(" (`")
            .next()
            .unwrap_or(&s.a)
            .split(" (")
            .next()
            .unwrap_or(&s.a);
    let no_ticks = if before.contains('`') {
        s.b.clear();
        s.b.extend(before.split('`'));
        s.b.as_str()
    } else {
        before
    };
    let stripped = if no_ticks.contains('[') {
        s.c.clear();
        strip_rustdoc_brackets_into(no_ticks, &mut s.c);
        s.c.as_str()
    } else {
        no_ticks
    };
    let clean = stripped.trim().trim_end_matches('.');
    if clean != raw {
        let owned = clean.to_owned();
        drop(raw_cow);
        arena.set_str(sum_id, owned);
    }
}

fn clean_operation_description(arena: &mut JsonArena<'_>, op_id: u32, s: &mut OpTextScratch) {
    let Some(desc_id) = arena.obj_get(op_id, "description") else {
        return;
    };
    let Some(raw_cow) = arena.read_str_cow(desc_id) else {
        return;
    };
    let raw = raw_cow.as_ref();
    if !raw.contains(['#', '[', '(']) && !raw.contains("REVM 42") && raw.trim() == raw {
        return;
    }
    let clean = sanitize_vocs_description_into(raw, s);
    if clean != raw {
        let owned = clean.to_owned();
        drop(raw_cow);
        arena.set_str(desc_id, owned);
    }
}

fn sanitize_vocs_description_into<'a>(raw: &str, s: &'a mut OpTextScratch) -> &'a str {
    s.out.clear();
    s.out.reserve(raw.len());
    for (idx, line) in raw.lines().enumerate() {
        if idx > 0 {
            s.out.push('\n');
        }
        let trimmed = line.trim_start();
        let a = if let Some(h) = trimmed
            .strip_prefix("# ")
            .or_else(|| trimmed.strip_prefix("## "))
        {
            s.a.clear();
            s.a.push_str("#### ");
            s.a.push_str(h);
            s.a.as_str()
        } else {
            line
        };
        let b = if a.contains('[') {
            s.b.clear();
            sanitize_rustdoc_links_to_code_into(a, &mut s.b);
            s.b.as_str()
        } else {
            a
        };
        let c = if b.contains('(') {
            s.c.clear();
            strip_internal_audit_tags_into(b, &mut s.c);
            s.c.as_str()
        } else {
            b
        };
        if c.contains("REVM 42") {
            for (i, seg) in c.split("REVM 42").enumerate() {
                if i > 0 {
                    s.out.push_str("REVM 43");
                }
                s.out.push_str(seg);
            }
        } else {
            s.out.push_str(c);
        }
    }
    s.out.trim()
}

fn sanitize_rustdoc_links_to_code_into(input: &str, out: &mut String) {
    out.reserve(input.len());
    let mut rest = input;
    while let Some(open) = rest.find('[') {
        out.push_str(rest.get(..open).unwrap_or(""));
        let after_open = rest.get(open.saturating_add(1)..).unwrap_or("");
        if let Some(close) = after_open.find(']') {
            let inner = after_open.get(..close).unwrap_or("");
            let after_close = after_open.get(close.saturating_add(1)..).unwrap_or("");
            let unq = inner.trim().trim_matches('`');
            let ident = !after_close.starts_with('(')
                && !inner.is_empty()
                && unq
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | ':' | '-' | '.'));
            if ident {
                out.push('`');
                out.push_str(unq.rsplit("::").next().unwrap_or(unq));
                out.push('`');
            } else {
                out.push('[');
                out.push_str(inner);
                out.push(']');
            }
            rest = after_close;
        } else {
            out.push('[');
            rest = after_open;
        }
    }
    out.push_str(rest);
}

fn strip_internal_audit_tags_into(input: &str, out: &mut String) {
    const PFX: [&str; 9] = [
        "SPEC-",
        "Minor ",
        "Major ",
        "New Major ",
        "Blocker ",
        "R2-",
        "R3-",
        "R4-",
        "R5-",
    ];
    out.reserve(input.len());
    let mut rest = input;
    while let Some(open) = rest.find('(') {
        let after_open = rest.get(open.saturating_add(1)..).unwrap_or("");
        if let Some(close) = after_open.find(')') {
            let unq = after_open
                .get(..close)
                .unwrap_or("")
                .trim()
                .trim_matches('`');
            if PFX.iter().any(|p| unq.starts_with(p)) {
                let before = rest.get(..open).unwrap_or("");
                let after = after_open.get(close.saturating_add(1)..).unwrap_or("");
                let sp = before.ends_with(' ')
                    && (after.is_empty() || after.starts_with([' ', '.', ',', ';', ':']));
                out.push_str(if sp {
                    before.trim_end_matches(' ')
                } else {
                    before
                });
                rest = after;
                continue;
            }
        }
        out.push_str(rest.get(..open.saturating_add(1)).unwrap_or(""));
        rest = after_open;
    }
    out.push_str(rest);
}

fn strip_rustdoc_brackets_into(input: &str, out: &mut String) {
    out.reserve(input.len());
    let mut rest = input;
    while let Some(open) = rest.find('[') {
        out.push_str(rest.get(..open).unwrap_or(""));
        let after_open = rest.get(open.saturating_add(1)..).unwrap_or("");
        if let Some(close) = after_open.find(']') {
            let inner = after_open.get(..close).unwrap_or("");
            out.push_str(inner.rsplit("::").next().unwrap_or(inner));
            rest = after_open.get(close.saturating_add(1)..).unwrap_or("");
        } else {
            out.push('[');
            rest = after_open;
        }
    }
    out.push_str(rest);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SchemaVisitState {
    Unvisited,
    Visiting,
    Visited,
}

/// Breaks direct (`A -> A`) and indirect (`A -> B -> A`) `$ref` cycles in `/components/schemas`.
fn break_schema_cycles_arena(arena: &mut JsonArena<'_>) {
    let Some(schemas_id) = arena
        .obj_get(arena.root, "components")
        .and_then(|c| arena.obj_get(c, "schemas"))
    else {
        return;
    };
    let Some((s_start, s_end)) = arena.obj_range(schemas_id) else {
        return;
    };
    let mut states = vec![SchemaVisitState::Unvisited; s_end.saturating_sub(s_start)];
    for rel in 0..states.len() {
        if states.get(rel) == Some(&SchemaVisitState::Unvisited) {
            dfs_schema_cycles((schemas_id, s_start), rel, &mut states, arena);
        }
    }
}

fn dfs_schema_cycles(
    schemas: (u32, usize),
    rel: usize,
    states: &mut [SchemaVisitState],
    arena: &mut JsonArena<'_>,
) {
    let Some(&(_, root)) = arena.pairs.get(schemas.1.saturating_add(rel)) else {
        return;
    };
    if root != REMOVED_NODE {
        if let Some(s) = states.get_mut(rel) {
            *s = SchemaVisitState::Visiting;
        }
        rewrite_cyclic_refs(root, schemas, states, arena);
        if let Some(s) = states.get_mut(rel) {
            *s = SchemaVisitState::Visited;
        }
    }
}

fn rewrite_cyclic_refs(
    node_id: u32,
    schemas: (u32, usize),
    states: &mut [SchemaVisitState],
    arena: &mut JsonArena<'_>,
) {
    match arena.node(node_id) {
        Some(JsonNode::Object { start, len }) if (len & CONTAINER_HAS_REF_BIT) != 0 => {
            let s = usize::try_from(start).unwrap_or(0);
            if (len & OBJ_DIRECT_REF_BIT) != 0 {
                let rv = arena
                    .pairs
                    .get(s)
                    .filter(|&&(k, v)| v != REMOVED_NODE && arena.key_str(k) == "$ref")
                    .map(|&(_, v)| v)
                    .or_else(|| arena.obj_get(node_id, "$ref"));
                if let Some(v) = rv
                    && let Some(rc) = arena.read_str_cow(v)
                    && let Some(target) = rc.strip_prefix("#/components/schemas/")
                {
                    if let Some(rel) = arena
                        .obj_find_pair(schemas.0, target)
                        .and_then(|p| p.checked_sub(schemas.1))
                    {
                        match states.get(rel).copied() {
                            Some(SchemaVisitState::Visiting) => {
                                let desc = format!(
                                    "Recursive `{target}` layer (cycle-bounded for static docs rendering; see canonical `/data/openapi.json` for unbounded OpenAPI 3.1 schema)."
                                );
                                drop(rc);
                                if let Some(sr) = arena.push_owned_str(desc)
                                    && let Some(slot) = usize::try_from(node_id)
                                        .ok()
                                        .and_then(|i| arena.nodes.get_mut(i))
                                {
                                    *slot = JsonNode::CycleStub(sr.0);
                                }
                            }
                            Some(SchemaVisitState::Unvisited) => {
                                drop(rc);
                                dfs_schema_cycles(schemas, rel, states, arena);
                            }
                            Some(SchemaVisitState::Visited) | None => {}
                        }
                    }
                    return;
                }
            }
            let e = s.saturating_add(usize::try_from(len & CONTAINER_LEN_MASK).unwrap_or(0));
            for i in s..e {
                if let Some(&(_, c)) = arena.pairs.get(i)
                    && c != REMOVED_NODE
                {
                    rewrite_cyclic_refs(c, schemas, states, arena);
                }
            }
        }
        Some(JsonNode::Array { start, len }) if (len & CONTAINER_HAS_REF_BIT) != 0 => {
            let s = usize::try_from(start).unwrap_or(0);
            let e = s.saturating_add(usize::try_from(len & CONTAINER_LEN_MASK).unwrap_or(0));
            for i in s..e {
                if let Some(&c) = arena.elems.get(i) {
                    rewrite_cyclic_refs(c, schemas, states, arena);
                }
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use std::borrow::Cow;

    use super::{
        GeneratedFiles, JsonArena, JsonNode, OpTextScratch, REMOVED_NODE, VOCS_METHODS,
        api_groups_arena, break_schema_cycles_arena, clean_operation_description,
        clean_operation_summary, emit_override_pages_arena, frontmatter_scalar, mdx_escape_cell,
        sanitize_vocs_description_into, subheading, vocs_config_violations,
    };

    fn pin_playground_server(spec: &mut Value) -> Result<(), String> {
        let raw = serde_json::to_string(spec).map_err(|e| e.to_string())?;
        let mut arena = JsonArena::parse(&raw)?;
        let paths_id = arena
            .obj_get(arena.root, "paths")
            .ok_or("missing OpenAPI paths")?;
        let (p_start, p_end) = arena.obj_range(paths_id).ok_or("missing OpenAPI paths")?;
        for p_idx in p_start..p_end {
            let Some(&(path_sr, item_id)) = arena.pairs.get(p_idx) else {
                continue;
            };
            let path_key = arena.key_str(path_sr);
            if !path_key.starts_with('/') || path_key.starts_with("//") || path_key.contains('\\') {
                return Err(format!("invalid local API path {path_key}"));
            }
            let (o_start, o_end) = arena
                .obj_range(item_id)
                .ok_or("invalid OpenAPI path item")?;
            arena.obj_remove(item_id, "servers");
            for o_idx in o_start..o_end {
                if let Some(&(msr, op_id)) = arena.pairs.get(o_idx)
                    && op_id != REMOVED_NODE
                    && VOCS_METHODS.contains(&arena.key_str(msr))
                    && arena.obj_range(op_id).is_some()
                {
                    arena.obj_remove(op_id, "servers");
                }
            }
        }
        let srv_node = arena
            .push_node(JsonNode::LoopbackServers)
            .ok_or("arena overflow")?;
        arena.obj_set_owned(arena.root, "servers", srv_node)?;
        let mut out = String::new();
        arena.emit_pretty(&mut out);
        *spec = serde_json::from_str(&out).map_err(|e| e.to_string())?;
        Ok(())
    }

    fn emit_override_pages(spec: &Value, files: &mut GeneratedFiles) -> Result<(), String> {
        let raw = serde_json::to_string(spec).map_err(|e| e.to_string())?;
        let arena = JsonArena::parse(&raw)?;
        emit_override_pages_arena(&arena, files)
    }

    fn api_groups(spec: &Value) -> Result<Vec<(String, Option<String>)>, String> {
        let raw = serde_json::to_string(spec).map_err(|e| e.to_string())?;
        let arena = JsonArena::parse(&raw)?;
        Ok(api_groups_arena(&arena)?
            .into_iter()
            .map(|g| (g.name.into_owned(), g.description.map(Cow::into_owned)))
            .collect())
    }

    fn clean_vocs_operation_summaries(doc: &mut Value) {
        if let Ok(raw) = serde_json::to_string(doc)
            && let Ok(mut arena) = JsonArena::parse(&raw)
            && let Some((ps, pe)) = arena
                .obj_get(arena.root, "paths")
                .and_then(|i| arena.obj_range(i))
        {
            let mut scratch = OpTextScratch::default();
            for pi in ps..pe {
                if let Some(&(_, item_id)) = arena.pairs.get(pi)
                    && let Some((os, oe)) = arena.obj_range(item_id)
                {
                    for oi in os..oe {
                        if let Some(&(_, op_id)) = arena.pairs.get(oi) {
                            clean_operation_summary(&mut arena, op_id, &mut scratch);
                        }
                    }
                }
            }
            let mut out = String::new();
            arena.emit_pretty(&mut out);
            if let Ok(v) = serde_json::from_str(&out) {
                *doc = v;
            }
        }
    }

    fn clean_vocs_operation_descriptions(doc: &mut Value) {
        if let Ok(raw) = serde_json::to_string(doc)
            && let Ok(mut arena) = JsonArena::parse(&raw)
            && let Some((ps, pe)) = arena
                .obj_get(arena.root, "paths")
                .and_then(|i| arena.obj_range(i))
        {
            let mut scratch = OpTextScratch::default();
            for pi in ps..pe {
                if let Some(&(_, item_id)) = arena.pairs.get(pi)
                    && let Some((os, oe)) = arena.obj_range(item_id)
                {
                    for oi in os..oe {
                        if let Some(&(_, op_id)) = arena.pairs.get(oi) {
                            clean_operation_description(&mut arena, op_id, &mut scratch);
                        }
                    }
                }
            }
            let mut out = String::new();
            arena.emit_pretty(&mut out);
            if let Ok(v) = serde_json::from_str(&out) {
                *doc = v;
            }
        }
    }

    fn sanitize_vocs_description(raw: &str) -> String {
        let mut scratch = OpTextScratch::default();
        sanitize_vocs_description_into(raw, &mut scratch).to_owned()
    }

    fn break_schema_cycles(doc: &mut Value) {
        if let Ok(raw) = serde_json::to_string(doc)
            && let Ok(mut arena) = JsonArena::parse(&raw)
        {
            break_schema_cycles_arena(&mut arena);
            let mut out = String::new();
            arena.emit_pretty(&mut out);
            if let Ok(v) = serde_json::from_str(&out) {
                *doc = v;
            }
        }
    }

    fn spec(tags: &Value, paths: &Value) -> Value {
        json!({
            "openapi": "3.1.0",
            "info": { "title": "Demo API (demo)", "description": "Demo service, see ADR-025." },
            "tags": tags,
            "paths": paths,
        })
    }

    #[test]
    fn playground_uses_only_loopback_even_with_operation_overrides() {
        let mut doc = json!({
            "servers": [{"url": "/"}],
            "paths": {"/v1/compile": {
                "servers": [{"url": "/api"}],
                "post": {"servers": [{"url": "https://example.org"}], "security": [{"session": []}]}
            }}
        });
        let res = pin_playground_server(&mut doc);
        assert!(res.is_ok(), "pin_playground_server failed: {res:?}");
        assert_eq!(
            doc.get("servers"),
            Some(&json!([{"url": "http://127.0.0.1:8080"}]))
        );
        assert_eq!(
            doc.get("paths").and_then(|p| p.get("/v1/compile")),
            Some(&json!({"post": {"security": [{"session": []}]}}))
        );
        assert!(pin_playground_server(&mut json!({"paths": {"//example.org": {}}})).is_err());
    }

    fn sample() -> Value {
        spec(
            &json!([
                { "name": "alpha", "description": "Alpha routes (FC-07)" },
                { "name": "beta", "description": "Beta <routes> {x}" },
                { "name": "empty", "description": "No operations" }
            ]),
            &json!({
                "/a": { "get": { "operationId": "get_a", "tags": ["alpha"] } },
                "/b": { "post": { "operationId": "post_b", "tags": ["beta", "extra"] } },
                "/c": { "get": { "operationId": "get_c", "tags": ["gamma"] } }
            }),
        )
    }

    fn pages(spec: &Value) -> GeneratedFiles {
        let mut files = GeneratedFiles::new();
        emit_override_pages(spec, &mut files).expect("override pages render");
        files
    }

    #[test]
    fn override_pages_follow_vocs_groups() {
        let files = pages(&sample());
        let keys: Vec<&str> = files.keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            [
                "docs/pages/api/alpha.mdx",
                "docs/pages/api/beta.mdx",
                "docs/pages/api/gamma.mdx",
                "docs/pages/api/index.mdx"
            ],
            "the index plus one page per group with operations; none for an empty tag or a second tag"
        );
        for (path, page) in &files {
            assert!(
                page.contains("\nshowAskAi: false\nsearchPriority: 0\n---\n"),
                "{path}: Ask AI off and kept out of search"
            );
        }
        assert_eq!(
            files.get("docs/pages/api/gamma.mdx").map(String::as_str),
            Some(
                "---\ntitle: gamma · Demo API (demo)\nshowAskAi: false\nsearchPriority: 0\n---\n\n# gamma API\n"
            ),
            "an undeclared tag has no subtitle"
        );
        assert_eq!(
            files.get("docs/pages/api/index.mdx").map(String::as_str),
            Some(
                "---\ntitle: Demo API (demo)\nshowAskAi: false\nsearchPriority: 0\n---\n\nimport { OpenApi } from 'vocs'\n\n# Demo API (demo) [Demo service, see ADR-025.]\n\n<OpenApi.Endpoints />\n"
            ),
            "the index re-adds the endpoint list"
        );
    }

    #[test]
    fn override_pages_keep_tag_descriptions_verbatim() {
        let files = pages(&sample());
        for (name, description) in [
            ("alpha", "Alpha routes (FC-07)"),
            ("beta", "Beta <routes> {x}"),
        ] {
            let page = files
                .get(&format!("docs/pages/api/{name}.mdx"))
                .expect("group page");
            assert!(
                page.ends_with(&format!(
                    "\n# {name} API [{}]\n",
                    mdx_escape_cell(description)
                )),
                "{name}: subtitle is the escaped tag description, ids included: {page}"
            );
        }
        assert!(
            files
                .get("docs/pages/api/alpha.mdx")
                .is_some_and(|p| p.starts_with("---\ntitle: alpha · Demo API (demo)\n")),
            "the title equals Vocs' default group title"
        );
    }

    #[test]
    fn api_groups_fail_closed() {
        let op = |id: &str, tag: &str| json!({ "operationId": id, "tags": [tag] });
        let cases = [
            (
                "used twice",
                spec(
                    &json!([{ "name": "alpha" }]),
                    &json!({ "/a": { "get": op("alpha", "alpha") } }),
                ),
            ),
            (
                "is not a github-slugger fixed point",
                spec(
                    &json!([{ "name": "Foo Bar" }]),
                    &json!({ "/a": { "get": op("get_a", "Foo Bar") } }),
                ),
            ),
            (
                "x-pagePath",
                spec(
                    &json!([{ "name": "alpha", "x-pagePath": "a" }]),
                    &json!({ "/a": { "get": op("get_a", "alpha") } }),
                ),
            ),
            (
                "x-displayName",
                spec(
                    &json!([{ "name": "alpha", "x-displayName": "Alpha" }]),
                    &json!({ "/a": { "get": op("get_a", "alpha") } }),
                ),
            ),
            (
                "x-traitTag",
                spec(
                    &json!([{ "name": "alpha", "x-traitTag": true }]),
                    &json!({ "/a": { "get": op("get_a", "alpha") } }),
                ),
            ),
            (
                "x-openrpc",
                spec(
                    &json!([]),
                    &json!({ "/a": { "post": { "operationId": "rpc", "tags": ["alpha"], "x-openrpc": {} } } }),
                ),
            ),
            (
                "has no `operationId`",
                spec(
                    &json!([]),
                    &json!({ "/a": { "get": { "tags": ["alpha"] } } }),
                ),
            ),
            (
                "is a `$ref` path item",
                spec(
                    &json!([{ "name": "alpha" }]),
                    &json!({ "/a": { "$ref": "#/components/pathItems/A" } }),
                ),
            ),
        ];
        for (reason, case) in cases {
            let err = api_groups(&case).expect_err("the case fails closed");
            assert!(err.contains(reason), "expected `{reason}`: {err}");
        }
        let mut webhooks = sample();
        if let Some(obj) = webhooks.as_object_mut() {
            obj.insert(String::from("webhooks"), json!({}));
        }
        let err = api_groups(&webhooks).expect_err("webhooks fail closed");
        assert!(err.contains("`webhooks`"), "{err}");
        assert!(api_groups(&sample()).is_ok(), "the sample itself passes");
    }

    #[test]
    fn frontmatter_scalar_and_subheading_fail_closed() {
        assert_eq!(
            frontmatter_scalar("alpha · Demo API (demo)").ok(),
            Some("alpha · Demo API (demo)")
        );
        for bad in ["a: b", "a #b", "'a'", "-a", "[a]", "a:", " a", ""] {
            assert!(frontmatter_scalar(bad).is_err(), "`{bad}` rejected");
        }
        assert_eq!(
            subheading("a <b> {c}").ok().as_deref(),
            Some("a &lt;b&gt; \\{c\\}")
        );
        assert!(subheading("a [b]").is_err(), "brackets rejected");
        assert!(subheading("a\nb").is_err(), "line breaks rejected");
    }

    #[test]
    fn the_vocs_openapi_entry_must_match_the_derivation() {
        let ok = "openapi: [\n    {\n      spec: path.join(CONFIG_DIR, 'openapi/openapi.vocs.json'),\n      path: '/api',\n    },\n  ],";
        assert!(
            vocs_config_violations(ok).is_empty(),
            "one spec at /api passes"
        );
        let excluded = ok.replace(
            "path: '/api',",
            "path: '/api',\n      exclude: ['/internal'],",
        );
        let violations = vocs_config_violations(&excluded);
        assert!(
            violations.len() == 1 && violations.first().is_some_and(|v| v.contains("`exclude`")),
            "{violations:?}"
        );
        assert_eq!(
            vocs_config_violations(&ok.replace("'/api'", "'/reference/api'")).len(),
            1
        );
        assert_eq!(
            vocs_config_violations(
                &ok.replace("},\n  ],", "},\n    { spec: 'b.json', path: '/b' },\n  ],")
            )
            .len(),
            1
        );
        assert_eq!(vocs_config_violations("export default {}").len(), 1);
    }

    #[test]
    fn break_schema_cycles_breaks_mutual_a_b_a_cycles_in_place() {
        let mut doc = json!({
            "components": {
                "schemas": {
                    "Alpha": { "type": "object", "properties": { "beta": { "$ref": "#/components/schemas/Beta" } } },
                    "Beta": { "type": "object", "properties": { "alpha": { "$ref": "#/components/schemas/Alpha" } } }
                }
            }
        });
        break_schema_cycles(&mut doc);
        assert!(
            doc.pointer("/components/schemas/Beta/properties/alpha/$ref")
                .is_none()
        );
        let desc = doc
            .pointer("/components/schemas/Beta/properties/alpha/description")
            .and_then(Value::as_str)
            .unwrap_or("");
        assert!(desc.contains("Recursive `Alpha`"), "{desc}");
    }

    #[test]
    fn sanitize_vocs_description_cleans_rustdoc_brackets_headings_and_internal_tags() {
        let raw = "Runs local REVM 42 simulation (SPEC-09 §4.1) and returns [`SimulateResponse`].\n\n# Errors\n\nReturns [ApiError::BadRequest] on invalid input (Minor 2). See [guide](https://example.com).";
        let clean = sanitize_vocs_description(raw);
        assert!(
            clean.contains("REVM 43") && !clean.contains("REVM 42"),
            "{clean}"
        );
        assert!(
            !clean.contains("SPEC-09") && !clean.contains("Minor 2"),
            "{clean}"
        );
        assert!(
            clean.contains("`SimulateResponse`") && clean.contains("`BadRequest`"),
            "{clean}"
        );
        assert!(!clean.contains("[ApiError::BadRequest]"), "{clean}");
        assert!(
            clean.contains("#### Errors") && !clean.contains("\n# Errors"),
            "{clean}"
        );
        assert!(clean.contains("[guide](https://example.com)"), "{clean}");
    }

    fn reference_strip_ts_comments(source: &str) -> String {
        let mut out = String::with_capacity(source.len());
        let mut chars = source.chars().peekable();
        let mut quote: Option<char> = None;
        while let Some(ch) = chars.next() {
            if let Some(open) = quote {
                out.push(ch);
                if ch == '\\' {
                    if let Some(next) = chars.next() {
                        out.push(next);
                    }
                } else if ch == open {
                    quote = None;
                }
                continue;
            }
            if matches!(ch, '"' | '\'' | '`') {
                quote = Some(ch);
                out.push(ch);
                continue;
            }
            if ch == '/' && chars.peek() == Some(&'/') {
                let _ = chars.next();
                for next in chars.by_ref() {
                    if next == '\n' {
                        out.push('\n');
                        break;
                    }
                }
                continue;
            }
            if ch == '/' && chars.peek() == Some(&'*') {
                let _ = chars.next();
                out.push(' ');
                while let Some(next) = chars.next() {
                    if next == '*' && chars.peek() == Some(&'/') {
                        let _ = chars.next();
                        break;
                    }
                }
                continue;
            }
            out.push(ch);
        }
        out
    }

    fn cyclic_schema_fixture() -> Value {
        json!({
            "components": {
                "schemas": {
                    "Diamond": { "type": "object", "properties": {
                        "left": { "$ref": "#/components/schemas/Leaf" },
                        "right": { "$ref": "#/components/schemas/Leaf" }
                    }},
                    "Leaf": { "type": "object", "properties": {
                        "external": { "$ref": "#/components/parameters/SkipMe" },
                        "missing": { "$ref": "#/components/schemas/DoesNotExist" }
                    }},
                    "RingA": { "type": "object", "properties": { "b": { "$ref": "#/components/schemas/RingB" } } },
                    "RingB": { "type": "object", "properties": { "c": { "$ref": "#/components/schemas/RingC" } } },
                    "RingC": { "type": "object", "properties": {
                        "back": { "$ref": "#/components/schemas/RingA" },
                        "self_items": { "type": "array", "items": { "$ref": "#/components/schemas/RingC" } }
                    }},
                    "User": { "type": "object", "properties": {
                        "ring_b": { "$ref": "#/components/schemas/RingB" },
                        "children": { "type": "array", "items": { "$ref": "#/components/schemas/User" } }
                    }}
                }
            }
        })
    }

    #[test]
    fn break_schema_cycles_handles_direct_indirect_diamonds_arrays_and_dangling_refs() {
        let mut doc = cyclic_schema_fixture();
        break_schema_cycles(&mut doc);
        assert_eq!(
            doc.pointer("/components/schemas/Diamond/properties/left/$ref")
                .and_then(Value::as_str),
            Some("#/components/schemas/Leaf")
        );
        assert_eq!(
            doc.pointer("/components/schemas/Diamond/properties/right/$ref")
                .and_then(Value::as_str),
            Some("#/components/schemas/Leaf")
        );
        assert_eq!(
            doc.pointer("/components/schemas/Leaf/properties/external/$ref")
                .and_then(Value::as_str),
            Some("#/components/parameters/SkipMe")
        );
        assert_eq!(
            doc.pointer("/components/schemas/Leaf/properties/missing/$ref")
                .and_then(Value::as_str),
            Some("#/components/schemas/DoesNotExist")
        );
        assert!(
            doc.pointer("/components/schemas/RingC/properties/back/$ref")
                .is_none()
        );
        assert!(
            doc.pointer("/components/schemas/RingC/properties/back/description")
                .and_then(Value::as_str)
                .is_some_and(|d| d.contains("Recursive `RingA`"))
        );
        assert!(
            doc.pointer("/components/schemas/RingC/properties/self_items/items/$ref")
                .is_none()
        );
        assert!(
            doc.pointer("/components/schemas/RingC/properties/self_items/items/description")
                .and_then(Value::as_str)
                .is_some_and(|d| d.contains("Recursive `RingC`"))
        );
        assert_eq!(
            doc.pointer("/components/schemas/User/properties/ring_b/$ref")
                .and_then(Value::as_str),
            Some("#/components/schemas/RingB")
        );
        assert!(
            doc.pointer("/components/schemas/User/properties/children/items/$ref")
                .is_none()
        );
    }

    #[test]
    fn strip_ts_comments_matches_reference_on_quotes_templates_and_comments() {
        let cases = [
            "",
            "const ratio = a / b / c;",
            "const x = 1; // trailing comment without newline",
            "const x = 1; // line comment\nconst y = 2;\r\n// second\nconst z = 3;",
            "const a = /* block */ 1 + /**/ 2 + /* multi\nline */ 3;",
            "const u1 = 1; /* unterminated",
            "const u2 = 1; /*/",
            "const s = \"// not a comment /* also not */ \\\" still string //\"; // real",
            "const s = '// not /* not */ \\' still'; /* real // comment */",
            "const t = `template // keep /* keep */ \\` keep //`; // real /* not block\nconst ok = 1;",
            "const utf8 = \"é — // /*\"; /* — é */ const end = '—';",
            "const unclosed = \"abc\\",
        ];
        for case in cases {
            assert_eq!(
                super::strip_ts_comments(case),
                reference_strip_ts_comments(case),
                "{case:?}"
            );
        }
        let vocs_path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../apps/docs/vocs.config.ts");
        let vocs_src = std::fs::read_to_string(vocs_path).expect("vocs.config.ts readable");
        assert_eq!(
            super::strip_ts_comments(&vocs_src),
            reference_strip_ts_comments(&vocs_src)
        );
    }

    #[test]
    fn clean_vocs_operations_reuse_scratch_without_bleeding_state() {
        let mut doc = json!({
            "paths": {
                "/v1/first": {
                    "post": {
                        "summary": "Run [`hpm_api::Sim`] check (POST /v1/first).",
                        "description": "Uses REVM 42 (SPEC-09 §4.1) with [`SimReq`].\n\n# Errors\n\nReturns [ApiError::Bad] (Minor 1)."
                    }
                },
                "/v1/second": {
                    "get": {
                        "summary": "Already clean summary",
                        "description": "Plain unchanged description with [docs](https://example.com)."
                    }
                }
            }
        });
        clean_vocs_operation_summaries(&mut doc);
        clean_vocs_operation_descriptions(&mut doc);
        assert_eq!(
            doc.pointer("/paths/~1v1~1first/post/summary")
                .and_then(Value::as_str),
            Some("Run Sim check")
        );
        assert_eq!(
            doc.pointer("/paths/~1v1~1second/get/summary")
                .and_then(Value::as_str),
            Some("Already clean summary")
        );
        assert_eq!(
            doc.pointer("/paths/~1v1~1first/post/description")
                .and_then(Value::as_str),
            Some("Uses REVM 43 with `SimReq`.\n\n#### Errors\n\nReturns `Bad`.")
        );
        assert_eq!(
            doc.pointer("/paths/~1v1~1second/get/description")
                .and_then(Value::as_str),
            Some("Plain unchanged description with [docs](https://example.com).")
        );
    }

    #[test]
    fn json_arena_matches_serde_json_pretty_across_edge_cases_and_real_fixture() {
        let ascii_esc = format!(r#"{{"ascii":"\u00{:02x}"}}"#, b'A');
        let cases = [
            r#"{"z":1,"a":2,"a":3,"b":{"d":[],"c":{}}}"#,
            r#"{"k":"hello \"world\" \\ \n\t\r\b\f","slash":"a\/b","uni":"\u00e9\uD83D\uDE80","em":"a — b — c — d — e"}"#,
            r#"{"nums":[0,-0,42,-9223372036854775808,18446744073709551615,1.5,-3.25e+2,1e-4]}"#,
            r#"{"esc\nkey":"val","a":true,"b":false,"c":null}"#,
            ascii_esc.as_str(),
        ];
        for raw in cases {
            let expected =
                serde_json::to_string_pretty(&serde_json::from_str::<Value>(raw).expect("valid"))
                    .expect("pretty");
            let arena = JsonArena::parse(raw).expect("arena parse");
            let mut actual = String::new();
            arena.emit_pretty(&mut actual);
            assert_eq!(actual, expected, "mismatch on {raw}");
        }
        let deep = format!("{}{}", "[".repeat(140), "]".repeat(140));
        for bad in [
            r#"{"a":01}"#,
            r#"{"a":"\uD800"}"#,
            "{\"a\":\"raw\nctrl\"}",
            r"{} trailing",
            deep.as_str(),
        ] {
            assert!(JsonArena::parse(bad).is_err(), "must reject {bad:?}");
        }
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let mut files = GeneratedFiles::new();
        super::generate(&root, &mut files).expect("generate real openapi");
        let committed = std::fs::read_to_string(root.join("apps/docs/openapi/openapi.vocs.json"))
            .expect("committed vocs json");
        assert_eq!(
            files.get("openapi/openapi.vocs.json").map(String::as_str),
            Some(committed.as_str()),
            "arena output must match committed openapi.vocs.json byte-for-byte"
        );
    }

    #[test]
    fn large_openapi_groups_index_preserves_order_dedup_and_collision_errors() {
        use std::fmt::Write as _;

        let mut spec = String::from(r#"{"openapi":"3.1.0","tags":["#);
        for t in 0..40usize {
            if t > 0 {
                spec.push(',');
            }
            let _ = write!(spec, r#"{{"name":"tag-{t:02}","description":"D{t}"}}"#);
        }
        spec.push_str(r#",{"name":"tag-05","description":"duplicate ignored"}],"paths":{"#);
        for p in 0..60usize {
            if p > 0 {
                spec.push(',');
            }
            let tag = if p < 40 {
                format!("tag-{p:02}")
            } else {
                format!("extra-{}", p - 40)
            };
            let _ = write!(
                spec,
                r#""/p{p:02}":{{"get":{{"operationId":"op_{p:02}","tags":["{tag}"]}}}}"#
            );
        }
        spec.push_str("}}");
        let arena = JsonArena::parse(&spec).expect("valid large spec");
        let groups = api_groups_arena(&arena).expect("valid groups");
        assert_eq!(groups.len(), 60);
        assert_eq!(groups.first().map(|g| g.name.as_ref()), Some("tag-00"));
        assert_eq!(
            groups.get(5).and_then(|g| g.description.as_deref()),
            Some("D5")
        );
        assert_eq!(groups.last().map(|g| g.name.as_ref()), Some("extra-19"));

        let dup_spec = spec.replace("op_59", "tag-00");
        let dup_arena = JsonArena::parse(&dup_spec).expect("valid json");
        let err = api_groups_arena(&dup_arena).unwrap_err();
        assert!(
            err.contains("tag-00") && err.contains("used twice"),
            "{err}"
        );
    }
}
