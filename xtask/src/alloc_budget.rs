//! Workspace allocation & clone-budget telemetry (`BL-112` / `ADR-024`).
//!
//! Scans non-test production source files across `crates/*/src/**/*.rs` and `bins/*/src/**/*.rs`
//! using a single-pass zero-allocation Rust lexical scanner (skipping `#[cfg(test)]`
//! modules/items/constructs, `#[test]` / `#[tokio::test]` functions, comments, string/raw-string
//! literals, and zero-cost `Arc::clone` / `Rc::clone` / `Bytes::clone` / `Utf8Bytes::clone` refcount bumps) for both
//! method-call AND fully-qualified UFCS/type-associated forms:
//! - `.clone()` / `Foo::clone(...)` / `Clone::clone(...)` / `<T as Clone>::clone(...)`
//! - `.cloned()` / `Iterator::cloned(...)`
//! - `.clone_from(...)` / `Clone::clone_from(...)`
//! - `.to_owned()` / `ToOwned::to_owned(...)`
//! - `.to_string()` / `ToString::to_string(...)`
//!
//! Prints deterministic per-crate & workspace totals and supports `--max-clones <N>`,
//! `--max-total <N>`, and `--fail-on-regression`.
//!
//! `--fail-on-regression` enforces the per-crate ceilings committed in `xtask/alloc-budget.toml`
//! (design DD-47): every scanned crate needs an entry, every entry needs a crate, and no crate may
//! exceed its `max_clones`. A PR that raises a ceiling states the delta and the reason in its
//! description. `--max-clones <N>` and `--max-total <N>` stay available as workspace-wide caps.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::fmt::{self, Write as _};
use std::fs::{self, File};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::thread;

use serde::Deserialize;

/// Workspace-relative path of the committed per-crate ceilings (DD-47).
const BUDGET_PATH: &str = "xtask/alloc-budget.toml";

/// The committed per-crate ceilings, keyed by crate directory name under `crates/` or `bins/`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Budget {
    crates: BTreeMap<String, CrateBudget>,
}

/// One crate's ceiling.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct CrateBudget {
    /// Most non-test clone-family calls (`clone`, `cloned`, `clone_from`) the crate may hold.
    max_clones: usize,
}

impl Budget {
    fn load(workspace_root: &Path) -> Result<Self, String> {
        let path = workspace_root.join(BUDGET_PATH);
        let raw =
            fs::read_to_string(&path).map_err(|e| format!("failed reading {BUDGET_PATH}: {e}"))?;
        Self::parse(&raw)
    }

    fn parse(raw: &str) -> Result<Self, String> {
        toml::from_str(raw).map_err(|e| format!("invalid {BUDGET_PATH}: {e}"))
    }

    fn ceiling(&self, crate_name: &str) -> Option<usize> {
        self.crates.get(crate_name).map(|budget| budget.max_clones)
    }

    /// Every way the counted crates break the committed ceilings: scanned crates by name, then
    /// entries that name no crate.
    fn violations(&self, per_crate: &BTreeMap<String, AllocCounts>) -> Vec<BudgetViolation> {
        let per_crate_violations =
            per_crate
                .iter()
                .filter_map(|(name, counts)| match self.ceiling(name) {
                    None => Some(BudgetViolation::Unbudgeted {
                        crate_name: name.clone(),
                        clones: counts.clone_family_total(),
                    }),
                    Some(ceiling) if counts.clone_family_total() > ceiling => {
                        Some(BudgetViolation::OverCeiling {
                            crate_name: name.clone(),
                            clones: counts.clone_family_total(),
                            ceiling,
                        })
                    }
                    Some(_) => None,
                });
        let stale = self
            .crates
            .keys()
            .filter(|name| !per_crate.contains_key(*name))
            .map(|name| BudgetViolation::Stale {
                crate_name: name.clone(),
            });
        per_crate_violations.chain(stale).collect()
    }
}

/// A crate that breaks the committed ceilings.
#[derive(Clone, Debug, PartialEq, Eq)]
enum BudgetViolation {
    /// A crate counts more clones than its ceiling.
    OverCeiling {
        crate_name: String,
        clones: usize,
        ceiling: usize,
    },
    /// A scanned crate (a new one, or one dropped from the file) has no entry.
    Unbudgeted { crate_name: String, clones: usize },
    /// An entry names a crate that no longer exists.
    Stale { crate_name: String },
}

impl fmt::Display for BudgetViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OverCeiling {
                crate_name,
                clones,
                ceiling,
            } => write!(
                f,
                "{crate_name}: {clones} non-test clone-family calls exceed its ceiling of {ceiling} \
                 (remove clones, or raise the ceiling in {BUDGET_PATH} and state the delta and \
                 reason in the PR description)"
            ),
            Self::Unbudgeted { crate_name, clones } => write!(
                f,
                "{crate_name}: no ceiling in {BUDGET_PATH} (it counts {clones}); every crate needs \
                 an entry"
            ),
            Self::Stale { crate_name } => write!(
                f,
                "{crate_name}: {BUDGET_PATH} has a ceiling for a crate that does not exist; remove \
                 the entry"
            ),
        }
    }
}

/// Per-crate non-test allocation & clone call counts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct AllocCounts {
    files: usize,
    clone: usize,
    cloned: usize,
    clone_from: usize,
    to_owned: usize,
    to_string: usize,
}

impl AllocCounts {
    const fn clone_family_total(self) -> usize {
        self.clone
            .saturating_add(self.cloned)
            .saturating_add(self.clone_from)
    }

    const fn all_total(self) -> usize {
        self.clone_family_total()
            .saturating_add(self.to_owned)
            .saturating_add(self.to_string)
    }

    const fn add_assign(&mut self, other: Self) {
        self.files = self.files.saturating_add(other.files);
        self.clone = self.clone.saturating_add(other.clone);
        self.cloned = self.cloned.saturating_add(other.cloned);
        self.clone_from = self.clone_from.saturating_add(other.clone_from);
        self.to_owned = self.to_owned.saturating_add(other.to_owned);
        self.to_string = self.to_string.saturating_add(other.to_string);
    }
}

/// Parsed CLI options for `xtask alloc-budget`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct AllocBudgetConfig {
    max_clones: Option<usize>,
    max_total: Option<usize>,
    fail_on_regression: bool,
}

impl AllocBudgetConfig {
    fn parse(args: &[String]) -> Result<Self, String> {
        let mut cfg = Self::default();
        let mut idx = 0usize;
        while idx < args.len() {
            let Some(arg) = args.get(idx) else {
                break;
            };
            match arg.as_str() {
                "--max-clones" => {
                    idx = idx.saturating_add(1);
                    let raw = args
                        .get(idx)
                        .ok_or_else(|| "missing value after `--max-clones`".to_owned())?;
                    let val = raw
                        .parse::<usize>()
                        .map_err(|_| format!("invalid integer for `--max-clones`: '{raw}'"))?;
                    cfg.max_clones = Some(val);
                }
                "--max-total" => {
                    idx = idx.saturating_add(1);
                    let raw = args
                        .get(idx)
                        .ok_or_else(|| "missing value after `--max-total`".to_owned())?;
                    let val = raw
                        .parse::<usize>()
                        .map_err(|_| format!("invalid integer for `--max-total`: '{raw}'"))?;
                    cfg.max_total = Some(val);
                }
                "--fail-on-regression" => {
                    cfg.fail_on_regression = true;
                }
                other => {
                    return Err(format!(
                        "unknown `alloc-budget` flag '{other}'; expected --max-clones <N>, --max-total <N>, or --fail-on-regression"
                    ));
                }
            }
            idx = idx.saturating_add(1);
        }
        Ok(cfg)
    }
}

/// Cap worker threads to bound memory footprint and scheduler overhead on high-core hosts.
const MAX_WORKERS: usize = 16;

/// Single-pass, zero-allocation Rust lexical scanner for non-test allocation & clone-family calls.
struct RustAllocScanner<'a> {
    bytes: &'a [u8],
    pos: usize,
    counts: AllocCounts,
    /// Most recent identifier token before `.` or `::` (for `Arc`/`Rc`/`Bytes` refcount exemption
    /// and ensuring qualified paths have a preceding segment).
    prev_ident: Option<&'a [u8]>,
    /// True when the immediately preceding token was `>` from a qualified self `<T as Trait>::`.
    prev_was_qself: bool,
}

impl<'a> RustAllocScanner<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            pos: 0,
            counts: AllocCounts {
                files: 1,
                clone: 0,
                cloned: 0,
                clone_from: 0,
                to_owned: 0,
                to_string: 0,
            },
            prev_ident: None,
            prev_was_qself: false,
        }
    }

    fn scan(mut self) -> AllocCounts {
        while let Some(&byte) = self.bytes.get(self.pos) {
            match byte {
                b' ' | b'\t' | b'\n' | b'\r' | 0x0c => {
                    self.pos = self.pos.saturating_add(1);
                }
                b'/' => self.handle_slash(),
                b'"' => {
                    self.pos = skip_quoted_string(self.bytes, self.pos);
                    self.clear_prev();
                }
                b'\'' => self.handle_single_quote(),
                b'#' => self.handle_hash(),
                b'.' => self.handle_dot(),
                b':' => self.handle_colon(),
                b'>' => {
                    self.pos = self.pos.saturating_add(1);
                    self.prev_ident = None;
                    self.prev_was_qself = true;
                }
                b if is_ident_start(b) => self.handle_ident_or_literal(),
                _ => {
                    self.pos = self.pos.saturating_add(1);
                    self.clear_prev();
                }
            }
        }
        self.counts
    }

    const fn clear_prev(&mut self) {
        self.prev_ident = None;
        self.prev_was_qself = false;
    }

    fn handle_slash(&mut self) {
        match self.bytes.get(self.pos.saturating_add(1)) {
            Some(b'/') => self.pos = skip_line_comment(self.bytes, self.pos),
            Some(b'*') => self.pos = skip_block_comment(self.bytes, self.pos),
            _ => {
                self.pos = self.pos.saturating_add(1);
                self.clear_prev();
            }
        }
    }

    fn handle_single_quote(&mut self) {
        if let Some(end) = try_skip_char_literal(self.bytes, self.pos) {
            self.pos = end;
        } else {
            // Lifetime or label: `'a`, `'static`, `'_`, or raw lifetime `'r#ident`.
            self.pos = self.pos.saturating_add(1);
            if self.bytes.get(self.pos) == Some(&b'r')
                && self.bytes.get(self.pos.saturating_add(1)) == Some(&b'#')
                && self
                    .bytes
                    .get(self.pos.saturating_add(2))
                    .is_some_and(|&b| is_ident_start(b))
            {
                self.pos = self.pos.saturating_add(2);
            }
            while self
                .bytes
                .get(self.pos)
                .is_some_and(|&b| is_ident_continue(b))
            {
                self.pos = self.pos.saturating_add(1);
            }
        }
        self.clear_prev();
    }

    fn handle_hash(&mut self) {
        let after_hash = self.pos.saturating_add(1);
        let next = skip_ws_and_comments(self.bytes, after_hash);
        if self.bytes.get(next) == Some(&b'!') {
            let after_bang = skip_ws_and_comments(self.bytes, next.saturating_add(1));
            if self.bytes.get(after_bang) == Some(&b'[') {
                // Inner attribute `#![...]`: skip balanced brackets.
                self.pos = skip_balanced_group(self.bytes, after_bang, b'[', b']');
                self.clear_prev();
                return;
            }
        } else if self.bytes.get(next) == Some(&b'[') {
            let attr_end = skip_balanced_group(self.bytes, next, b'[', b']');
            let inner_start = next.saturating_add(1);
            let inner_end = attr_end.saturating_sub(1).max(inner_start);
            let inner = self.bytes.get(inner_start..inner_end).unwrap_or_default();
            self.pos = attr_end;
            self.clear_prev();
            if is_test_attr(inner) {
                self.pos = skip_attributed_construct(self.bytes, self.pos);
            }
            return;
        }
        self.pos = after_hash;
        self.clear_prev();
    }

    fn handle_dot(&mut self) {
        // Range operators `..` and `..=` are not method calls.
        if self.bytes.get(self.pos.saturating_add(1)) == Some(&b'.') {
            self.pos = self.pos.saturating_add(2);
            if self.bytes.get(self.pos) == Some(&b'=') {
                self.pos = self.pos.saturating_add(1);
            }
            self.clear_prev();
            return;
        }
        let ident_start = skip_ws_and_comments(self.bytes, self.pos.saturating_add(1));
        if let Some((ident, after_ident)) = read_ident(self.bytes, ident_start) {
            if is_tracked_method(ident) && has_call_parens_after(self.bytes, after_ident) {
                record_method_bytes(&mut self.counts, ident);
            }
            self.pos = after_ident;
            self.prev_ident = Some(ident);
            self.prev_was_qself = false;
        } else {
            self.pos = self.pos.saturating_add(1);
            self.clear_prev();
        }
    }

    fn handle_colon(&mut self) {
        if self.bytes.get(self.pos.saturating_add(1)) != Some(&b':') {
            self.pos = self.pos.saturating_add(1);
            self.clear_prev();
            return;
        }
        let after_colons = skip_ws_and_comments(self.bytes, self.pos.saturating_add(2));
        // Turbofish segment `Ident::<T>::...`: preserve `prev_ident` (e.g. `Arc::<str>::clone`).
        if self.bytes.get(after_colons) == Some(&b'<') {
            if let Some(after_angle) = skip_angle_generics(self.bytes, after_colons) {
                self.pos = after_angle;
                return;
            }
            self.pos = after_colons.saturating_add(1);
            self.clear_prev();
            return;
        }
        if let Some((ident, after_ident)) = read_ident(self.bytes, after_colons) {
            let has_prefix = self.prev_ident.is_some() || self.prev_was_qself;
            if has_prefix
                && is_tracked_method(ident)
                && has_call_parens_after(self.bytes, after_ident)
            {
                let is_refcount_clone = ident == b"clone"
                    && !self.prev_was_qself
                    && self.prev_ident.is_some_and(is_zero_cost_refcount_bytes);
                if !is_refcount_clone {
                    record_method_bytes(&mut self.counts, ident);
                }
            }
            self.pos = after_ident;
            self.prev_ident = Some(ident);
            self.prev_was_qself = false;
        } else {
            self.pos = self.pos.saturating_add(2);
            self.clear_prev();
        }
    }

    fn handle_ident_or_literal(&mut self) {
        let Some(&first) = self.bytes.get(self.pos) else {
            return;
        };
        if let Some(end) = try_skip_prefixed_literal(self.bytes, self.pos, first) {
            self.pos = end;
            self.clear_prev();
            return;
        }
        if let Some((ident, after_ident)) = read_ident(self.bytes, self.pos) {
            self.pos = after_ident;
            self.prev_ident = Some(ident);
            self.prev_was_qself = false;
        } else {
            self.pos = self.pos.saturating_add(1);
            self.clear_prev();
        }
    }
}

const fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b >= 0x80
}

const fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80
}

const fn is_zero_cost_refcount_bytes(ident: &[u8]) -> bool {
    matches!(ident, b"Arc" | b"Rc" | b"Bytes" | b"Utf8Bytes")
}

const fn is_tracked_method(ident: &[u8]) -> bool {
    matches!(
        ident,
        b"clone" | b"cloned" | b"clone_from" | b"to_owned" | b"to_string"
    )
}

const fn record_method_bytes(counts: &mut AllocCounts, name: &[u8]) {
    match name {
        b"clone" => counts.clone = counts.clone.saturating_add(1),
        b"cloned" => counts.cloned = counts.cloned.saturating_add(1),
        b"clone_from" => counts.clone_from = counts.clone_from.saturating_add(1),
        b"to_owned" => counts.to_owned = counts.to_owned.saturating_add(1),
        b"to_string" => counts.to_string = counts.to_string.saturating_add(1),
        _ => {}
    }
}

/// Reads an identifier or raw identifier (`r#ident`) starting at `pos`.
fn read_ident(bytes: &[u8], pos: usize) -> Option<(&[u8], usize)> {
    let &first = bytes.get(pos)?;
    if !is_ident_start(first) {
        return None;
    }
    let start_scan = if first == b'r'
        && bytes.get(pos.saturating_add(1)) == Some(&b'#')
        && bytes
            .get(pos.saturating_add(2))
            .is_some_and(|&b| is_ident_start(b))
    {
        pos.saturating_add(3)
    } else {
        pos.saturating_add(1)
    };
    let tail = bytes.get(start_scan..).unwrap_or_default();
    let rel = tail
        .iter()
        .position(|&b| !is_ident_continue(b))
        .unwrap_or(tail.len());
    let end = start_scan.saturating_add(rel);
    Some((bytes.get(pos..end).unwrap_or_default(), end))
}

/// Attempts to skip a prefixed string/raw-string/byte-char literal (`r"..."`, `r#"..."#`,
/// `b"..."`, `b'...'`, `br#"..."#`, `c"..."`, `cr#"..."#`).
fn try_skip_prefixed_literal(bytes: &[u8], pos: usize, first: u8) -> Option<usize> {
    match first {
        b'r' => try_skip_raw_string(bytes, pos),
        b'b' => match bytes.get(pos.saturating_add(1)) {
            Some(b'"') => Some(skip_quoted_string(bytes, pos.saturating_add(1))),
            Some(b'\'') => try_skip_char_literal(bytes, pos.saturating_add(1)),
            Some(b'r') => try_skip_raw_string(bytes, pos.saturating_add(1)),
            _ => None,
        },
        b'c' => match bytes.get(pos.saturating_add(1)) {
            Some(b'"') => Some(skip_quoted_string(bytes, pos.saturating_add(1))),
            Some(b'r') => try_skip_raw_string(bytes, pos.saturating_add(1)),
            _ => None,
        },
        _ => None,
    }
}

fn skip_line_comment(bytes: &[u8], pos: usize) -> usize {
    let start = pos.saturating_add(2);
    bytes
        .get(start..)
        .and_then(|tail| tail.iter().position(|&b| b == b'\n'))
        .map_or(bytes.len(), |rel| {
            start.saturating_add(rel).saturating_add(1)
        })
}

fn skip_block_comment(bytes: &[u8], pos: usize) -> usize {
    let mut idx = pos.saturating_add(2);
    let mut depth = 1usize;
    while depth > 0 {
        match (bytes.get(idx), bytes.get(idx.saturating_add(1))) {
            (Some(b'/'), Some(b'*')) => {
                depth = depth.saturating_add(1);
                idx = idx.saturating_add(2);
            }
            (Some(b'*'), Some(b'/')) => {
                depth = depth.saturating_sub(1);
                idx = idx.saturating_add(2);
            }
            (Some(_), _) => idx = idx.saturating_add(1),
            (None, _) => break,
        }
    }
    idx
}

fn skip_ws_and_comments(bytes: &[u8], mut pos: usize) -> usize {
    while let Some(&b) = bytes.get(pos) {
        match b {
            b' ' | b'\t' | b'\n' | b'\r' | 0x0c => pos = pos.saturating_add(1),
            b'/' if bytes.get(pos.saturating_add(1)) == Some(&b'/') => {
                pos = skip_line_comment(bytes, pos);
            }
            b'/' if bytes.get(pos.saturating_add(1)) == Some(&b'*') => {
                pos = skip_block_comment(bytes, pos);
            }
            _ => break,
        }
    }
    pos
}

fn skip_quoted_string(bytes: &[u8], pos: usize) -> usize {
    let mut idx = pos.saturating_add(1);
    while let Some(tail) = bytes.get(idx..) {
        let Some(rel) = tail.iter().position(|&b| b == b'"' || b == b'\\') else {
            return bytes.len();
        };
        let hit = idx.saturating_add(rel);
        if bytes.get(hit) == Some(&b'\\') {
            idx = hit.saturating_add(2).min(bytes.len());
        } else {
            return hit.saturating_add(1);
        }
    }
    bytes.len()
}

/// Skips the body of a raw string starting right after its opening `"` with `hashes` closing `#`.
fn skip_raw_string_body(bytes: &[u8], mut idx: usize, hashes: usize) -> usize {
    while let Some(tail) = bytes.get(idx..) {
        let Some(rel) = tail.iter().position(|&b| b == b'"') else {
            return bytes.len();
        };
        idx = idx.saturating_add(rel).saturating_add(1);
        if hashes == 0 {
            return idx;
        }
        let mut matched = 0usize;
        while matched < hashes && bytes.get(idx.saturating_add(matched)) == Some(&b'#') {
            matched = matched.saturating_add(1);
        }
        if matched == hashes {
            return idx.saturating_add(hashes);
        }
    }
    bytes.len()
}

/// Attempts to skip a Rust raw string (`r"..."`, `r#"..."#`, ...) starting at the `r` byte.
fn try_skip_raw_string(bytes: &[u8], pos: usize) -> Option<usize> {
    if bytes.get(pos) != Some(&b'r') {
        return None;
    }
    let mut idx = pos.saturating_add(1);
    let mut hashes = 0usize;
    while bytes.get(idx) == Some(&b'#') {
        hashes = hashes.saturating_add(1);
        idx = idx.saturating_add(1);
    }
    if bytes.get(idx) != Some(&b'"') {
        return None;
    }
    Some(skip_raw_string_body(bytes, idx.saturating_add(1), hashes))
}

/// Returns `Some(hash_count)` if the `"` at `quote_pos` opens a raw string (`r#*"`, `br#*"`, or
/// `cr#*"`), allowing callers to scan directly to `"` without stopping on every `r`/`b`/`c`.
fn raw_string_hashes_before_quote(bytes: &[u8], quote_pos: usize) -> Option<usize> {
    let mut back = quote_pos;
    let mut hashes = 0usize;
    while let Some(prev) = back.checked_sub(1) {
        if bytes.get(prev) == Some(&b'#') {
            hashes = hashes.saturating_add(1);
            back = prev;
        } else {
            break;
        }
    }
    let r_pos = back.checked_sub(1)?;
    if bytes.get(r_pos) != Some(&b'r') {
        return None;
    }
    match r_pos.checked_sub(1).and_then(|p| bytes.get(p)) {
        None => Some(hashes),
        Some(&b) if !is_ident_continue(b) => Some(hashes),
        Some(b'b' | b'c') => {
            let before_prefix = r_pos
                .saturating_sub(1)
                .checked_sub(1)
                .and_then(|p| bytes.get(p));
            before_prefix
                .is_none_or(|&b| !is_ident_continue(b))
                .then_some(hashes)
        }
        Some(_) => None,
    }
}

/// Attempts to skip a char or byte literal starting at `'`. Returns `None` for lifetimes (`'a`).
fn try_skip_char_literal(bytes: &[u8], pos: usize) -> Option<usize> {
    let &next = bytes.get(pos.saturating_add(1))?;
    if next == b'\\' {
        // Escaped char literal: `'\''`, `'\\'`, `'\n'`, `'\x7f'`, `'\u{1F600}'`.
        let mut idx = pos.saturating_add(3);
        let limit = pos.saturating_add(20).min(bytes.len());
        while idx < limit {
            match bytes.get(idx) {
                Some(b'\'') => return Some(idx.saturating_add(1)),
                Some(b'\n' | b'\r') | None => return None,
                Some(_) => idx = idx.saturating_add(1),
            }
        }
        return None;
    }
    if matches!(next, b'\'' | b'\n' | b'\r') {
        return None;
    }
    let char_len = if next < 0x80 {
        1usize
    } else if (next & 0xE0) == 0xC0 {
        2usize
    } else if (next & 0xF0) == 0xE0 {
        3usize
    } else if (next & 0xF8) == 0xF0 {
        4usize
    } else {
        return None;
    };
    let close_pos = pos.saturating_add(1).saturating_add(char_len);
    (bytes.get(close_pos) == Some(&b'\'')).then_some(close_pos.saturating_add(1))
}

/// Skips a balanced `<...>` generic argument list starting at `<`.
fn skip_angle_generics(bytes: &[u8], pos: usize) -> Option<usize> {
    if bytes.get(pos) != Some(&b'<') {
        return None;
    }
    let mut idx = pos.saturating_add(1);
    let mut depth = 1usize;
    while depth > 0 {
        let &b = bytes.get(idx)?;
        match b {
            b'/' if bytes.get(idx.saturating_add(1)) == Some(&b'/') => {
                idx = skip_line_comment(bytes, idx);
            }
            b'/' if bytes.get(idx.saturating_add(1)) == Some(&b'*') => {
                idx = skip_block_comment(bytes, idx);
            }
            b'"' => idx = skip_quoted_string(bytes, idx),
            b'\'' => {
                idx = try_skip_char_literal(bytes, idx).unwrap_or_else(|| idx.saturating_add(1));
            }
            b'r' | b'b' | b'c' => {
                idx = try_skip_prefixed_literal(bytes, idx, b)
                    .unwrap_or_else(|| idx.saturating_add(1));
            }
            b'-' if bytes.get(idx.saturating_add(1)) == Some(&b'>') => {
                idx = idx.saturating_add(2);
            }
            b'(' => idx = skip_balanced_group(bytes, idx, b'(', b')'),
            b'[' => idx = skip_balanced_group(bytes, idx, b'[', b']'),
            b'{' => idx = skip_balanced_group(bytes, idx, b'{', b'}'),
            b'<' => {
                depth = depth.saturating_add(1);
                idx = idx.saturating_add(1);
            }
            b'>' => {
                depth = depth.saturating_sub(1);
                idx = idx.saturating_add(1);
            }
            b';' => return None,
            _ => idx = idx.saturating_add(1),
        }
    }
    Some(idx)
}

/// Returns `true` when `bytes[after_ident..]` starts a call: optional turbofish `::<...>` then `(`.
fn has_call_parens_after(bytes: &[u8], after_ident: usize) -> bool {
    let mut pos = skip_ws_and_comments(bytes, after_ident);
    if bytes.get(pos) == Some(&b':') && bytes.get(pos.saturating_add(1)) == Some(&b':') {
        let after_colons = skip_ws_and_comments(bytes, pos.saturating_add(2));
        if bytes.get(after_colons) == Some(&b'<') {
            let Some(after_angle) = skip_angle_generics(bytes, after_colons) else {
                return false;
            };
            pos = skip_ws_and_comments(bytes, after_angle);
        }
    }
    bytes.get(pos) == Some(&b'(')
}

/// Skips a balanced delimited group (`(...)`, `[...]`, or `{...}`) starting at `open` byte `pos`.
fn skip_balanced_group(bytes: &[u8], pos: usize, open: u8, close: u8) -> usize {
    if bytes.get(pos) != Some(&open) {
        return pos;
    }
    let mut idx = pos.saturating_add(1);
    let mut depth = 1usize;
    while depth > 0 {
        let Some(tail) = bytes.get(idx..) else {
            break;
        };
        let Some(rel) = tail
            .iter()
            .position(|&b| b == open || b == close || matches!(b, b'/' | b'"' | b'\''))
        else {
            return bytes.len();
        };
        idx = idx.saturating_add(rel);
        let Some(&b) = bytes.get(idx) else {
            break;
        };
        match b {
            b'/' if bytes.get(idx.saturating_add(1)) == Some(&b'/') => {
                idx = skip_line_comment(bytes, idx);
            }
            b'/' if bytes.get(idx.saturating_add(1)) == Some(&b'*') => {
                idx = skip_block_comment(bytes, idx);
            }
            b'/' => idx = idx.saturating_add(1),
            b'"' => {
                idx = raw_string_hashes_before_quote(bytes, idx).map_or_else(
                    || skip_quoted_string(bytes, idx),
                    |hashes| skip_raw_string_body(bytes, idx.saturating_add(1), hashes),
                );
            }
            b'\'' => {
                idx = try_skip_char_literal(bytes, idx).unwrap_or_else(|| idx.saturating_add(1));
            }
            byte if byte == open => {
                depth = depth.saturating_add(1);
                idx = idx.saturating_add(1);
            }
            byte if byte == close => {
                depth = depth.saturating_sub(1);
                idx = idx.saturating_add(1);
            }
            _ => idx = idx.saturating_add(1),
        }
    }
    idx
}

/// Returns `true` iff the inner bytes of an outer attribute `#[...]` mark a test-only construct:
/// `#[test]`, `#[*::test]` (e.g. `#[tokio::test]`, `#[tokio::test(...)]`), `#[cfg(test)]`,
/// `#[cfg(all(..., test, ...))]`, or `#[cfg(any(...))]` where every branch requires `test` —
/// while NOT treating `#[cfg(not(test))]`, `#[cfg(any(test, feature = "..."))]`, or `#[cfg_attr(...)]`
/// as test-only.
fn is_test_attr(inner: &[u8]) -> bool {
    let mut pos = skip_ws_and_comments(inner, 0);
    // Optional leading `::`
    if inner.get(pos) == Some(&b':') && inner.get(pos.saturating_add(1)) == Some(&b':') {
        pos = skip_ws_and_comments(inner, pos.saturating_add(2));
    }
    let Some((first_seg, mut after)) = read_ident(inner, pos) else {
        return false;
    };
    let mut seg_count = 1usize;
    let mut last_seg = first_seg;
    loop {
        let next = skip_ws_and_comments(inner, after);
        if inner.get(next) == Some(&b':') && inner.get(next.saturating_add(1)) == Some(&b':') {
            let seg_start = skip_ws_and_comments(inner, next.saturating_add(2));
            let Some((seg, seg_end)) = read_ident(inner, seg_start) else {
                return false;
            };
            last_seg = seg;
            seg_count = seg_count.saturating_add(1);
            after = seg_end;
        } else {
            after = next;
            break;
        }
    }
    if last_seg == b"test" {
        return matches!(inner.get(after), None | Some(b'('));
    }
    if seg_count == 1 && first_seg == b"cfg" && inner.get(after) == Some(&b'(') {
        let close = skip_balanced_group(inner, after, b'(', b')');
        let pred_start = after.saturating_add(1);
        let pred_end = close.saturating_sub(1).max(pred_start);
        return cfg_pred_requires_test(inner.get(pred_start..pred_end).unwrap_or_default(), 0);
    }
    false
}

/// Logical combinator inside `#[cfg(...)]`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum CfgCombinator {
    All,
    Any,
}

/// Evaluates whether a `cfg(...)` predicate guarantees `cfg(test)` holds.
fn cfg_pred_requires_test(pred: &[u8], depth: usize) -> bool {
    if depth >= 32 {
        return false;
    }
    let pos = skip_ws_and_comments(pred, 0);
    let Some((ident, after_ident)) = read_ident(pred, pos) else {
        return false;
    };
    let after = skip_ws_and_comments(pred, after_ident);
    if ident == b"test" {
        return pred.get(after).is_none();
    }
    let comb = match ident {
        b"all" => CfgCombinator::All,
        b"any" => CfgCombinator::Any,
        _ => return false,
    };
    if pred.get(after) == Some(&b'(') {
        let close = skip_balanced_group(pred, after, b'(', b')');
        let inner_start = after.saturating_add(1);
        let inner_end = close.saturating_sub(1).max(inner_start);
        let args = pred.get(inner_start..inner_end).unwrap_or_default();
        return eval_cfg_list(args, comb, depth.saturating_add(1));
    }
    false
}

/// Evaluates comma-separated `cfg` sub-predicates inside `all(...)` or `any(...)`.
fn eval_cfg_list(args: &[u8], comb: CfgCombinator, depth: usize) -> bool {
    let mut idx = 0usize;
    let mut item_start = 0usize;
    let mut paren_depth = 0usize;
    let mut saw_any_item = false;
    let mut all_branches_test = true;

    while let Some(&b) = args.get(idx) {
        match b {
            b'/' if args.get(idx.saturating_add(1)) == Some(&b'/') => {
                idx = skip_line_comment(args, idx);
            }
            b'/' if args.get(idx.saturating_add(1)) == Some(&b'*') => {
                idx = skip_block_comment(args, idx);
            }
            b'"' => idx = skip_quoted_string(args, idx),
            b'(' => {
                paren_depth = paren_depth.saturating_add(1);
                idx = idx.saturating_add(1);
            }
            b')' => {
                paren_depth = paren_depth.saturating_sub(1);
                idx = idx.saturating_add(1);
            }
            b',' if paren_depth == 0 => {
                let slice = args.get(item_start..idx).unwrap_or_default();
                let trimmed_start = skip_ws_and_comments(slice, 0);
                if trimmed_start < slice.len() {
                    saw_any_item = true;
                    let sub = cfg_pred_requires_test(slice, depth);
                    if comb == CfgCombinator::All && sub {
                        return true;
                    }
                    if comb == CfgCombinator::Any && !sub {
                        all_branches_test = false;
                    }
                }
                idx = idx.saturating_add(1);
                item_start = idx;
            }
            _ => idx = idx.saturating_add(1),
        }
    }
    let tail = args.get(item_start..).unwrap_or_default();
    if skip_ws_and_comments(tail, 0) < tail.len() {
        saw_any_item = true;
        let sub = cfg_pred_requires_test(tail, depth);
        if comb == CfgCombinator::All && sub {
            return true;
        }
        if comb == CfgCombinator::Any && !sub {
            all_branches_test = false;
        }
    }
    comb == CfgCombinator::Any && saw_any_item && all_branches_test
}

/// Skips the Rust item, field, variant, statement, match arm, or expression that follows a
/// test-only outer attribute.
fn skip_attributed_construct(bytes: &[u8], mut pos: usize) -> usize {
    // Consume any chained outer attributes (`#[allow(...)]`, `#[doc = "..."]`, etc.).
    loop {
        pos = skip_ws_and_comments(bytes, pos);
        if bytes.get(pos) == Some(&b'#') {
            let next = skip_ws_and_comments(bytes, pos.saturating_add(1));
            if bytes.get(next) == Some(&b'[') {
                pos = skip_balanced_group(bytes, next, b'[', b']');
                continue;
            }
        }
        break;
    }

    // Consume visibility and item qualifiers (`pub(...)`, `default`, `unsafe`, `async`, `const`, `extern "..."`).
    let mut saw_const = false;
    let mut saw_extern = false;
    loop {
        pos = skip_ws_and_comments(bytes, pos);
        let Some((kw, after_kw)) = read_ident(bytes, pos) else {
            break;
        };
        match kw {
            b"pub" => {
                let next = skip_ws_and_comments(bytes, after_kw);
                pos = if bytes.get(next) == Some(&b'(') {
                    skip_balanced_group(bytes, next, b'(', b')')
                } else {
                    after_kw
                };
            }
            b"default" | b"unsafe" | b"async" => pos = after_kw,
            b"const" => {
                saw_const = true;
                pos = after_kw;
            }
            b"extern" => {
                saw_extern = true;
                let next = skip_ws_and_comments(bytes, after_kw);
                pos = if bytes.get(next) == Some(&b'"') {
                    skip_quoted_string(bytes, next)
                } else {
                    after_kw
                };
            }
            _ => break,
        }
    }

    pos = skip_ws_and_comments(bytes, pos);
    if bytes.get(pos) == Some(&b'{') {
        return skip_balanced_group(bytes, pos, b'{', b'}');
    }

    if let Some((kw, after_kw)) = read_ident(bytes, pos) {
        match kw {
            b"fn" | b"mod" | b"struct" | b"enum" | b"union" | b"trait" | b"impl" | b"match"
            | b"while" | b"for" | b"loop" => {
                return skip_until_block_or_semi(bytes, after_kw);
            }
            b"static" | b"type" | b"use" | b"let" => {
                return skip_until_semi(bytes, after_kw);
            }
            b"crate" if saw_extern => {
                return skip_until_semi(bytes, after_kw);
            }
            b"if" => return skip_if_chain(bytes, after_kw),
            b"macro_rules" => {
                let bang = skip_ws_and_comments(bytes, after_kw);
                if bytes.get(bang) == Some(&b'!') {
                    return skip_macro_item(bytes, bang.saturating_add(1));
                }
            }
            _ => {}
        }
    }
    if saw_const {
        return skip_until_semi(bytes, pos);
    }
    skip_field_arm_or_stmt(bytes, pos)
}

/// Skips an item/control-flow header and its body `{ ... }` or terminating `;`.
fn skip_until_block_or_semi(bytes: &[u8], mut pos: usize) -> usize {
    while let Some(&b) = bytes.get(pos) {
        match b {
            b'/' if bytes.get(pos.saturating_add(1)) == Some(&b'/') => {
                pos = skip_line_comment(bytes, pos);
            }
            b'/' if bytes.get(pos.saturating_add(1)) == Some(&b'*') => {
                pos = skip_block_comment(bytes, pos);
            }
            b'"' => pos = skip_quoted_string(bytes, pos),
            b'\'' => {
                pos = try_skip_char_literal(bytes, pos).unwrap_or_else(|| pos.saturating_add(1));
            }
            b'r' | b'b' | b'c'
                if !pos
                    .checked_sub(1)
                    .and_then(|p| bytes.get(p))
                    .is_some_and(|&prev| is_ident_continue(prev)) =>
            {
                pos = try_skip_prefixed_literal(bytes, pos, b)
                    .unwrap_or_else(|| pos.saturating_add(1));
            }
            b'(' => pos = skip_balanced_group(bytes, pos, b'(', b')'),
            b'[' => pos = skip_balanced_group(bytes, pos, b'[', b']'),
            b'{' => return skip_balanced_group(bytes, pos, b'{', b'}'),
            b';' => return pos.saturating_add(1),
            _ => pos = pos.saturating_add(1),
        }
    }
    pos
}

/// Skips a semicolon-terminated item (`const`, `static`, `type`, `use`, `let`, `extern crate`),
/// treating `{ ... }`, `(...)`, and `[...]` as balanced inner groups.
fn skip_until_semi(bytes: &[u8], mut pos: usize) -> usize {
    while let Some(&b) = bytes.get(pos) {
        match b {
            b'/' if bytes.get(pos.saturating_add(1)) == Some(&b'/') => {
                pos = skip_line_comment(bytes, pos);
            }
            b'/' if bytes.get(pos.saturating_add(1)) == Some(&b'*') => {
                pos = skip_block_comment(bytes, pos);
            }
            b'"' => pos = skip_quoted_string(bytes, pos),
            b'\'' => {
                pos = try_skip_char_literal(bytes, pos).unwrap_or_else(|| pos.saturating_add(1));
            }
            b'r' | b'b' | b'c'
                if !pos
                    .checked_sub(1)
                    .and_then(|p| bytes.get(p))
                    .is_some_and(|&prev| is_ident_continue(prev)) =>
            {
                pos = try_skip_prefixed_literal(bytes, pos, b)
                    .unwrap_or_else(|| pos.saturating_add(1));
            }
            b'(' => pos = skip_balanced_group(bytes, pos, b'(', b')'),
            b'[' => pos = skip_balanced_group(bytes, pos, b'[', b']'),
            b'{' => pos = skip_balanced_group(bytes, pos, b'{', b'}'),
            b';' => return pos.saturating_add(1),
            _ => pos = pos.saturating_add(1),
        }
    }
    pos
}

/// Skips an `if ... { ... } [else if ... { ... }]* [else { ... }]` expression/statement.
fn skip_if_chain(bytes: &[u8], mut pos: usize) -> usize {
    pos = skip_until_block_or_semi(bytes, pos);
    loop {
        let next = skip_ws_and_comments(bytes, pos);
        let Some((b"else", after_else)) = read_ident(bytes, next) else {
            return pos;
        };
        let after = skip_ws_and_comments(bytes, after_else);
        if let Some((b"if", after_if)) = read_ident(bytes, after) {
            pos = skip_until_block_or_semi(bytes, after_if);
        } else if bytes.get(after) == Some(&b'{') {
            return skip_balanced_group(bytes, after, b'{', b'}');
        } else {
            return pos;
        }
    }
}

/// Skips `macro_rules! name { ... }` or `macro_rules! name (...);`.
fn skip_macro_item(bytes: &[u8], pos: usize) -> usize {
    let mut idx = skip_ws_and_comments(bytes, pos);
    if let Some((_, after_name)) = read_ident(bytes, idx) {
        idx = skip_ws_and_comments(bytes, after_name);
    }
    match bytes.get(idx) {
        Some(b'{') => skip_balanced_group(bytes, idx, b'{', b'}'),
        Some(b'(') => {
            let end = skip_ws_and_comments(bytes, skip_balanced_group(bytes, idx, b'(', b')'));
            if bytes.get(end) == Some(&b';') {
                end.saturating_add(1)
            } else {
                end
            }
        }
        Some(b'[') => {
            let end = skip_ws_and_comments(bytes, skip_balanced_group(bytes, idx, b'[', b']'));
            if bytes.get(end) == Some(&b';') {
                end.saturating_add(1)
            } else {
                end
            }
        }
        _ => skip_until_semi(bytes, idx),
    }
}

/// Skips a struct field, struct literal field, enum variant, match arm, macro invocation, or
/// expression statement following a test-only outer attribute.
fn skip_field_arm_or_stmt(bytes: &[u8], mut pos: usize) -> usize {
    while let Some(&b) = bytes.get(pos) {
        match b {
            b'/' if bytes.get(pos.saturating_add(1)) == Some(&b'/') => {
                pos = skip_line_comment(bytes, pos);
            }
            b'/' if bytes.get(pos.saturating_add(1)) == Some(&b'*') => {
                pos = skip_block_comment(bytes, pos);
            }
            b'"' => pos = skip_quoted_string(bytes, pos),
            b'\'' => {
                pos = try_skip_char_literal(bytes, pos).unwrap_or_else(|| pos.saturating_add(1));
            }
            b'r' | b'b' | b'c'
                if !pos
                    .checked_sub(1)
                    .and_then(|p| bytes.get(p))
                    .is_some_and(|&prev| is_ident_continue(prev)) =>
            {
                pos = try_skip_prefixed_literal(bytes, pos, b)
                    .unwrap_or_else(|| pos.saturating_add(1));
            }
            b'=' if bytes.get(pos.saturating_add(1)) == Some(&b'>') => {
                // Match arm `Pat => { ... }` ends at the block (optional `,`).
                let after = skip_ws_and_comments(bytes, pos.saturating_add(2));
                if bytes.get(after) == Some(&b'{') {
                    let block_end = skip_balanced_group(bytes, after, b'{', b'}');
                    let next = skip_ws_and_comments(bytes, block_end);
                    if bytes.get(next) == Some(&b',') {
                        return next.saturating_add(1);
                    }
                    if !matches!(bytes.get(next), Some(b'.' | b'?')) {
                        return block_end;
                    }
                    pos = block_end;
                } else {
                    pos = pos.saturating_add(2);
                }
            }
            b'!' if bytes.get(pos.saturating_add(1)) != Some(&b'=') => {
                let after = skip_ws_and_comments(bytes, pos.saturating_add(1));
                if bytes.get(after) == Some(&b'{') {
                    return skip_balanced_group(bytes, after, b'{', b'}');
                }
                pos = pos.saturating_add(1);
            }
            b'(' => pos = skip_balanced_group(bytes, pos, b'(', b')'),
            b'[' => pos = skip_balanced_group(bytes, pos, b'[', b']'),
            b'{' => pos = skip_balanced_group(bytes, pos, b'{', b'}'),
            b';' | b',' => return pos.saturating_add(1),
            // Unmatched closing delimiter belongs to the enclosing struct/enum/match/call.
            b'}' | b')' | b']' => return pos,
            _ => pos = pos.saturating_add(1),
        }
    }
    pos
}

fn scan_bytes(src: &[u8]) -> AllocCounts {
    RustAllocScanner::new(src).scan()
}

#[cfg(test)]
fn scan_source(_file: &Path, src: &str) -> AllocCounts {
    scan_bytes(src.as_bytes())
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "binary-crate private module cannot use pub without triggering unreachable_pub"
)]
pub(crate) fn run(workspace_root: &Path, args: &[String]) -> Result<String, String> {
    let cfg = AllocBudgetConfig::parse(args)?;
    let per_crate = count_workspace(workspace_root)?;
    let budget = if cfg.fail_on_regression {
        Some(Budget::load(workspace_root)?)
    } else {
        None
    };
    let (total, mut report) = format_report(&per_crate, budget.as_ref());

    if let Some(budget) = &budget {
        let violations = budget.violations(&per_crate);
        if !violations.is_empty() {
            let lines: Vec<String> = violations.iter().map(ToString::to_string).collect();
            return Err(format!(
                "{report}\nalloc-budget regression against {BUDGET_PATH}:\n  - {}",
                lines.join("\n  - ")
            ));
        }
    }

    if let Some(limit) = cfg.max_clones
        && total.clone_family_total() > limit
    {
        return Err(format!(
            "{report}\nalloc-budget regression: non-test clone-family count {} exceeds budget {limit}",
            total.clone_family_total()
        ));
    }

    if let Some(limit) = cfg.max_total
        && total.all_total() > limit
    {
        return Err(format!(
            "{report}\nalloc-budget regression: non-test total alloc-method count {} exceeds budget {limit}",
            total.all_total()
        ));
    }

    let _ = write!(
        report,
        "alloc-budget PASS: scanned {} non-test source files across {} crates (clones={}, total={}){}",
        total.files,
        per_crate.len(),
        total.clone_family_total(),
        total.all_total(),
        if budget.is_some() {
            format!("; every crate within its {BUDGET_PATH} ceiling")
        } else {
            String::new()
        }
    );
    Ok(report)
}

/// One source file scheduled for parallel scanning.
struct SourceJob {
    crate_idx: usize,
    order_idx: usize,
    size: u64,
    path: PathBuf,
}

/// Non-test allocation counts of every crate under `crates/` and `bins/` that has a `src/`.
fn count_workspace(workspace_root: &Path) -> Result<BTreeMap<String, AllocCounts>, String> {
    let mut crate_dirs: BTreeMap<String, PathBuf> = BTreeMap::new();
    for top_dir_name in ["crates", "bins"] {
        let top_dir = workspace_root.join(top_dir_name);
        if !top_dir.exists() {
            continue;
        }
        let entries = fs::read_dir(&top_dir)
            .map_err(|e| format!("failed reading {}: {e}", top_dir.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("dir entry error: {e}"))?;
            let crate_dir = entry.path();
            if !crate_dir.is_dir() {
                continue;
            }
            let src_dir = crate_dir.join("src");
            if !src_dir.exists() {
                continue;
            }
            let crate_name = entry.file_name().to_string_lossy().into_owned();
            match crate_dirs.entry(crate_name) {
                Entry::Occupied(taken) => {
                    return Err(format!(
                        "crate directory name `{}` appears under both crates/ and bins/",
                        taken.key()
                    ));
                }
                Entry::Vacant(slot) => {
                    slot.insert(src_dir);
                }
            }
        }
    }

    let crate_names: Vec<String> = crate_dirs.keys().cloned().collect();
    let mut jobs: Vec<SourceJob> = Vec::new();
    for (crate_idx, src_dir) in crate_dirs.values().enumerate() {
        let mut rs_files = Vec::new();
        collect_rs_files(src_dir, &mut rs_files)?;
        rs_files.sort_by(|a, b| a.0.cmp(&b.0));
        for (path, size) in rs_files {
            let order_idx = jobs.len();
            jobs.push(SourceJob {
                crate_idx,
                order_idx,
                size,
                path,
            });
        }
    }

    let crate_totals = scan_jobs_parallel(crate_names.len(), jobs)?;
    let mut per_crate = BTreeMap::new();
    for (name, counts) in crate_names.into_iter().zip(crate_totals) {
        per_crate.insert(name, counts);
    }
    Ok(per_crate)
}

/// Scans `jobs` across a bounded `std::thread::scope` pool (LPT-balanced by file size) with a
/// reusable per-worker read buffer, returning deterministic per-crate totals.
fn scan_jobs_parallel(
    crate_count: usize,
    mut jobs: Vec<SourceJob>,
) -> Result<Vec<AllocCounts>, String> {
    if jobs.is_empty() {
        return Ok(vec![AllocCounts::default(); crate_count]);
    }
    let workers = thread::available_parallelism()
        .map_or(1, usize::from)
        .min(MAX_WORKERS)
        .min(jobs.len());

    if workers <= 1 {
        let mut totals = vec![AllocCounts::default(); crate_count];
        let mut buf = String::with_capacity(64 * 1024);
        for job in &jobs {
            read_file_into(&job.path, job.size, &mut buf)?;
            let counts = scan_bytes(buf.as_bytes());
            if let Some(slot) = totals.get_mut(job.crate_idx) {
                slot.add_assign(counts);
            }
        }
        return Ok(totals);
    }

    // Longest-Processing-Time (LPT) assignment keeps straggler large files balanced.
    jobs.sort_by(|a, b| {
        b.size
            .cmp(&a.size)
            .then_with(|| a.order_idx.cmp(&b.order_idx))
    });
    let mut buckets: Vec<Vec<SourceJob>> = (0..workers).map(|_| Vec::new()).collect();
    let mut loads = vec![0u64; workers];
    for job in jobs {
        let target = loads
            .iter()
            .enumerate()
            .min_by_key(|&(_, &load)| load)
            .map_or(0, |(idx, _)| idx);
        if let Some(load) = loads.get_mut(target) {
            *load = load.saturating_add(job.size.max(1));
        }
        if let Some(bucket) = buckets.get_mut(target) {
            bucket.push(job);
        }
    }

    let worker_results: Vec<Result<Vec<AllocCounts>, (usize, String)>> = thread::scope(|scope| {
        let mut handles = Vec::with_capacity(buckets.len());
        for bucket in buckets {
            handles.push(scope.spawn(move || {
                let mut local = vec![AllocCounts::default(); crate_count];
                let mut buf = String::with_capacity(64 * 1024);
                for job in &bucket {
                    if let Err(err) = read_file_into(&job.path, job.size, &mut buf) {
                        return Err((job.order_idx, err));
                    }
                    let counts = scan_bytes(buf.as_bytes());
                    if let Some(slot) = local.get_mut(job.crate_idx) {
                        slot.add_assign(counts);
                    }
                }
                Ok(local)
            }));
        }
        let mut results = Vec::with_capacity(handles.len());
        for handle in handles {
            results.push(handle.join().unwrap_or_else(|_| {
                Err((usize::MAX, String::from("alloc-budget worker panicked")))
            }));
        }
        results
    });

    let mut first_error: Option<(usize, String)> = None;
    let mut totals = vec![AllocCounts::default(); crate_count];
    for result in worker_results {
        match result {
            Ok(local) => {
                for (dst, src) in totals.iter_mut().zip(local) {
                    dst.add_assign(src);
                }
            }
            Err(err) => {
                if first_error.as_ref().is_none_or(|cur| err.0 < cur.0) {
                    first_error = Some(err);
                }
            }
        }
    }
    if let Some((_, err)) = first_error {
        return Err(err);
    }
    Ok(totals)
}

fn read_file_into(path: &Path, size_hint: u64, buf: &mut String) -> Result<(), String> {
    buf.clear();
    let reserve = usize::try_from(size_hint).unwrap_or(0);
    if buf.capacity() < reserve {
        buf.reserve(reserve.saturating_sub(buf.len()));
    }
    let mut file =
        File::open(path).map_err(|e| format!("failed reading {}: {e}", path.display()))?;
    file.read_to_string(buf)
        .map_err(|e| format!("failed reading {}: {e}", path.display()))?;
    Ok(())
}

fn format_report(
    per_crate: &BTreeMap<String, AllocCounts>,
    budget: Option<&Budget>,
) -> (AllocCounts, String) {
    let mut total = AllocCounts::default();
    let mut report = String::new();
    let _ = writeln!(
        report,
        "{:<22} {:>5} {:>6} {:>6} {:>10} {:>8} {:>9} {:>9} {:>8} {:>8}",
        "crate",
        "files",
        "clone",
        "cloned",
        "clone_from",
        "to_owned",
        "to_string",
        "clones",
        "total",
        "ceiling"
    );
    let _ = writeln!(report, "{}", "-".repeat(101));

    for (name, counts) in per_crate {
        total.add_assign(*counts);
        let ceiling = budget
            .and_then(|b| b.ceiling(name))
            .map_or_else(|| String::from("-"), |c| c.to_string());
        let _ = writeln!(
            report,
            "{name:<22} {:>5} {:>6} {:>6} {:>10} {:>8} {:>9} {:>9} {:>8} {ceiling:>8}",
            counts.files,
            counts.clone,
            counts.cloned,
            counts.clone_from,
            counts.to_owned,
            counts.to_string,
            counts.clone_family_total(),
            counts.all_total()
        );
    }

    let total_ceiling = budget.map_or_else(
        || String::from("-"),
        |b| {
            b.crates
                .values()
                .fold(0usize, |sum, c| sum.saturating_add(c.max_clones))
                .to_string()
        },
    );
    let _ = writeln!(report, "{}", "-".repeat(101));
    let _ = writeln!(
        report,
        "{:<22} {:>5} {:>6} {:>6} {:>10} {:>8} {:>9} {:>9} {:>8} {total_ceiling:>8}",
        "TOTAL",
        total.files,
        total.clone,
        total.cloned,
        total.clone_from,
        total.to_owned,
        total.to_string,
        total.clone_family_total(),
        total.all_total()
    );
    (total, report)
}

fn collect_rs_files(dir: &Path, out: &mut Vec<(PathBuf, u64)>) -> Result<(), String> {
    let entries =
        fs::read_dir(dir).map_err(|e| format!("failed reading {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("dir entry error: {e}"))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("metadata error at {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "symlink forbidden in source tree: {}",
                path.display()
            ));
        }
        if meta.is_dir() {
            collect_rs_files(&path, out)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push((path, meta.len()));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};

    use super::{AllocBudgetConfig, AllocCounts, Budget, BudgetViolation, scan_source};
    use crate::scratch::Scratch;

    #[test]
    fn counts_production_alloc_methods_and_skips_cfg_test_and_arc_clone() {
        let src = r#"
            use std::sync::Arc;

            pub fn prod(s: &str, v: &[String], a: &Arc<str>) -> String {
                // comments mentioning .clone() and .to_string() must be ignored
                let _arc = Arc::clone(a);
                let mut x = s.to_owned();
                x.clone_from(&v[0]);
                let _iter: Vec<String> = v.iter().cloned().collect();
                let _lit = ".clone().to_owned()";
                format!("{}{}", x.clone(), 42u32.to_string())
            }

            #[cfg(test)]
            mod tests {
                #[test]
                fn test_clones_excluded() {
                    let s = "hi".to_owned().clone().to_string();
                    let _ = s.clone();
                }
            }
        "#;
        let counts = scan_source(Path::new("sample.rs"), src);
        assert_eq!(
            counts,
            AllocCounts {
                files: 1,
                clone: 1,
                cloned: 1,
                clone_from: 1,
                to_owned: 1,
                to_string: 1,
            }
        );
        assert_eq!(counts.clone_family_total(), 3);
        assert_eq!(counts.all_total(), 5);
    }

    #[test]
    fn counts_fully_qualified_clone_and_conversion_calls_in_ast_and_macros() {
        let src = r"
            use std::rc::Rc;
            use std::sync::Arc;

            struct RiskMandate;
            impl Clone for RiskMandate {
                fn clone(&self) -> Self { Self }
            }

            pub fn qualified_calls(
                m: &RiskMandate,
                s: &str,
                n: u64,
                a: &Arc<str>,
                r: &Rc<str>,
                b: &bytes::Bytes,
                v: &[String],
            ) -> Vec<String> {
                // Zero-cost O(1) refcount bumps remain exempt in both AST & macros.
                let _a = Arc::clone(a);
                let _a2 = std::sync::Arc::clone(a);
                let _r = Rc::clone(r);
                let _b = Bytes::clone(b);
                let _b2 = bytes::Bytes::clone(b);
                let _u = axum::extract::ws::Utf8Bytes::clone(u);
                let _mb = vec![Arc::clone(a), bytes::Bytes::clone(b)];

                // Qualified value/trait clones & conversions MUST be counted in AST:
                let _m1 = RiskMandate::clone(m);
                let _m2 = Clone::clone(m);
                let _m3 = <RiskMandate as Clone>::clone(m);
                let mut dst = String::new();
                Clone::clone_from(&mut dst, &v[0]);
                let _owned = ToOwned::to_owned(s);
                let _num = ToString::to_string(&n);
                let _iter = std::iter::Iterator::cloned(v.iter());

                // Qualified calls inside macro bodies MUST also be counted:
                vec![
                    RiskMandate::clone(m),
                    Clone::clone(m),
                    ToOwned::to_owned(s),
                    ToString::to_string(&n),
                ];
                Vec::new()
            }
        ";
        let counts = scan_source(Path::new("qualified.rs"), src);
        assert_eq!(
            counts,
            AllocCounts {
                files: 1,
                clone: 5,      // 3 AST + 2 macro (Arc/Rc/Bytes excluded)
                cloned: 1,     // Iterator::cloned
                clone_from: 1, // Clone::clone_from
                to_owned: 2,   // 1 AST + 1 macro
                to_string: 2,  // 1 AST + 1 macro
            }
        );
        assert_eq!(counts.clone_family_total(), 7);
        assert_eq!(counts.all_total(), 11);
    }

    #[test]
    fn parses_cli_flags_and_rejects_unknown_flags() {
        let ok = AllocBudgetConfig::parse(&[
            "--max-clones".to_owned(),
            "250".to_owned(),
            "--fail-on-regression".to_owned(),
        ])
        .unwrap();
        assert_eq!(ok.max_clones, Some(250));
        assert!(ok.fail_on_regression);

        let bad = AllocBudgetConfig::parse(&["--bogus".to_owned()]);
        assert!(bad.is_err());
    }

    #[test]
    fn enforces_max_clones_and_fail_on_regression_against_workspace() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("workspace root")
            .to_path_buf();
        let ok = super::run(&root, &["--max-clones".to_owned(), "10000".to_owned()]);
        assert!(ok.is_ok(), "high ceiling should pass: {ok:?}");
        let fail = super::run(&root, &["--max-clones".to_owned(), "1".to_owned()]);
        assert!(
            fail.is_err(),
            "strict ceiling of 1 should fail on regression"
        );
    }

    fn counts(clone: usize, cloned: usize) -> AllocCounts {
        AllocCounts {
            files: 1,
            clone,
            cloned,
            ..AllocCounts::default()
        }
    }

    fn workspace(crates: &[(&str, AllocCounts)]) -> BTreeMap<String, AllocCounts> {
        crates
            .iter()
            .map(|(name, c)| (String::from(*name), *c))
            .collect()
    }

    fn budget(toml: &str) -> Budget {
        Budget::parse(toml).expect("budget fixture")
    }

    #[test]
    fn alloc_budget_crate_over_its_ceiling_fails() {
        let budget = budget("[crates]\nhpm-a = { max_clones = 3 }\nhpm-b = { max_clones = 5 }\n");
        let at_ceiling = workspace(&[("hpm-a", counts(2, 1)), ("hpm-b", counts(5, 0))]);
        assert_eq!(budget.violations(&at_ceiling), []);

        let over = workspace(&[("hpm-a", counts(3, 1)), ("hpm-b", counts(5, 0))]);
        assert_eq!(
            budget.violations(&over),
            [BudgetViolation::OverCeiling {
                crate_name: String::from("hpm-a"),
                clones: 4,
                ceiling: 3,
            }]
        );
        assert!(
            budget
                .violations(&over)
                .first()
                .map_or_else(String::new, ToString::to_string)
                .contains("state the delta and reason in the PR description"),
        );
    }

    #[test]
    fn alloc_budget_crate_missing_from_the_file_fails() {
        let budget = budget("[crates]\nhpm-a = { max_clones = 9 }\n");
        let found = budget.violations(&workspace(&[
            ("hpm-a", counts(1, 0)),
            ("hpm-b", counts(0, 0)),
        ]));
        assert_eq!(
            found,
            [BudgetViolation::Unbudgeted {
                crate_name: String::from("hpm-b"),
                clones: 0,
            }],
            "even a crate with zero clones needs an entry"
        );
    }

    #[test]
    fn alloc_budget_entry_without_a_crate_fails() {
        let budget =
            budget("[crates]\nhpm-a = { max_clones = 9 }\nhpm-gone = { max_clones = 1 }\n");
        assert_eq!(
            budget.violations(&workspace(&[("hpm-a", counts(1, 0))])),
            [BudgetViolation::Stale {
                crate_name: String::from("hpm-gone"),
            }]
        );
    }

    #[test]
    fn alloc_budget_file_rejects_unknown_keys_and_missing_ceilings() {
        assert!(Budget::parse("[crates]\nhpm-a = { max_clone = 1 }\n").is_err());
        assert!(Budget::parse("[crates]\nhpm-a = { max_clones = 1, extra = 2 }\n").is_err());
        assert!(Budget::parse("[crates]\nhpm-a = { max_clones = -1 }\n").is_err());
        assert!(Budget::parse("max_clones = 350\n").is_err());
    }

    #[test]
    fn alloc_budget_new_crate_needs_an_entry() {
        let scratch = Scratch::new("alloc-budget-new-crate");
        scratch.write(
            "crates/hpm-old/src/lib.rs",
            "pub fn f(s: &String) -> String { s.clone() }\n",
        );
        scratch.write("bins/hpm-tool/src/main.rs", "fn main() {}\n");
        scratch.write(
            super::BUDGET_PATH,
            "[crates]\nhpm-old = { max_clones = 1 }\nhpm-tool = { max_clones = 0 }\n",
        );
        let flags = ["--fail-on-regression".to_owned()];
        let ok = super::run(scratch.root(), &flags);
        assert!(ok.is_ok(), "{ok:?}");

        scratch.write("crates/hpm-new/src/lib.rs", "pub fn g() {}\n");
        let err = super::run(scratch.root(), &flags).expect_err("a new crate needs an entry");
        assert!(
            err.contains("hpm-new: no ceiling in xtask/alloc-budget.toml"),
            "{err}"
        );

        scratch.write(
            "crates/hpm-old/src/lib.rs",
            "pub fn f(s: &String) -> String { s.clone().clone() }\n",
        );
        scratch.write(
            super::BUDGET_PATH,
            "[crates]\nhpm-new = { max_clones = 0 }\nhpm-old = { max_clones = 1 }\nhpm-tool = { max_clones = 0 }\n",
        );
        let err = super::run(scratch.root(), &flags).expect_err("over the ceiling");
        assert!(
            err.contains("hpm-old: 2 non-test clone-family calls exceed its ceiling of 1"),
            "{err}"
        );
    }

    #[test]
    fn alloc_budget_committed_ceilings_hold_on_workspace() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("workspace root")
            .to_path_buf();
        let report = super::run(&root, &["--fail-on-regression".to_owned()]);
        assert!(report.is_ok(), "{report:?}");
        let report = report.unwrap_or_default();
        assert!(
            report.contains("every crate within its xtask/alloc-budget.toml ceiling"),
            "{report}"
        );
    }

    #[test]
    fn scanner_handles_tricky_rust_syntax_and_matches_syn_parity() {
        // Exercises lifetimes, char/byte literals, raw/byte/c-strings, nested block comments,
        // turbofish, Arc/Rc/Bytes refcount exemptions vs UFCS qself, cfg predicates, and
        // non-mod #[cfg(test)] items (const/use/field/match-arm/if-else/tokio::test).
        let src = r###"
            use std::sync::Arc;
            use std::rc::Rc;

            #[cfg(test)]
            use std::collections::{HashMap, HashSet};

            #[cfg(test)]
            const TEST_ONLY_MAP: &[u8] = {
                let _ignored = "x".to_owned();
                b"ok"
            };

            #[cfg_attr(test, derive(Clone))]
            pub struct Holder<'a, 'b> {
                pub name: &'a str,
                pub tag: &'b str,
                #[cfg(test)]
                pub test_hook: Option<String>,
            }

            /* outer comment with .clone()
               /* nested comment with .to_owned() and #[cfg(test)] */
               still inside outer comment: Foo::clone(x) and .to_string()
            */
            pub fn tricky<'a, 'b>(
                h: &Holder<'a, 'b>,
                a: &Arc<str>,
                r: &Rc<str>,
                b: &bytes::Bytes,
                items: &[String],
            ) -> Vec<String> {
                let _chars = ('\'', '\\', '"', '}', '🦀', b'a', b'\'', b'"', b'}');
                let _strings = (
                    ".clone().to_owned().to_string()",
                    b".clone() Foo::clone(x)",
                    c".cloned()",
                    r#"raw string with .clone() and /* #[cfg(test)] }"#,
                    br##"raw byte "string" with .to_owned() and Clone::clone(x)"##,
                    cr#"raw c-string with .to_string()"#,
                );
                let _range = 0..10;
                let _range_inc = 0..=10;

                // Exempt O(1) refcount bumps (including turbofish segment `Arc::<str>::clone`).
                let _a1 = Arc::clone(a);
                let _a2 = std::sync::Arc::clone(a);
                let _a3 = Arc::<str>::clone(a);
                let _r1 = Rc::clone(r);
                let _b1 = bytes::Bytes::clone(b);

                // Counted: qualified qself `<Arc<str> as Clone>::clone`, turbofish method/UFCS,
                // nested calls inside arguments, and macros.
                let _qself = <Arc<str> as Clone>::clone(a);
                let _turbo_collect: Vec<String> = items.iter().cloned().collect::<Vec<_>>();
                let _turbo_clone = Clone::clone::<String>(&items[0]);
                let mut dst = h.name.to_owned();
                dst.clone_from(&items[0].clone());
                let _formatted = format!("{}", 7u8.to_string());

                'outer: loop {
                    #[cfg(test)]
                    if dst.is_empty() {
                        let _ = dst.clone();
                    } else {
                        let _ = dst.to_owned();
                    }
                    match items.len() {
                        #[cfg(test)]
                        0 => {
                            let _ = dst.clone();
                        }
                        _ => break 'outer,
                    }
                }
                vec![dst]
            }

            #[cfg(not(test))]
            pub fn production_only_cfg_not_test(s: &str) -> String {
                s.to_owned()
            }

            #[cfg(any(feature = "extra", test))]
            pub fn production_when_feature_enabled(s: &str) -> String {
                s.to_string()
            }

            #[cfg(all(feature = "extra", test))]
            fn skipped_cfg_all_test(s: &str) -> String {
                s.to_owned().clone().to_string()
            }

            #[cfg(any(all(test, unix), all(test, windows)))]
            fn skipped_cfg_any_all_test(s: &str) -> String {
                s.clone()
            }

            #[test]
            fn skipped_unit_test() {
                let _ = "x".to_owned().clone();
            }

            #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
            async fn skipped_tokio_test() {
                let _ = "y".to_string().clone();
            }

            #[cfg(test)]
            mod tests {
                fn helper_with_braces_in_literals() {
                    let _ = ("}", '}', r#"}"#, /* } */ "x".to_owned().clone());
                }
            }
        "###;

        let counts = scan_source(Path::new("tricky.rs"), src);
        assert_eq!(
            counts,
            AllocCounts {
                files: 1,
                clone: 3, // <Arc<str> as Clone>::clone, Clone::clone::<String>, items[0].clone()
                cloned: 1, // items.iter().cloned()
                clone_from: 1, // dst.clone_from(...)
                to_owned: 2, // h.name.to_owned(), production_only_cfg_not_test
                to_string: 2, // 7u8.to_string() in format!, production_when_feature_enabled
            }
        );
    }
}
