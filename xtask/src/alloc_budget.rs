//! Workspace allocation & clone-budget telemetry (`BL-112` / `ADR-024`).
//!
//! Scans non-test production source files across `crates/*/src/**/*.rs` and `bins/*/src/**/*.rs`
//! using a single-pass zero-allocation Rust lexical scanner (skipping `#[cfg(test)]`
//! modules/items/constructs, `#[test]` / `#[tokio::test]` functions, comments, string/raw-string
//! literals, and zero-cost `Arc::clone` / `Rc::clone` / `Bytes::clone` refcount bumps) for both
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
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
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
const MAX_WORKERS: usize = 12;

/// Safe 8-byte SWAR constants (zero `[]` indexing) for bulk byte scanning.
const SWAR_LO: u64 = 0x0101_0101_0101_0101;
const SWAR_HI: u64 = 0x8080_8080_8080_8080;
const SWAR_SLASH: u64 = swar_splat(b'/');
const SWAR_QUOTE: u64 = swar_splat(b'"');
const SWAR_SQUOTE: u64 = swar_splat(b'\'');
const SWAR_HASH: u64 = swar_splat(b'#');
const SWAR_DOT: u64 = swar_splat(b'.');
const SWAR_COLON: u64 = swar_splat(b':');

#[inline]
const fn swar_splat(b: u8) -> u64 {
    u64::from_le_bytes([b; 8])
}

#[inline]
const fn swar_has_zero_byte(x: u64) -> u64 {
    x.wrapping_sub(SWAR_LO) & !x & SWAR_HI
}

#[inline]
const fn swar_eq_mask(word: u64, splat: u64) -> u64 {
    swar_has_zero_byte(word ^ splat)
}

#[inline]
fn first_swar_lane(mask: u64) -> usize {
    usize::try_from(mask.trailing_zeros() >> 3).unwrap_or(0)
}

#[inline]
const fn split_u64_pair(chunk: &[u8; 16]) -> (u64, u64) {
    let &[
        b0,
        b1,
        b2,
        b3,
        b4,
        b5,
        b6,
        b7,
        b8,
        b9,
        b10,
        b11,
        b12,
        b13,
        b14,
        b15,
    ] = chunk;
    (
        u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]),
        u64::from_le_bytes([b8, b9, b10, b11, b12, b13, b14, b15]),
    )
}

#[inline]
const fn scan_trigger_word_mask(word: u64) -> u64 {
    // Only stop on `:` when followed by another `:` inside this word or sitting in lane 7
    // (boundary check), skipping ~85% of single `:` type/field annotations inside SWAR.
    let col = swar_eq_mask(word, SWAR_COLON);
    let dcol = col & ((col >> 8) | (1u64 << 63));
    swar_eq_mask(word, SWAR_SLASH)
        | swar_eq_mask(word, SWAR_QUOTE)
        | swar_eq_mask(word, SWAR_SQUOTE)
        | swar_eq_mask(word, SWAR_HASH)
        | swar_eq_mask(word, SWAR_DOT)
        | dcol
}

/// Finds the next Rust lexical trigger byte in `bytes`: `/`, `"`, `'`, `#`, `.`, or `::`.
/// Unrolled 2× (`16` bytes/iter) with safe `u64` SWAR.
#[inline]
fn find_scan_trigger(bytes: &[u8]) -> Option<usize> {
    let (chunks16, rem16) = bytes.as_chunks::<16>();
    for (idx, chunk) in chunks16.iter().enumerate() {
        let (lo, hi) = split_u64_pair(chunk);
        let m0 = scan_trigger_word_mask(lo);
        let m1 = scan_trigger_word_mask(hi);
        if (m0 | m1) != 0 {
            let base = idx.saturating_mul(16);
            return Some(if m0 != 0 {
                base.saturating_add(first_swar_lane(m0))
            } else {
                base.saturating_add(8).saturating_add(first_swar_lane(m1))
            });
        }
    }
    let mut base = chunks16.len().saturating_mul(16);
    let (chunks8, rem) = rem16.as_chunks::<8>();
    if let Some(chunk) = chunks8.first() {
        let m = scan_trigger_word_mask(u64::from_le_bytes(*chunk));
        if m != 0 {
            return Some(base.saturating_add(first_swar_lane(m)));
        }
        base = base.saturating_add(8);
    }
    rem.iter()
        .position(|&b| matches!(b, b'/' | b'"' | b'\'' | b'#' | b'.' | b':'))
        .map(|rel| base.saturating_add(rel))
}

#[inline]
fn find_byte_simd(bytes: &[u8], needle: u8) -> Option<usize> {
    let splat = swar_splat(needle);
    let (chunks16, rem16) = bytes.as_chunks::<16>();
    for (idx, chunk) in chunks16.iter().enumerate() {
        let (w0, w1) = split_u64_pair(chunk);
        let m0 = swar_eq_mask(w0, splat);
        let m1 = swar_eq_mask(w1, splat);
        if (m0 | m1) != 0 {
            let base = idx.saturating_mul(16);
            return Some(if m0 != 0 {
                base.saturating_add(first_swar_lane(m0))
            } else {
                base.saturating_add(8).saturating_add(first_swar_lane(m1))
            });
        }
    }
    let mut base = chunks16.len().saturating_mul(16);
    let (chunks8, rem) = rem16.as_chunks::<8>();
    if let Some(chunk) = chunks8.first() {
        let mask = swar_eq_mask(u64::from_le_bytes(*chunk), splat);
        if mask != 0 {
            return Some(base.saturating_add(first_swar_lane(mask)));
        }
        base = base.saturating_add(8);
    }
    rem.iter()
        .position(|&b| b == needle)
        .map(|rel| base.saturating_add(rel))
}

#[inline]
fn find_two_bytes_simd(bytes: &[u8], a: u8, b: u8) -> Option<usize> {
    let sa = swar_splat(a);
    let sb = swar_splat(b);
    let (chunks16, rem16) = bytes.as_chunks::<16>();
    for (idx, chunk) in chunks16.iter().enumerate() {
        let (w0, w1) = split_u64_pair(chunk);
        let m0 = swar_eq_mask(w0, sa) | swar_eq_mask(w0, sb);
        let m1 = swar_eq_mask(w1, sa) | swar_eq_mask(w1, sb);
        if (m0 | m1) != 0 {
            let base = idx.saturating_mul(16);
            return Some(if m0 != 0 {
                base.saturating_add(first_swar_lane(m0))
            } else {
                base.saturating_add(8).saturating_add(first_swar_lane(m1))
            });
        }
    }
    let mut base = chunks16.len().saturating_mul(16);
    let (chunks8, rem) = rem16.as_chunks::<8>();
    if let Some(chunk) = chunks8.first() {
        let word = u64::from_le_bytes(*chunk);
        let mask = swar_eq_mask(word, sa) | swar_eq_mask(word, sb);
        if mask != 0 {
            return Some(base.saturating_add(first_swar_lane(mask)));
        }
        base = base.saturating_add(8);
    }
    rem.iter()
        .position(|&x| x == a || x == b)
        .map(|rel| base.saturating_add(rel))
}

/// Token immediately preceding a `::` path separator, resolved lazily on tracked UFCS/turbofish sites.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PrevToken<'a> {
    None,
    Ident(&'a [u8]),
    QSelf,
}

/// Single-pass, zero-allocation SWAR Rust lexical scanner for non-test allocation & clone-family calls.
///
/// Jumps directly across identifiers, literals, whitespace, and punctuation at 8 bytes per
/// iteration, stopping only on the 6 syntax trigger bytes (`/`, `"`, `'`, `#`, `.`, `:`) and
/// resolving the preceding token lazily on the rare `::` turbofish / tracked-method call sites.
struct RustAllocScanner<'a> {
    bytes: &'a [u8],
    pos: usize,
    counts: AllocCounts,
    /// Lower bound for backward token lookup (advanced past strings, chars/lifetimes, attributes,
    /// and skipped `#[cfg(test)]` constructs so backward inspection never crosses them).
    token_floor: usize,
    /// End byte offset of the most recently skipped comment (`//` or `/* ... */`).
    last_comment_end: usize,
    /// End byte offset of the last non-whitespace code token preceding the comment chain ending at
    /// `last_comment_end`.
    code_end_before_comment: usize,
    /// End byte offset immediately after the most recently skipped turbofish `::<...>`.
    turbofish_end: usize,
    /// Preserved token before the most recently skipped turbofish (e.g. `Arc` in `Arc::<str>::clone`).
    turbofish_prev: PrevToken<'a>,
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
            token_floor: 0,
            last_comment_end: 0,
            code_end_before_comment: 0,
            turbofish_end: 0,
            turbofish_prev: PrevToken::None,
        }
    }

    fn scan(mut self) -> AllocCounts {
        while let Some(tail) = self.bytes.get(self.pos..) {
            let Some(rel) = find_scan_trigger(tail) else {
                break;
            };
            self.pos = self.pos.saturating_add(rel);
            let Some(&byte) = self.bytes.get(self.pos) else {
                break;
            };
            match byte {
                b':' => {
                    if self.bytes.get(self.pos.saturating_add(1)) != Some(&b':') {
                        self.pos = self.pos.saturating_add(1);
                    } else if !matches!(
                        self.bytes.get(self.pos.saturating_add(2)),
                        Some(b'c' | b't' | b'<' | b' ' | b'\t' | b'\n' | b'\r' | 0x0c | b'/')
                    ) {
                        // Fast path: `::` cannot start `clone`/`cloned`/`clone_from`/`to_owned`/
                        // `to_string` or a `::<...>` turbofish.
                        self.pos = self.pos.saturating_add(2);
                    } else {
                        self.handle_colon();
                    }
                }
                b'.' => {
                    if matches!(
                        self.bytes.get(self.pos.saturating_add(1)),
                        Some(b'.' | b'c' | b't' | b' ' | b'\t' | b'\n' | b'\r' | 0x0c | b'/')
                    ) {
                        self.handle_dot();
                    } else {
                        // Fast path: `.` cannot start `..` or any tracked allocation method.
                        self.pos = self.pos.saturating_add(1);
                    }
                }
                b'/' => {
                    if matches!(
                        self.bytes.get(self.pos.saturating_add(1)),
                        Some(b'/' | b'*')
                    ) {
                        self.handle_slash();
                    } else {
                        self.pos = self.pos.saturating_add(1);
                    }
                }
                b'"' => self.handle_double_quote(),
                b'\'' => self.handle_single_quote(),
                b'#' => self.handle_hash(),
                _ => self.pos = self.pos.saturating_add(1),
            }
        }
        self.counts
    }

    const fn reset_floor(&mut self, pos: usize) {
        self.token_floor = pos;
        self.last_comment_end = pos;
        self.code_end_before_comment = pos;
        self.turbofish_end = pos;
        self.turbofish_prev = PrevToken::None;
    }

    fn note_comment_start(&mut self, comment_start: usize) {
        let floor = self.token_floor.max(self.last_comment_end);
        let code_end = trim_end_ascii_ws(self.bytes, floor, comment_start);
        if code_end != self.last_comment_end || self.last_comment_end <= self.token_floor {
            self.code_end_before_comment = code_end;
        }
    }

    fn effective_code_end(&self, before_pos: usize) -> usize {
        let floor = self.token_floor.max(self.last_comment_end);
        let end = trim_end_ascii_ws(self.bytes, floor, before_pos);
        if end == self.last_comment_end && self.last_comment_end > self.token_floor {
            self.code_end_before_comment
        } else {
            end
        }
    }

    fn prev_token_before(&self, before_pos: usize) -> PrevToken<'a> {
        let end = self.effective_code_end(before_pos);
        if end <= self.token_floor {
            return PrevToken::None;
        }
        if end == self.turbofish_end && self.turbofish_end > self.token_floor {
            return self.turbofish_prev;
        }
        let Some(&last) = self.bytes.get(end.saturating_sub(1)) else {
            return PrevToken::None;
        };
        if last == b'>' {
            return PrevToken::QSelf;
        }
        if !is_ident_continue(last) {
            return PrevToken::None;
        }
        let mut start = end.saturating_sub(1);
        while start > self.token_floor
            && self
                .bytes
                .get(start.saturating_sub(1))
                .is_some_and(|&b| is_ident_continue(b))
        {
            start = start.saturating_sub(1);
        }
        // Raw identifier `r#ident` (must not be preceded by an ident-continue letter/underscore).
        if start >= self.token_floor.saturating_add(2)
            && self.bytes.get(start.saturating_sub(2)..start) == Some(b"r#")
            && self.bytes.get(start).is_some_and(|&b| is_ident_start(b))
        {
            let before_r = start.saturating_sub(2);
            let raw_boundary = before_r == self.token_floor
                || self
                    .bytes
                    .get(before_r.saturating_sub(1))
                    .is_none_or(|&b| !is_ident_continue(b) || b.is_ascii_digit());
            if raw_boundary {
                return PrevToken::Ident(self.bytes.get(before_r..end).unwrap_or_default());
            }
        }
        // Strip any leading ASCII digits (matches forward scanning where digits clear prev_ident
        // and any trailing ident suffix such as `0usize` starts a fresh identifier).
        while start < end && self.bytes.get(start).is_some_and(u8::is_ascii_digit) {
            start = start.saturating_add(1);
        }
        if start < end && self.bytes.get(start).is_some_and(|&b| is_ident_start(b)) {
            PrevToken::Ident(self.bytes.get(start..end).unwrap_or_default())
        } else {
            PrevToken::None
        }
    }

    fn handle_slash(&mut self) {
        match self.bytes.get(self.pos.saturating_add(1)) {
            Some(b'/') => {
                self.note_comment_start(self.pos);
                let end = skip_line_comment(self.bytes, self.pos);
                self.pos = end;
                self.last_comment_end = end;
            }
            Some(b'*') => {
                self.note_comment_start(self.pos);
                let end = skip_block_comment(self.bytes, self.pos);
                self.pos = end;
                self.last_comment_end = end;
            }
            _ => {
                self.pos = self.pos.saturating_add(1);
            }
        }
    }

    fn handle_double_quote(&mut self) {
        let end = raw_string_hashes_before_quote(self.bytes, self.pos, self.token_floor)
            .map_or_else(
                || skip_quoted_string(self.bytes, self.pos),
                |hashes| skip_raw_string_body(self.bytes, self.pos.saturating_add(1), hashes),
            );
        self.pos = end;
        self.reset_floor(end);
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
        self.reset_floor(self.pos);
    }

    fn handle_hash(&mut self) {
        let after_hash = self.pos.saturating_add(1);
        // Fast path for raw strings (`r#"..."#`), raw identifiers (`r#type`), and `##`.
        if !matches!(
            self.bytes.get(after_hash),
            Some(b'[' | b'!' | b' ' | b'\t' | b'\n' | b'\r' | 0x0c | b'/')
        ) {
            self.pos = after_hash;
            return;
        }
        let next = skip_ws_and_comments(self.bytes, after_hash);
        if self.bytes.get(next) == Some(&b'!') {
            let after_bang = skip_ws_and_comments(self.bytes, next.saturating_add(1));
            if self.bytes.get(after_bang) == Some(&b'[') {
                // Inner attribute `#![...]`: skip balanced brackets.
                let end = skip_balanced_group(self.bytes, after_bang, b'[', b']');
                self.pos = end;
                self.reset_floor(end);
                return;
            }
        } else if self.bytes.get(next) == Some(&b'[') {
            let attr_end = skip_balanced_group(self.bytes, next, b'[', b']');
            let inner_start = next.saturating_add(1);
            let inner_end = attr_end.saturating_sub(1).max(inner_start);
            let inner = self.bytes.get(inner_start..inner_end).unwrap_or_default();
            let end = if is_test_attr(inner) {
                skip_attributed_construct(self.bytes, attr_end)
            } else {
                attr_end
            };
            self.pos = end;
            self.reset_floor(end);
            return;
        }
        self.pos = after_hash;
    }

    fn handle_dot(&mut self) {
        // Range operators `..` and `..=` are not method calls.
        if self.bytes.get(self.pos.saturating_add(1)) == Some(&b'.') {
            self.pos = self.pos.saturating_add(2);
            if self.bytes.get(self.pos) == Some(&b'=') {
                self.pos = self.pos.saturating_add(1);
            }
            self.reset_floor(self.pos);
            return;
        }
        let ident_start = skip_ws_and_comments(self.bytes, self.pos.saturating_add(1));
        if let Some((ident, after_ident)) = read_ident(self.bytes, ident_start) {
            if is_tracked_method(ident) && has_call_parens_after(self.bytes, after_ident) {
                record_method_bytes(&mut self.counts, ident);
            }
            self.pos = after_ident;
        } else {
            self.pos = self.pos.saturating_add(1);
            self.reset_floor(self.pos);
        }
    }

    fn handle_colon(&mut self) {
        if self.bytes.get(self.pos.saturating_add(1)) != Some(&b':') {
            self.pos = self.pos.saturating_add(1);
            return;
        }
        let colon_pos = self.pos;
        let after_colons = skip_ws_and_comments(self.bytes, colon_pos.saturating_add(2));
        // Turbofish segment `Ident::<T>::...`: preserve preceding token (e.g. `Arc::<str>::clone`).
        if self.bytes.get(after_colons) == Some(&b'<') {
            let prev = self.prev_token_before(colon_pos);
            if let Some(after_angle) = skip_angle_generics(self.bytes, after_colons) {
                self.pos = after_angle;
                self.turbofish_end = after_angle;
                self.turbofish_prev = prev;
                return;
            }
            self.pos = after_colons.saturating_add(1);
            self.reset_floor(self.pos);
            return;
        }
        if let Some((ident, after_ident)) = read_ident(self.bytes, after_colons) {
            if is_tracked_method(ident) && has_call_parens_after(self.bytes, after_ident) {
                let prev = self.prev_token_before(colon_pos);
                if prev != PrevToken::None {
                    let is_refcount_clone = ident == b"clone"
                        && matches!(prev, PrevToken::Ident(p) if is_zero_cost_refcount_bytes(p));
                    if !is_refcount_clone {
                        record_method_bytes(&mut self.counts, ident);
                    }
                }
            }
            self.pos = after_ident;
        } else {
            self.pos = colon_pos.saturating_add(2);
            self.reset_floor(self.pos);
        }
    }
}

fn trim_end_ascii_ws(bytes: &[u8], floor: usize, mut pos: usize) -> usize {
    while pos > floor
        && bytes
            .get(pos.saturating_sub(1))
            .is_some_and(|&b| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0c))
    {
        pos = pos.saturating_sub(1);
    }
    pos
}

const fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b >= 0x80
}

const fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80
}

const fn is_zero_cost_refcount_bytes(ident: &[u8]) -> bool {
    matches!(ident, b"Arc" | b"Rc" | b"Bytes")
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
        .and_then(|tail| find_byte_simd(tail, b'\n'))
        .map_or(bytes.len(), |rel| {
            start.saturating_add(rel).saturating_add(1)
        })
}

fn skip_block_comment(bytes: &[u8], pos: usize) -> usize {
    let mut idx = pos.saturating_add(2);
    let mut depth = 1usize;
    while depth > 0 {
        let Some(tail) = bytes.get(idx..) else {
            break;
        };
        let Some(rel) = find_two_bytes_simd(tail, b'/', b'*') else {
            return bytes.len();
        };
        idx = idx.saturating_add(rel);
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
        let Some(rel) = find_two_bytes_simd(tail, b'"', b'\\') else {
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
        let Some(rel) = find_byte_simd(tail, b'"') else {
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

/// True when `pos` sits immediately after a raw-identifier prefix `r#` within `bytes[floor..]`.
fn preceded_by_raw_ident_prefix(bytes: &[u8], pos: usize, floor: usize) -> bool {
    if pos < floor.saturating_add(2) || bytes.get(pos.saturating_sub(2)..pos) != Some(b"r#") {
        return false;
    }
    let before_r = pos.saturating_sub(2);
    before_r == floor
        || bytes
            .get(before_r.saturating_sub(1))
            .is_none_or(|&b| !is_ident_continue(b))
}

/// Returns `Some(hash_count)` if the `"` at `quote_pos` opens a raw string (`r#*"`, `br#*"`, or
/// `cr#*"`), allowing callers to scan directly to `"` without stopping on every `r`/`b`/`c`.
fn raw_string_hashes_before_quote(bytes: &[u8], quote_pos: usize, floor: usize) -> Option<usize> {
    let mut back = quote_pos;
    let mut hashes = 0usize;
    while back > floor && bytes.get(back.saturating_sub(1)) == Some(&b'#') {
        hashes = hashes.saturating_add(1);
        back = back.saturating_sub(1);
    }
    if back <= floor {
        return None;
    }
    let r_pos = back.saturating_sub(1);
    if bytes.get(r_pos) != Some(&b'r') {
        return None;
    }
    if r_pos == floor {
        return Some(hashes);
    }
    match bytes.get(r_pos.saturating_sub(1)) {
        None => Some(hashes),
        Some(b'b' | b'c') => {
            let prefix_pos = r_pos.saturating_sub(1);
            if preceded_by_raw_ident_prefix(bytes, prefix_pos, floor) {
                return None;
            }
            let valid_before = prefix_pos == floor
                || bytes
                    .get(prefix_pos.saturating_sub(1))
                    .is_none_or(|&b| !is_ident_continue(b));
            valid_before.then_some(hashes)
        }
        Some(&b) if !is_ident_continue(b) => {
            (!preceded_by_raw_ident_prefix(bytes, r_pos, floor)).then_some(hashes)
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

/// Advances past balanced chunks free of `/`, `"`, `'` using 2×-unrolled `u64` SWAR (`16`
/// bytes/iter) with branchless `popcnt` depth updates, returning the offset of the next lexical
/// escape or closing delimiter that requires scalar handling.
fn find_balanced_stop_swar(
    tail: &[u8],
    open: u8,
    close: u8,
    s_open: u64,
    s_close: u64,
    depth: &mut usize,
) -> Option<usize> {
    let (chunks16, rem16) = tail.as_chunks::<16>();
    for (c_idx, chunk) in chunks16.iter().enumerate() {
        let (w0, w1) = split_u64_pair(chunk);
        let lex0 = swar_eq_mask(w0, SWAR_SLASH)
            | swar_eq_mask(w0, SWAR_QUOTE)
            | swar_eq_mask(w0, SWAR_SQUOTE);
        let lex1 = swar_eq_mask(w1, SWAR_SLASH)
            | swar_eq_mask(w1, SWAR_QUOTE)
            | swar_eq_mask(w1, SWAR_SQUOTE);
        let o0 = swar_eq_mask(w0, s_open);
        let c0 = swar_eq_mask(w0, s_close);
        let o1 = swar_eq_mask(w1, s_open);
        let c1 = swar_eq_mask(w1, s_close);
        if (lex0 | lex1) == 0 {
            if (o0 | c0 | o1 | c1) == 0 {
                continue;
            }
            let closes0 = usize::try_from(c0.count_ones()).unwrap_or(0);
            let closes1 = usize::try_from(c1.count_ones()).unwrap_or(0);
            let total_closes = closes0.saturating_add(closes1);
            if *depth > total_closes {
                let opens = usize::try_from(o0.count_ones())
                    .unwrap_or(0)
                    .saturating_add(usize::try_from(o1.count_ones()).unwrap_or(0));
                *depth = depth.saturating_add(opens).saturating_sub(total_closes);
                continue;
            }
            if *depth > closes0 {
                let opens0 = usize::try_from(o0.count_ones()).unwrap_or(0);
                *depth = depth.saturating_add(opens0).saturating_sub(closes0);
                return Some(
                    c_idx
                        .saturating_mul(16)
                        .saturating_add(8)
                        .saturating_add(first_swar_lane(o1 | c1)),
                );
            }
        }
        let m0 = lex0 | o0 | c0;
        let base = c_idx.saturating_mul(16);
        return Some(if m0 != 0 {
            base.saturating_add(first_swar_lane(m0))
        } else {
            base.saturating_add(8)
                .saturating_add(first_swar_lane(lex1 | o1 | c1))
        });
    }
    let mut base = chunks16.len().saturating_mul(16);
    let (chunks8, rem) = rem16.as_chunks::<8>();
    if let Some(chunk) = chunks8.first() {
        let word = u64::from_le_bytes(*chunk);
        let m_lex = swar_eq_mask(word, SWAR_SLASH)
            | swar_eq_mask(word, SWAR_QUOTE)
            | swar_eq_mask(word, SWAR_SQUOTE);
        let m_open = swar_eq_mask(word, s_open);
        let m_close = swar_eq_mask(word, s_close);
        let closes = usize::try_from(m_close.count_ones()).unwrap_or(0);
        if m_lex == 0 && *depth > closes {
            let opens = usize::try_from(m_open.count_ones()).unwrap_or(0);
            *depth = depth.saturating_add(opens).saturating_sub(closes);
        } else {
            let mask = m_lex | m_open | m_close;
            if mask != 0 {
                return Some(base.saturating_add(first_swar_lane(mask)));
            }
        }
        base = base.saturating_add(8);
    }
    rem.iter()
        .position(|&b| b == open || b == close || matches!(b, b'/' | b'"' | b'\''))
        .map(|rel| base.saturating_add(rel))
}

/// Skips a balanced delimited group (`(...)`, `[...]`, or `{...}`) starting at `open` byte `pos`.
fn skip_balanced_group(bytes: &[u8], pos: usize, open: u8, close: u8) -> usize {
    if bytes.get(pos) != Some(&open) {
        return pos;
    }
    let s_open = swar_splat(open);
    let s_close = swar_splat(close);
    let floor = pos.saturating_add(1);
    let mut idx = floor;
    let mut depth = 1usize;
    while depth > 0 {
        let Some(tail) = bytes.get(idx..) else {
            break;
        };
        let Some(rel) = find_balanced_stop_swar(tail, open, close, s_open, s_close, &mut depth)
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
                idx = raw_string_hashes_before_quote(bytes, idx, floor).map_or_else(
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

/// Collects `.rs` source files under `dir` using `DirEntry::file_type` (`d_type`, avoiding
/// per-file `lstat` syscalls while strictly refusing symlinks).
fn collect_rs_files_dtype(
    crate_idx: usize,
    dir: &Path,
    dir_stack: &mut Vec<PathBuf>,
    out: &mut Vec<(usize, PathBuf)>,
) -> Result<(), String> {
    dir_stack.clear();
    dir_stack.push(dir.to_path_buf());
    while let Some(cur) = dir_stack.pop() {
        let entries =
            fs::read_dir(&cur).map_err(|e| format!("failed reading {}: {e}", cur.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("dir entry error: {e}"))?;
            let path = entry.path();
            let ft = entry
                .file_type()
                .map_err(|e| format!("metadata error at {}: {e}", path.display()))?;
            if ft.is_symlink() {
                return Err(format!(
                    "symlink forbidden in source tree: {}",
                    path.display()
                ));
            }
            if ft.is_dir() {
                dir_stack.push(path);
            } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                out.push((crate_idx, path));
            }
        }
    }
    Ok(())
}

/// Collects `.rs` source files across all crate `src/` directories in parallel using lock-free
/// `AtomicUsize` dispatch and `DirEntry::file_type` (`d_type`, avoiding per-file `lstat` syscalls
/// while strictly refusing symlinks).
fn collect_all_rs_files_parallel(src_dirs: &[PathBuf]) -> Result<Vec<(usize, PathBuf)>, String> {
    type WalkOutcome = Result<Vec<(usize, PathBuf)>, (usize, String)>;

    let workers = thread::available_parallelism()
        .map_or(1, usize::from)
        .min(8)
        .min(src_dirs.len());

    if workers <= 1 {
        let mut jobs = Vec::with_capacity(512);
        let mut dir_stack = Vec::with_capacity(16);
        for (crate_idx, src_dir) in src_dirs.iter().enumerate() {
            collect_rs_files_dtype(crate_idx, src_dir, &mut dir_stack, &mut jobs)?;
        }
        return Ok(jobs);
    }

    let next_crate = AtomicUsize::new(0);
    let run_walker = || -> WalkOutcome {
        let mut local = Vec::with_capacity(64);
        let mut dir_stack = Vec::with_capacity(16);
        loop {
            let crate_idx = next_crate.fetch_add(1, Ordering::Relaxed);
            let Some(src_dir) = src_dirs.get(crate_idx) else {
                break;
            };
            collect_rs_files_dtype(crate_idx, src_dir, &mut dir_stack, &mut local)
                .map_err(|err| (crate_idx, err))?;
        }
        Ok(local)
    };

    let parts: Vec<WalkOutcome> = thread::scope(|scope| {
        let helpers = workers.saturating_sub(1);
        let mut handles = Vec::with_capacity(helpers);
        for _ in 0..helpers {
            if let Ok(handle) = thread::Builder::new()
                .stack_size(256 * 1024)
                .spawn_scoped(scope, run_walker)
            {
                handles.push(handle);
            }
        }
        let mut out = Vec::with_capacity(handles.len().saturating_add(1));
        out.push(run_walker());
        for handle in handles {
            out.push(handle.join().unwrap_or_else(|_| {
                Err((usize::MAX, String::from("alloc-budget walker panicked")))
            }));
        }
        out
    });

    let mut first_error: Option<(usize, String)> = None;
    let mut jobs = Vec::with_capacity(512);
    for part in parts {
        match part {
            Ok(mut local) => jobs.append(&mut local),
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
    Ok(jobs)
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

    if crate_dirs.is_empty() {
        return Ok(BTreeMap::new());
    }

    let crate_count = crate_dirs.len();
    let mut crate_names = Vec::with_capacity(crate_count);
    let mut src_dirs = Vec::with_capacity(crate_count);
    for (name, src_dir) in crate_dirs {
        crate_names.push(name);
        src_dirs.push(src_dir);
    }

    let jobs = collect_all_rs_files_parallel(&src_dirs)?;
    let crate_totals = scan_jobs_lock_free(crate_count, &jobs)?;
    let mut per_crate = BTreeMap::new();
    for (name, counts) in crate_names.into_iter().zip(crate_totals) {
        per_crate.insert(name, counts);
    }
    Ok(per_crate)
}

/// Scans `jobs` across a bounded lock-free `AtomicUsize` work-stealing pool with graceful
/// sequential fallback if spawning helper threads fails, reporting the earliest failing file
/// deterministically.
fn scan_jobs_lock_free(
    crate_count: usize,
    jobs: &[(usize, PathBuf)],
) -> Result<Vec<AllocCounts>, String> {
    type WorkerOutcome = Result<Vec<AllocCounts>, (usize, String)>;

    if jobs.is_empty() {
        return Ok(vec![AllocCounts::default(); crate_count]);
    }
    let workers = thread::available_parallelism()
        .map_or(1, usize::from)
        .min(MAX_WORKERS)
        .min(jobs.len());

    if workers <= 1 {
        let mut totals = vec![AllocCounts::default(); crate_count];
        let mut buf = vec![0u8; 64 * 1024];
        for (crate_idx, path) in jobs {
            let bytes = read_file_into_scratch(path, &mut buf)?;
            let counts = scan_bytes(bytes);
            if let Some(slot) = totals.get_mut(*crate_idx) {
                slot.add_assign(counts);
            }
        }
        return Ok(totals);
    }

    let next_idx = AtomicUsize::new(0);
    let run_worker = || -> WorkerOutcome {
        let mut local = vec![AllocCounts::default(); crate_count];
        let mut buf = vec![0u8; 512 * 1024];
        loop {
            let idx = next_idx.fetch_add(1, Ordering::Relaxed);
            let Some((crate_idx, path)) = jobs.get(idx) else {
                break;
            };
            let bytes = read_file_into_scratch(path, &mut buf).map_err(|err| (idx, err))?;
            let counts = scan_bytes(bytes);
            if let Some(slot) = local.get_mut(*crate_idx) {
                slot.add_assign(counts);
            }
        }
        Ok(local)
    };

    let worker_results: Vec<WorkerOutcome> = thread::scope(|scope| {
        let helpers = workers.saturating_sub(1);
        let mut handles = Vec::with_capacity(helpers);
        for _ in 0..helpers {
            if let Ok(handle) = thread::Builder::new()
                .stack_size(256 * 1024)
                .spawn_scoped(scope, run_worker)
            {
                handles.push(handle);
            }
        }
        let mut results = Vec::with_capacity(handles.len().saturating_add(1));
        results.push(run_worker());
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

/// Reads a source file directly into a reusable pre-initialized byte buffer via `File::read`
/// (eliminating the `statx` + `lseek` syscalls that `File::read_to_end` / `read_to_string` issue
/// on every file), growing to exact file length only on the rare files exceeding buffer size, and
/// validating UTF-8 identically to `read_to_string`.
fn read_file_into_scratch<'a>(path: &Path, buf: &'a mut Vec<u8>) -> Result<&'a [u8], String> {
    let mut file =
        File::open(path).map_err(|e| format!("failed reading {}: {e}", path.display()))?;
    let mut len = 0usize;
    let mut checked_meta = false;
    loop {
        if len == buf.len() {
            let target = if checked_meta {
                len.saturating_add(64 * 1024)
            } else {
                checked_meta = true;
                file.metadata()
                    .ok()
                    .and_then(|m| usize::try_from(m.len()).ok())
                    .map(|sz| sz.saturating_add(1))
                    .filter(|&sz| sz > len)
                    .unwrap_or_else(|| len.saturating_add(64 * 1024))
            };
            buf.resize(target, 0);
        }
        let Some(slot) = buf.get_mut(len..) else {
            break;
        };
        match file.read(slot) {
            Ok(0) => break,
            Ok(n) => len = len.saturating_add(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(format!("failed reading {}: {e}", path.display())),
        }
    }
    let bytes = buf.get(..len).unwrap_or_default();
    if let Err(e) = std::str::from_utf8(bytes) {
        return Err(format!("failed reading {}: {e}", path.display()));
    }
    Ok(bytes)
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

    #[test]
    fn swar_scanner_handles_comment_and_turbofish_backward_lookup_and_raw_idents() {
        let src = r##"
            pub fn adversarial(a: &std::sync::Arc<str>, s: &str) {
                // Exempt across single and chained comments, and chained turbofish:
                let _e1 = Arc // line comment
                    ::clone(a);
                let _e2 = Arc /* c1 */ /* c2 */ ::clone(a);
                let _e3 = Arc::<str> /* c */ ::clone(a);
                let _e4 = Arc::<str>::<()>::clone(a);
                let _e5 = std::sync::Rc // line 1
                    // line 2
                    ::clone(a);

                // Non-exempt: raw ident r#Arc, qself, non-refcount turbofish, leading ::, digits:
                let _c1 = r#Arc::clone(a);
                let _c2 = <Arc<str> as Clone> /* c */ ::clone(a);
                let _c3 = Foo::<Bar>::clone(a);
                let _c4 = 0usize::to_string(&1);

                // Floor barriers must block backward lookup (no prefix -> not counted):
                let _n1 = "Arc" /* c */ ::clone(a);
                let _n2 = r#"Arc"#::clone(a);
                let _n3 = 'a::clone(a);
                let _n4 = ::clone(a);
                let _n5 = 123::clone(a);

                // Raw ident `r#r` directly before normal string must NOT be misparsed as raw string `r"..."`:
                let _raw_ident_before_str = (r#r, r#r"\".clone()\"");
                let _after_str = s.to_owned();

                // 8-byte & 16-byte boundary stress for `::` and `.`:
                let _b0 = "0123456"; let _b1 = s.clone();
                let _b2 = "01234567"; let _b3 = Clone::clone(s);
            }

            #[cfg(test)]
            mod big_nested_test_block {
                fn nested_braces() {
                    {{{{{{{{ let _ignored = "x".clone().to_owned().to_string(); }}}}}}}}
                    let _s = "}}}}}}}}";
                    // }}}}
                    /* }}}} /* }}}} */ }}}} */
                    let _r = r#"}}}}"#;
                }
            }

            pub fn after_cfg_test(s: &str) -> String {
                s.to_string()
            }
        "##;
        let counts = scan_source(Path::new("adversarial.rs"), src);
        assert_eq!(
            counts,
            AllocCounts {
                files: 1,
                clone: 5, // r#Arc::clone, qself, Foo::<Bar>::clone, s.clone(), Clone::clone(s)
                cloned: 0,
                clone_from: 0,
                to_owned: 1,  // s.to_owned()
                to_string: 2, // 0usize::to_string, after_cfg_test
            }
        );
    }

    #[test]
    fn parallel_walk_rejects_invalid_utf8_and_symlinks() {
        let scratch = Scratch::new("alloc-budget-errors");
        scratch.write("crates/hpm-bad/src/bad.rs", &[0xff, 0xfe, 0xfd]);
        let err = super::count_workspace(scratch.root()).expect_err("invalid UTF-8 must fail");
        assert!(err.contains("failed reading"), "{err}");

        #[cfg(unix)]
        {
            let sym_scratch = Scratch::new("alloc-budget-symlink");
            sym_scratch.write("crates/hpm-sym/src/real.rs", "pub fn ok() {}\n");
            let link = sym_scratch.root().join("crates/hpm-sym/src/link.rs");
            std::os::unix::fs::symlink(
                sym_scratch.root().join("crates/hpm-sym/src/real.rs"),
                &link,
            )
            .expect("create symlink");
            let sym_err =
                super::count_workspace(sym_scratch.root()).expect_err("symlink must be rejected");
            assert!(
                sym_err.contains("symlink forbidden in source tree"),
                "{sym_err}"
            );
        }
    }
}
