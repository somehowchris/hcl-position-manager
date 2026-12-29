//! AST (`syn`) + macro token-stream enforcement of Law 1: ZERO first-party `dyn Trait`,
//! `std::any::Any`, downcasting, `#[path = ...]`, or `include!` in `crates/hpm-*` and
//! `bins/hpm-cli`.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::Read as _;
use std::num::NonZeroUsize;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use proc_macro2::{Delimiter, Group, Ident, TokenStream, TokenTree};
use serde::Deserialize;
use serde::de::IgnoredAny;
use serde_json::Value;
use syn::visit::{self, Visit};
use syn::{
    Attribute, Expr, ExprCall, ExprMethodCall, Macro, Meta, Path as SynPath, TypeTraitObject,
    UseTree, punctuated::Punctuated, token::Comma,
};

#[derive(Debug)]
struct Violation {
    file: PathBuf,
    kind: &'static str,
    detail: String,
}

struct NoDynVisitor<'a> {
    file: &'a Path,
    violations: Vec<Violation>,
}

const FORBIDDEN_DOWNCAST_NAMES: [&str; 5] = [
    "downcast",
    "downcast_ref",
    "downcast_mut",
    "as_any",
    "as_any_mut",
];

fn is_forbidden_downcast_ident(ident: &Ident) -> bool {
    FORBIDDEN_DOWNCAST_NAMES.iter().any(|name| ident == *name)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum UsePrefix {
    Empty,
    Std,
    Core,
    Any,
    StdAny,
    CoreAny,
    Other,
}

impl UsePrefix {
    fn push(self, ident: &Ident) -> Self {
        match self {
            Self::Empty if ident == "std" => Self::Std,
            Self::Empty if ident == "core" => Self::Core,
            Self::Empty if ident == "any" => Self::Any,
            Self::Std if ident == "any" => Self::StdAny,
            Self::Core if ident == "any" => Self::CoreAny,
            _ => Self::Other,
        }
    }

    const fn as_forbidden_prefix(self) -> Option<&'static str> {
        match self {
            Self::Any => Some("any"),
            Self::StdAny => Some("std::any"),
            Self::CoreAny => Some("core::any"),
            Self::Empty | Self::Std | Self::Core | Self::Other => None,
        }
    }
}

impl NoDynVisitor<'_> {
    fn record(&mut self, kind: &'static str, detail: impl Into<String>) {
        self.violations.push(Violation {
            file: self.file.to_path_buf(),
            kind,
            detail: detail.into(),
        });
    }

    fn inspect_use_tree(&mut self, tree: &UseTree, prefix: UsePrefix) {
        match tree {
            UseTree::Path(p) => {
                let next = prefix.push(&p.ident);
                self.inspect_use_tree(&p.tree, next);
            }
            UseTree::Name(n) => {
                if let Some(pfx) = prefix.as_forbidden_prefix()
                    && n.ident == "Any"
                {
                    self.record("any_trait", format!("forbidden `{pfx}::Any` import"));
                }
            }
            UseTree::Rename(r) => {
                if let Some(pfx) = prefix.as_forbidden_prefix()
                    && r.ident == "Any"
                {
                    self.record(
                        "any_trait",
                        format!("forbidden `{pfx}::Any as {}` import", r.rename),
                    );
                }
            }
            UseTree::Glob(_) => {
                if let Some(pfx) = prefix.as_forbidden_prefix() {
                    self.record(
                        "any_trait",
                        format!("forbidden `{pfx}::*` glob import exposing Any"),
                    );
                }
            }
            UseTree::Group(g) => {
                for item in &g.items {
                    self.inspect_use_tree(item, prefix);
                }
            }
        }
    }

    fn inspect_cfg_attr_tokens(&mut self, tokens: &TokenStream) {
        if let Ok(nested) =
            syn::parse::Parser::parse2(Punctuated::<Meta, Comma>::parse_terminated, tokens.clone())
        {
            // First item in `#[cfg_attr(pred, attr1, attr2, ...)]` is the predicate; inspect all
            // following conditional attributes (including nested `cfg_attr`).
            for meta in nested.iter().skip(1) {
                self.inspect_nested_attr_meta(meta);
            }
        } else {
            // Unparseable cfg_attr tokens: fall back to scanning for `path` / `dyn` / `include!`.
            scan_token_stream(tokens.clone(), self, TokenScanMode::CfgAttrFallback);
        }
    }

    fn inspect_nested_attr_meta(&mut self, meta: &Meta) {
        if meta.path().is_ident("path") {
            self.record(
                "path_attribute",
                "forbidden `#[cfg_attr(..., path = ...)]` attribute bypassing directory scan",
            );
        } else if meta.path().is_ident("cfg_attr")
            && let Meta::List(list) = meta
        {
            self.inspect_cfg_attr_tokens(&list.tokens);
        }
    }
}

impl<'ast> Visit<'ast> for NoDynVisitor<'_> {
    fn visit_type_trait_object(&mut self, node: &'ast TypeTraitObject) {
        self.record("dyn_trait_object", "forbidden `dyn Trait` object type");
        visit::visit_type_trait_object(self, node);
    }

    fn visit_use_tree(&mut self, node: &'ast UseTree) {
        self.inspect_use_tree(node, UsePrefix::Empty);
        visit::visit_use_tree(self, node);
    }

    fn visit_path(&mut self, path: &'ast SynPath) {
        let mut segs = path.segments.iter();
        let is_any_path = match (segs.next(), segs.next(), segs.next()) {
            (Some(a), Some(b), Some(c))
                if (a.ident == "std" || a.ident == "core")
                    && b.ident == "any"
                    && c.ident == "Any" =>
            {
                true
            }
            (Some(a), Some(b), _) if a.ident == "any" && b.ident == "Any" => true,
            _ => false,
        };
        if is_any_path {
            let joined = path
                .segments
                .iter()
                .map(|seg| seg.ident.to_string())
                .collect::<Vec<_>>()
                .join("::");
            self.record("any_trait", format!("forbidden `{joined}` usage"));
        }
        visit::visit_path(self, path);
    }

    fn visit_expr_method_call(&mut self, call: &'ast ExprMethodCall) {
        if is_forbidden_downcast_ident(&call.method) {
            self.record(
                "type_erased_downcast",
                format!("forbidden type-erased method call `.{}()`", call.method),
            );
        }
        visit::visit_expr_method_call(self, call);
    }

    fn visit_expr_call(&mut self, call: &'ast ExprCall) {
        if let Expr::Path(ep) = call.func.as_ref()
            && let Some(last) = ep.path.segments.last()
            && is_forbidden_downcast_ident(&last.ident)
        {
            self.record(
                "type_erased_downcast",
                format!("forbidden type-erased UFCS call `::{}()`", last.ident),
            );
        }
        visit::visit_expr_call(self, call);
    }

    fn visit_attribute(&mut self, attr: &'ast Attribute) {
        if attr.path().is_ident("path") {
            self.record(
                "path_attribute",
                "forbidden `#[path = ...]` attribute bypassing directory scan",
            );
        } else if attr.path().is_ident("cfg_attr")
            && let Meta::List(list) = &attr.meta
        {
            self.inspect_cfg_attr_tokens(&list.tokens);
        }
        visit::visit_attribute(self, attr);
    }

    fn visit_macro(&mut self, mac: &'ast Macro) {
        if mac
            .path
            .segments
            .last()
            .is_some_and(|seg| seg.ident == "include")
        {
            self.record(
                "include_macro",
                "forbidden `include!` macro bypassing directory scan",
            );
        }
        scan_token_stream(mac.tokens.clone(), self, TokenScanMode::MacroBody);
        visit::visit_macro(self, mac);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TokenScanMode {
    MacroBody,
    CfgAttrFallback,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AnyPrefixState {
    None,
    AnyIdent,
    AnyColon1,
    AnyColon2,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HashAttrState {
    None,
    Hash,
    HashBang,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum IncludeState {
    None,
    AfterInclude,
}

fn inspect_macro_ident(
    ident: &Ident,
    any_state: AnyPrefixState,
    mode: TokenScanMode,
    visitor: &mut NoDynVisitor<'_>,
) -> (AnyPrefixState, IncludeState) {
    if ident == "dyn" {
        visitor.record(
            "dyn_in_macro",
            "forbidden `dyn` keyword inside macro invocation",
        );
        return (AnyPrefixState::None, IncludeState::None);
    }
    if is_forbidden_downcast_ident(ident) {
        visitor.record(
            "downcast_in_macro",
            format!("forbidden `{ident}` identifier inside macro invocation"),
        );
        return (AnyPrefixState::None, IncludeState::None);
    }
    if ident == "include" {
        return (AnyPrefixState::None, IncludeState::AfterInclude);
    }
    if ident == "Any" {
        if any_state == AnyPrefixState::AnyColon2 {
            visitor.record(
                "any_in_macro",
                "forbidden `any::Any` inside macro invocation",
            );
        }
        return (AnyPrefixState::None, IncludeState::None);
    }
    if mode == TokenScanMode::CfgAttrFallback && ident == "path" {
        visitor.record(
            "path_attribute",
            "forbidden `path` attribute inside `cfg_attr`",
        );
        return (AnyPrefixState::None, IncludeState::None);
    }
    let next_any = if ident == "any" {
        AnyPrefixState::AnyIdent
    } else {
        AnyPrefixState::None
    };
    (next_any, IncludeState::None)
}

fn inspect_macro_attr_bracket(group: &Group, visitor: &mut NoDynVisitor<'_>) {
    let mut inner = group.stream().into_iter();
    match inner.next() {
        Some(TokenTree::Ident(id)) if id == "path" => {
            visitor.record(
                "path_attribute",
                "forbidden `#[path = ...]` attribute inside macro invocation",
            );
        }
        Some(TokenTree::Ident(id)) if id == "cfg_attr" => {
            if let Some(TokenTree::Group(cfg_args)) = inner.next() {
                visitor.inspect_cfg_attr_tokens(&cfg_args.stream());
            }
        }
        _ => {}
    }
}

fn scan_token_stream(stream: TokenStream, visitor: &mut NoDynVisitor<'_>, mode: TokenScanMode) {
    let mut any_state = AnyPrefixState::None;
    let mut hash_state = HashAttrState::None;
    let mut include_state = IncludeState::None;

    for tt in stream {
        match tt {
            TokenTree::Ident(ident) => {
                hash_state = HashAttrState::None;
                (any_state, include_state) = inspect_macro_ident(&ident, any_state, mode, visitor);
            }
            TokenTree::Punct(p) => {
                let ch = p.as_char();
                if ch == '!' && include_state == IncludeState::AfterInclude {
                    visitor.record(
                        "include_in_macro",
                        "forbidden `include!` invocation inside macro tokens",
                    );
                }
                include_state = IncludeState::None;
                any_state = if ch == ':' {
                    match any_state {
                        AnyPrefixState::AnyIdent => AnyPrefixState::AnyColon1,
                        AnyPrefixState::AnyColon1 => AnyPrefixState::AnyColon2,
                        AnyPrefixState::None | AnyPrefixState::AnyColon2 => AnyPrefixState::None,
                    }
                } else {
                    AnyPrefixState::None
                };
                hash_state = match (hash_state, ch) {
                    (_, '#') => HashAttrState::Hash,
                    (HashAttrState::Hash, '!') => HashAttrState::HashBang,
                    _ => HashAttrState::None,
                };
            }
            TokenTree::Group(group) => {
                let is_attr = matches!(hash_state, HashAttrState::Hash | HashAttrState::HashBang);
                any_state = AnyPrefixState::None;
                hash_state = HashAttrState::None;
                include_state = IncludeState::None;
                if is_attr && group.delimiter() == Delimiter::Bracket {
                    inspect_macro_attr_bracket(&group, visitor);
                }
                scan_token_stream(group.stream(), visitor, mode);
            }
            TokenTree::Literal(_) => {
                any_state = AnyPrefixState::None;
                hash_state = HashAttrState::None;
                include_state = IncludeState::None;
            }
        }
    }
}

/// Delimiter nesting cap for the zero-allocation lexical prefilter; deeper nesting falls back to
/// `syn::parse_file`.
const PREFILTER_MAX_DELIM_DEPTH: usize = 256;

#[derive(Clone, Copy, PartialEq, Eq)]
enum PrefilterHashState {
    None,
    Hash,
    HashBang,
    ExpectAttrHead,
}

const fn is_ascii_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

const fn is_forbidden_prefilter_ident(ident: &[u8]) -> bool {
    matches!(
        ident,
        b"dyn" | b"downcast" | b"downcast_ref" | b"downcast_mut" | b"as_any" | b"as_any_mut"
    )
}

const SWAR_LO: u64 = 0x0101_0101_0101_0101;
const SWAR_HI: u64 = 0x8080_8080_8080_8080;

const CLS_WS: u8 = 0;
const CLS_STATE_PUNCT: u8 = 2;
const CLS_SPECIAL_OTHER: u8 = 3;
const CLS_BORING_ID: u8 = 4;

/// Single-lookup byte classification for `may_contain_violation`:
/// `0` = ASCII Rust whitespace, `1` = boring ASCII punct, `2` = `:!*<` (boring in ground state),
/// `3` = delimiters/`/"'#`/non-ASCII, `4` = boring ident/digit (`>= 4` means ASCII ident-cont),
/// `5` = special ident/prefix start (`A`, `a`, `b`, `c`, `d`, `i`, `r`).
#[rustfmt::skip]
const BYTE_CLASS: [u8; 256] = [
    1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 1, 1, // 0x00..=0x0f
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // 0x10..=0x1f
    0, 2, 3, 3, 1, 1, 1, 3, 3, 3, 2, 1, 1, 1, 1, 3, // 0x20..=0x2f
    4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 2, 1, 2, 1, 1, 1, // 0x30..=0x3f
    1, 5, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, // 0x40..=0x4f
    4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 3, 1, 3, 1, 4, // 0x50..=0x5f
    1, 5, 5, 5, 5, 4, 4, 4, 4, 5, 4, 4, 4, 4, 4, 4, // 0x60..=0x6f
    4, 4, 5, 4, 4, 4, 4, 4, 4, 4, 4, 3, 1, 3, 1, 1, // 0x70..=0x7f
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, // 0x80..=0x8f
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, // 0x90..=0x9f
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, // 0xa0..=0xaf
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, // 0xb0..=0xbf
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, // 0xc0..=0xcf
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, // 0xd0..=0xdf
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, // 0xe0..=0xef
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, // 0xf0..=0xff
];

#[inline]
fn byte_class(b: u8) -> u8 {
    BYTE_CLASS
        .get(usize::from(b))
        .copied()
        .unwrap_or(CLS_SPECIAL_OTHER)
}

#[inline]
fn is_ws_fast(b: u8) -> bool {
    byte_class(b) == CLS_WS
}

#[inline]
fn is_ident_cont_fast(b: u8) -> bool {
    byte_class(b) >= CLS_BORING_ID
}

#[inline]
const fn splat_u64(b: u8) -> u64 {
    u64::from_ne_bytes([b; 8])
}

#[inline]
const fn has_zero_byte(x: u64) -> bool {
    x.wrapping_sub(SWAR_LO) & !x & SWAR_HI != 0
}

#[inline]
fn find_byte_swar(haystack: &[u8], needle: u8) -> Option<usize> {
    let splat = splat_u64(needle);
    let (chunks, tail) = haystack.as_chunks::<8>();
    for (ci, &chunk) in chunks.iter().enumerate() {
        let word = u64::from_ne_bytes(chunk);
        if has_zero_byte(word ^ splat) {
            for (j, &b) in chunk.iter().enumerate() {
                if b == needle {
                    return Some(ci.saturating_mul(8).saturating_add(j));
                }
            }
        }
    }
    let base = chunks.len().saturating_mul(8);
    for (j, &b) in tail.iter().enumerate() {
        if b == needle {
            return Some(base.saturating_add(j));
        }
    }
    None
}

#[inline]
fn find_either_byte_swar(haystack: &[u8], a: u8, b: u8) -> Option<usize> {
    let sa = splat_u64(a);
    let sb = splat_u64(b);
    let (chunks, tail) = haystack.as_chunks::<8>();
    for (ci, &chunk) in chunks.iter().enumerate() {
        let word = u64::from_ne_bytes(chunk);
        if has_zero_byte(word ^ sa) || has_zero_byte(word ^ sb) {
            for (j, &byte) in chunk.iter().enumerate() {
                if byte == a || byte == b {
                    return Some(ci.saturating_mul(8).saturating_add(j));
                }
            }
        }
    }
    let base = chunks.len().saturating_mul(8);
    for (j, &byte) in tail.iter().enumerate() {
        if byte == a || byte == b {
            return Some(base.saturating_add(j));
        }
    }
    None
}

#[inline]
fn skip_ident_cont_slice(mut s: &[u8]) -> &[u8] {
    while let Some((&c, next)) = s.split_first() {
        if is_ident_cont_fast(c) {
            s = next;
        } else {
            break;
        }
    }
    s
}

/// Skips a normal/byte/C string literal starting at the opening `"` (already consumed; `s` starts
/// at the first byte inside the string). Returns the remaining slice after the closing `"`.
fn skip_quoted_string_tail(mut s: &[u8]) -> Option<&[u8]> {
    loop {
        let rel = find_either_byte_swar(s, b'"', b'\\')?;
        let (_, at_hit) = s.split_at_checked(rel)?;
        let (&hit, after) = at_hit.split_first()?;
        if hit == b'\\' {
            let (_, after_esc) = after.split_first()?;
            s = after_esc;
        } else {
            return Some(after);
        }
    }
}

/// Attempts to skip a raw string literal (`r#*"..."#*`, `br#*"..."#*`, `cr#*"..."#*`) starting
/// immediately after the `b'r'` byte (`after_r`).
fn try_skip_raw_string_tail(after_r: &[u8]) -> Result<Option<&[u8]>, ()> {
    let mut s = after_r;
    let mut hashes = 0usize;
    while let Some((&b'#', next)) = s.split_first() {
        hashes = hashes.saturating_add(1);
        s = next;
    }
    let Some((&b'"', mut body)) = s.split_first() else {
        return Ok(None);
    };
    loop {
        let Some(rel) = find_byte_swar(body, b'"') else {
            return Err(());
        };
        let Some((_, at_quote)) = body.split_at_checked(rel) else {
            return Err(());
        };
        let Some((_, after_quote)) = at_quote.split_first() else {
            return Err(());
        };
        if hashes == 0 {
            return Ok(Some(after_quote));
        }
        if after_quote.len() >= hashes
            && let Some((prefix, tail)) = after_quote.split_at_checked(hashes)
            && prefix.iter().all(|&c| c == b'#')
        {
            return Ok(Some(tail));
        }
        body = after_quote;
    }
}

/// Skips a nested block comment `/* ... */` starting immediately after the opening `/*`.
fn skip_block_comment_tail(mut s: &[u8]) -> Option<&[u8]> {
    let mut depth = 1usize;
    while depth > 0 {
        let rel = find_either_byte_swar(s, b'*', b'/')?;
        let (_, at_hit) = s.split_at_checked(rel)?;
        let (&c, after) = at_hit.split_first()?;
        if c == b'/' && after.first() == Some(&b'*') {
            depth = depth.saturating_add(1);
            let (_, next) = after.split_first()?;
            s = next;
        } else if c == b'*' && after.first() == Some(&b'/') {
            depth = depth.saturating_sub(1);
            let (_, next) = after.split_first()?;
            s = next;
        } else {
            s = after;
        }
    }
    Some(s)
}

/// Skips an escaped char/byte literal starting immediately after `'\'` (`after_bslash`).
fn skip_escaped_char_tail(after_bslash: &[u8]) -> Option<&[u8]> {
    let (&escaped, rest) = after_bslash.split_first()?;
    if escaped == b'\n' || escaped == b'\r' {
        return None;
    }
    let limit = rest.len().min(15);
    let window = rest.get(..limit)?;
    for (idx, &b) in window.iter().enumerate() {
        if b == b'\'' {
            return rest.get(idx.saturating_add(1)..);
        }
        if b == b'\n' || b == b'\r' {
            return None;
        }
    }
    None
}

enum CharOrLifetime<'a> {
    Char { rest: &'a [u8] },
    Lifetime { rest: &'a [u8], ident: &'a [u8] },
}

/// Skips a char literal (`'a'`, `'─'`, `'\''`, `'\u{...}'`) or lifetime (`'a`, `'static`, `'r#x`)
/// starting immediately after the opening `'` (`after_quote`).
fn skip_char_or_lifetime_tail(after_quote: &[u8]) -> Option<CharOrLifetime<'_>> {
    let (&next, rest) = after_quote.split_first()?;
    if next == b'\\' {
        return skip_escaped_char_tail(rest).map(|tail| CharOrLifetime::Char { rest: tail });
    }
    if next != b'\'' && next != b'\n' && next != b'\r' {
        if next < 0x80 {
            if let Some((&b'\'', tail)) = rest.split_first() {
                return Some(CharOrLifetime::Char { rest: tail });
            }
        } else if let Ok(s_utf8) = std::str::from_utf8(after_quote)
            && let Some(ch) = s_utf8.chars().next()
            && let Some((_, after_ch)) = after_quote.split_at_checked(ch.len_utf8())
            && let Some((&b'\'', tail)) = after_ch.split_first()
        {
            return Some(CharOrLifetime::Char { rest: tail });
        }
    }
    // Raw lifetime `'r#ident`
    if next == b'r'
        && let Some((&b'#', after_hash)) = rest.split_first()
        && let Some((&first_id, id_rest)) = after_hash.split_first()
        && is_ascii_ident_start(first_id)
    {
        let tail = skip_ident_cont_slice(id_rest);
        if tail.first().is_some_and(|&c| c == b'\'' || c >= 0x80) {
            return None;
        }
        let ident_len = after_hash.len().saturating_sub(tail.len());
        let ident = after_hash.get(..ident_len)?;
        if matches!(ident, b"_" | b"self" | b"super" | b"crate" | b"Self") {
            return None;
        }
        return Some(CharOrLifetime::Lifetime { rest: tail, ident });
    }
    // Standard lifetime `'ident`
    if is_ascii_ident_start(next) {
        let tail = skip_ident_cont_slice(rest);
        if tail.first().is_some_and(|&c| c == b'\'' || c >= 0x80) {
            return None;
        }
        let ident_len = after_quote.len().saturating_sub(tail.len());
        let ident = after_quote.get(..ident_len)?;
        return Some(CharOrLifetime::Lifetime { rest: tail, ident });
    }
    None
}

/// Skips a byte char literal `b'...'` starting immediately after `b'` (`after_quote`).
fn skip_byte_char_tail(after_quote: &[u8]) -> Option<&[u8]> {
    let (&next, rest) = after_quote.split_first()?;
    if next == b'\\' {
        return skip_escaped_char_tail(rest);
    }
    if next.is_ascii()
        && next != b'\''
        && next != b'\n'
        && next != b'\r'
        && let Some((&b'\'', tail)) = rest.split_first()
    {
        return Some(tail);
    }
    None
}

/// Single-pass, zero-allocation conservative lexical prefilter over Rust source code.
///
/// Returns `false` ONLY when the file is lexically well-formed (balanced `()`/`[]`/`{}`, closed
/// strings/comments/char literals, ASCII-only code tokens) and provably contains zero candidate
/// tokens for any rule enforced by [`NoDynVisitor`] (`dyn`, `downcast*`, `as_any*`,
/// `any::(Any|any|*|{)`, `include!`, `#[path]`, `#[cfg_attr(... path ...)]`).
///
/// Any candidate hit, raw-identifier attribute, shebang, BOM, non-ASCII code token, or lexical
/// anomaly returns `true`, delegating the file to exact `syn::parse_file` + [`NoDynVisitor`].
/// Workspace crates all compile under Rust edition 2024 where bare trait objects without `dyn`
/// are a hard `rustc` error (`E0782`).
#[expect(
    clippy::too_many_lines,
    reason = "single-pass zero-allocation Rust lexical state machine for conservative no-dyn prefiltering"
)]
fn may_contain_violation(src: &str) -> bool {
    let bytes = src.as_bytes();
    // Conservative fallback on UTF-8 BOM or Unix shebang `#!` (not `#![...]` inner attribute).
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return true;
    }
    if let Some(after_shebang) = bytes.strip_prefix(b"#!") {
        let mut ws = after_shebang;
        while let Some((&c, next)) = ws.split_first() {
            if is_ws_fast(c) {
                ws = next;
            } else {
                break;
            }
        }
        if ws.first() != Some(&b'[') {
            return true;
        }
    }

    let mut s = bytes;
    let mut delims = [0u8; PREFILTER_MAX_DELIM_DEPTH];
    let mut delim_depth = 0usize;
    let mut any_state = AnyPrefixState::None;
    let mut include_state = IncludeState::None;
    let mut hash_state = PrefilterHashState::None;
    let mut cfg_attr_bracket_depth: Option<usize> = None;
    let mut saw_any_colon_lt = false;
    let mut saw_capital_any = false;

    while !s.is_empty() {
        if any_state == AnyPrefixState::None
            && include_state == IncludeState::None
            && hash_state == PrefilterHashState::None
            && cfg_attr_bracket_depth.is_none()
        {
            while let Some((&c, next)) = s.split_first() {
                let cls = byte_class(c);
                if cls <= CLS_STATE_PUNCT {
                    s = next;
                } else if cls == CLS_BORING_ID {
                    let tail = skip_ident_cont_slice(next);
                    if tail.first().is_some_and(|&x| x >= 0x80) {
                        return true;
                    }
                    s = tail;
                } else {
                    break;
                }
            }
        }
        let Some((&b, rest)) = s.split_first() else {
            break;
        };
        match b {
            // ASCII Rust whitespace preserves token-pair state.
            b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c => {
                let mut cur = rest;
                while let Some((&c, next)) = cur.split_first() {
                    if is_ws_fast(c) {
                        cur = next;
                    } else {
                        break;
                    }
                }
                s = cur;
            }
            // Guaranteed-boring identifiers (cannot match any forbidden keyword or literal prefix).
            b'e'..=b'h' | b'j'..=b'o' | b'q' | b's'..=b'z' | b'B'..=b'Z' | b'_' => {
                let tail = skip_ident_cont_slice(rest);
                if tail.first().is_some_and(|&c| c >= 0x80) {
                    return true;
                }
                s = tail;
                any_state = AnyPrefixState::None;
                include_state = IncludeState::None;
                hash_state = PrefilterHashState::None;
            }
            b'p' if hash_state != PrefilterHashState::ExpectAttrHead
                && cfg_attr_bracket_depth.is_none() =>
            {
                let tail = skip_ident_cont_slice(rest);
                if tail.first().is_some_and(|&c| c >= 0x80) {
                    return true;
                }
                s = tail;
                any_state = AnyPrefixState::None;
                include_state = IncludeState::None;
                hash_state = PrefilterHashState::None;
            }
            // Numeric literals `0..=9` (skip identifier-like suffix such as `0x1f`, `10_usize`).
            b'0'..=b'9' => {
                s = skip_ident_cont_slice(rest);
                any_state = AnyPrefixState::None;
                include_state = IncludeState::None;
                hash_state = PrefilterHashState::None;
            }
            // Line & nested block comments preserve token-pair state.
            b'/' => match rest.split_first() {
                Some((&b'/', after_slash)) => {
                    s = find_byte_swar(after_slash, b'\n').map_or(&[], |rel| {
                        after_slash.get(rel.saturating_add(1)..).unwrap_or(&[])
                    });
                }
                Some((&b'*', after_star)) => {
                    let Some(tail) = skip_block_comment_tail(after_star) else {
                        return true;
                    };
                    s = tail;
                }
                _ => {
                    s = rest;
                    any_state = AnyPrefixState::None;
                    include_state = IncludeState::None;
                    hash_state = PrefilterHashState::None;
                }
            },
            // Standard string literal `"..."`.
            b'"' => {
                let Some(tail) = skip_quoted_string_tail(rest) else {
                    return true;
                };
                s = tail;
                any_state = AnyPrefixState::None;
                include_state = IncludeState::None;
                hash_state = PrefilterHashState::None;
            }
            // Char literal or lifetime `'...`.
            b'\'' => {
                let Some(token) = skip_char_or_lifetime_tail(rest) else {
                    return true;
                };
                match token {
                    CharOrLifetime::Char { rest: tail } => {
                        s = tail;
                        any_state = AnyPrefixState::None;
                        include_state = IncludeState::None;
                        hash_state = PrefilterHashState::None;
                    }
                    CharOrLifetime::Lifetime { rest: tail, ident } => {
                        if is_forbidden_prefilter_ident(ident) {
                            return true;
                        }
                        if ident == b"Any" {
                            saw_capital_any = true;
                        }
                        if cfg_attr_bracket_depth.is_some() && ident == b"path" {
                            return true;
                        }
                        s = tail;
                        any_state = if ident == b"any" {
                            AnyPrefixState::AnyIdent
                        } else {
                            AnyPrefixState::None
                        };
                        include_state = if ident == b"include" {
                            IncludeState::AfterInclude
                        } else {
                            IncludeState::None
                        };
                        hash_state = PrefilterHashState::None;
                    }
                }
            }
            // Special identifier starts & literal prefixes (`a`, `A`, `b`, `c`, `d`, `i`, `p`, `r`).
            b'a' | b'A' | b'b' | b'c' | b'd' | b'i' | b'p' | b'r' => {
                let mut ident_slice = s;
                let mut ident_rest = rest;
                if matches!(b, b'b' | b'c' | b'r') {
                    if b == b'b'
                        && let Some((&b'\'', after_quote)) = rest.split_first()
                    {
                        let Some(tail) = skip_byte_char_tail(after_quote) else {
                            return true;
                        };
                        s = tail;
                        any_state = AnyPrefixState::None;
                        include_state = IncludeState::None;
                        hash_state = PrefilterHashState::None;
                        continue;
                    }
                    if (b == b'b' || b == b'c')
                        && let Some((&b'"', after_quote)) = rest.split_first()
                    {
                        let Some(tail) = skip_quoted_string_tail(after_quote) else {
                            return true;
                        };
                        s = tail;
                        any_state = AnyPrefixState::None;
                        include_state = IncludeState::None;
                        hash_state = PrefilterHashState::None;
                        continue;
                    }
                    let raw_after_r = if b == b'r' {
                        Some(rest)
                    } else if let Some((&b'r', after_r)) = rest.split_first() {
                        Some(after_r)
                    } else {
                        None
                    };
                    if let Some(after_r) = raw_after_r {
                        match try_skip_raw_string_tail(after_r) {
                            Ok(Some(tail)) => {
                                s = tail;
                                any_state = AnyPrefixState::None;
                                include_state = IncludeState::None;
                                hash_state = PrefilterHashState::None;
                                continue;
                            }
                            Err(()) => return true,
                            Ok(None) => {}
                        }
                    }
                    if b == b'r'
                        && let Some((&b'#', after_hash)) = rest.split_first()
                        && let Some((&first_id, after_first)) = after_hash.split_first()
                        && is_ascii_ident_start(first_id)
                    {
                        if hash_state == PrefilterHashState::ExpectAttrHead {
                            return true;
                        }
                        ident_slice = after_hash;
                        ident_rest = after_first;
                    }
                }

                let tail = skip_ident_cont_slice(ident_rest);
                if tail.first().is_some_and(|&c| c >= 0x80) {
                    return true;
                }
                let ident_len = ident_slice.len().saturating_sub(tail.len());
                let ident = ident_slice.get(..ident_len).unwrap_or_default();
                s = tail;

                let mut next_any = AnyPrefixState::None;
                let mut next_include = IncludeState::None;
                match ident.first().copied().unwrap_or(0) {
                    b'd' => {
                        if matches!(
                            ident,
                            b"dyn" | b"downcast" | b"downcast_ref" | b"downcast_mut"
                        ) {
                            return true;
                        }
                    }
                    b'a' => {
                        if ident == b"any" {
                            if any_state == AnyPrefixState::AnyColon2 {
                                return true;
                            }
                            next_any = AnyPrefixState::AnyIdent;
                        } else if matches!(ident, b"as_any" | b"as_any_mut") {
                            return true;
                        }
                    }
                    b'A' => {
                        if ident == b"Any" {
                            if any_state == AnyPrefixState::AnyColon2 {
                                return true;
                            }
                            saw_capital_any = true;
                        }
                    }
                    b'i' if ident == b"include" => {
                        next_include = IncludeState::AfterInclude;
                    }
                    b'p' if (hash_state == PrefilterHashState::ExpectAttrHead
                        || cfg_attr_bracket_depth.is_some())
                        && ident == b"path" =>
                    {
                        return true;
                    }
                    b'c' if hash_state == PrefilterHashState::ExpectAttrHead
                        && cfg_attr_bracket_depth.is_none()
                        && ident == b"cfg_attr" =>
                    {
                        cfg_attr_bracket_depth = Some(delim_depth);
                    }
                    _ => {}
                }
                any_state = next_any;
                include_state = next_include;
                hash_state = PrefilterHashState::None;
            }
            // Opening delimiters.
            b'(' | b'[' | b'{' => {
                s = rest;
                if b == b'{' && any_state == AnyPrefixState::AnyColon2 {
                    return true;
                }
                let expected_close = match b {
                    b'(' => b')',
                    b'[' => b']',
                    _ => b'}',
                };
                let Some(slot) = delims.get_mut(delim_depth) else {
                    return true;
                };
                *slot = expected_close;
                delim_depth = delim_depth.saturating_add(1);
                hash_state = if b == b'['
                    && matches!(
                        hash_state,
                        PrefilterHashState::Hash | PrefilterHashState::HashBang
                    ) {
                    PrefilterHashState::ExpectAttrHead
                } else {
                    PrefilterHashState::None
                };
                any_state = AnyPrefixState::None;
                include_state = IncludeState::None;
            }
            // Closing delimiters.
            b')' | b']' | b'}' => {
                s = rest;
                let Some(prev_depth) = delim_depth.checked_sub(1) else {
                    return true;
                };
                delim_depth = prev_depth;
                if delims.get(delim_depth) != Some(&b) {
                    return true;
                }
                if cfg_attr_bracket_depth.is_some_and(|d| delim_depth < d) {
                    cfg_attr_bracket_depth = None;
                }
                any_state = AnyPrefixState::None;
                include_state = IncludeState::None;
                hash_state = PrefilterHashState::None;
            }
            b':' => {
                s = rest;
                any_state = match any_state {
                    AnyPrefixState::AnyIdent => AnyPrefixState::AnyColon1,
                    AnyPrefixState::AnyColon1 => AnyPrefixState::AnyColon2,
                    AnyPrefixState::None | AnyPrefixState::AnyColon2 => AnyPrefixState::None,
                };
                include_state = IncludeState::None;
                hash_state = PrefilterHashState::None;
            }
            b'!' => {
                s = rest;
                if include_state == IncludeState::AfterInclude {
                    return true;
                }
                hash_state = if hash_state == PrefilterHashState::Hash {
                    PrefilterHashState::HashBang
                } else {
                    PrefilterHashState::None
                };
                any_state = AnyPrefixState::None;
                include_state = IncludeState::None;
            }
            b'#' => {
                s = rest;
                hash_state = PrefilterHashState::Hash;
                any_state = AnyPrefixState::None;
                include_state = IncludeState::None;
            }
            b'*' => {
                s = rest;
                if any_state == AnyPrefixState::AnyColon2 {
                    return true;
                }
                any_state = AnyPrefixState::None;
                include_state = IncludeState::None;
                hash_state = PrefilterHashState::None;
            }
            b'<' => {
                s = rest;
                if any_state == AnyPrefixState::AnyColon2 {
                    saw_any_colon_lt = true;
                }
                any_state = AnyPrefixState::None;
                include_state = IncludeState::None;
                hash_state = PrefilterHashState::None;
            }
            0x80..=0xff => return true,
            _ => {
                s = rest;
                any_state = AnyPrefixState::None;
                include_state = IncludeState::None;
                hash_state = PrefilterHashState::None;
            }
        }
    }

    delim_depth != 0 || (saw_any_colon_lt && saw_capital_any)
}

fn check_source_syn(file: &Path, src: &str) -> Result<Vec<String>, String> {
    let parsed = syn::parse_file(src)
        .map_err(|e| format!("failed to parse Rust file {}: {e}", file.display()))?;
    let mut visitor = NoDynVisitor {
        file,
        violations: Vec::new(),
    };
    visitor.visit_file(&parsed);
    Ok(visitor
        .violations
        .into_iter()
        .map(|v| format!("{} [{}]: {}", v.file.display(), v.kind, v.detail))
        .collect())
}

fn check_source(file: &Path, src: &str) -> Result<Vec<String>, String> {
    if !may_contain_violation(src) {
        return Ok(Vec::new());
    }
    check_source_syn(file, src)
}

fn reject_symlink_dir(path: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "symlink forbidden in source tree: {}",
                    path.display()
                ));
            }
            Ok(meta.is_dir())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("metadata error at {}: {e}", path.display())),
    }
}

#[derive(Deserialize)]
struct DepTableSpec {
    path: Option<String>,
    workspace: Option<bool>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum DepSpec {
    Version(String),
    Table(DepTableSpec),
}

#[derive(Default, Deserialize)]
struct DepTables {
    #[serde(default)]
    dependencies: HashMap<String, DepSpec>,
    #[serde(default, rename = "dev-dependencies")]
    dev_dependencies: HashMap<String, DepSpec>,
    #[serde(default, rename = "build-dependencies")]
    build_dependencies: HashMap<String, DepSpec>,
}

#[derive(Deserialize)]
struct RootCargoManifest {
    package: Option<IgnoredAny>,
    patch: Option<IgnoredAny>,
    replace: Option<IgnoredAny>,
    workspace: Option<RootWorkspaceSection>,
}

#[derive(Deserialize)]
struct RootWorkspaceSection {
    members: Option<Vec<String>>,
    #[serde(default)]
    exclude: Vec<String>,
    #[serde(default)]
    dependencies: HashMap<String, DepSpec>,
}

#[derive(Deserialize)]
struct MemberCargoManifest {
    workspace: Option<IgnoredAny>,
    package: Option<MemberPackageSection>,
    #[serde(flatten)]
    deps: DepTables,
    #[serde(default)]
    target: HashMap<String, DepTables>,
}

#[derive(Deserialize)]
struct MemberPackageSection {
    name: Option<String>,
    workspace: Option<IgnoredAny>,
}

enum WsDepTarget {
    NonPath,
    Path(PathBuf),
    InvalidPath,
}

fn is_plain_relative_member(member: &str) -> bool {
    !member.is_empty()
        && !member
            .bytes()
            .any(|b| matches!(b, b'*' | b'?' | b'[' | b']' | b'{' | b'}' | b'\\'))
        && Path::new(member)
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
        && Path::new(member).components().next().is_some()
}

fn member_may_match_exclude(member: &str, exclude: &[&str]) -> bool {
    for &pat in exclude {
        let prefix = pat.strip_suffix("/*").unwrap_or(pat);
        if prefix.contains(['*', '?', '[', ']', '{', '}']) {
            return true;
        }
        if member == prefix
            || member
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('/'))
        {
            return true;
        }
    }
    false
}

fn resolve_dep_path(base_dir: &Path, rel: &str) -> Option<PathBuf> {
    if rel.is_empty() {
        return None;
    }
    let candidate = base_dir.join(rel);
    if Path::new(rel)
        .components()
        .all(|c| matches!(c, Component::Normal(_)))
    {
        Some(candidate)
    } else {
        fs::canonicalize(candidate).ok()
    }
}

fn dep_tables_stay_in_members(
    tables: &DepTables,
    member_dir: &Path,
    known_members: &HashSet<PathBuf>,
    ws_deps: &HashMap<String, WsDepTarget>,
) -> bool {
    for deps in [
        &tables.dependencies,
        &tables.dev_dependencies,
        &tables.build_dependencies,
    ] {
        for (dep_key, spec) in deps {
            let DepSpec::Table(tbl) = spec else {
                if matches!(spec, DepSpec::Version(v) if v.is_empty()) {
                    return false;
                }
                continue;
            };
            if let Some(rel) = tbl.path.as_deref()
                && !resolve_dep_path(member_dir, rel).is_some_and(|p| known_members.contains(&p))
            {
                return false;
            }
            if let Some(ws_flag) = tbl.workspace {
                if !ws_flag {
                    return false;
                }
                match ws_deps.get(dep_key) {
                    Some(WsDepTarget::NonPath) => {}
                    Some(WsDepTarget::Path(p)) if known_members.contains(p) => {}
                    Some(WsDepTarget::Path(_) | WsDepTarget::InvalidPath) | None => return false,
                }
            }
        }
    }
    true
}

fn is_regular_non_symlink_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| !meta.file_type().is_symlink() && meta.is_file())
}

fn resolve_member_dir_no_symlinks(
    canon_root: &Path,
    member: &str,
    verified_parents: &mut Vec<PathBuf>,
) -> Option<PathBuf> {
    let mut cur = canon_root.to_path_buf();
    let mut comps = Path::new(member).components().peekable();
    while let Some(comp) = comps.next() {
        let Component::Normal(seg) = comp else {
            return None;
        };
        cur.push(seg);
        let has_more = comps.peek().is_some();
        if has_more && verified_parents.iter().any(|p| p == &cur) {
            continue;
        }
        let meta = fs::symlink_metadata(&cur).ok()?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return None;
        }
        if has_more {
            verified_parents.push(cur.clone());
        }
    }
    Some(cur)
}

const fn is_toml_bare_key_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

#[inline]
fn is_valid_bare_key(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(is_toml_bare_key_byte)
}

#[inline]
fn trim_toml_ws(s: &str) -> &str {
    s.trim_matches([' ', '\t'])
}

#[inline]
fn is_valid_toml_comment(comment: &str) -> bool {
    comment
        .bytes()
        .all(|b| b == b'\t' || (b >= 0x20 && b != 0x7f))
}

#[inline]
fn has_valid_toml_trailing(rest: &str) -> bool {
    let trimmed = trim_toml_ws(rest);
    trimmed.is_empty() || trimmed.strip_prefix('#').is_some_and(is_valid_toml_comment)
}

/// Yields the next non-empty, non-comment trimmed line (`Ok(Some(line))`), EOF (`Ok(None)`), or
/// `Err(())` on standalone `\r` or invalid comment bytes.
fn next_toml_content_line<'a>(rest: &mut &'a str) -> Result<Option<&'a str>, ()> {
    while !rest.is_empty() {
        let cur = *rest;
        let (line, next) = match cur.as_bytes().iter().position(|&b| b == b'\n') {
            Some(nl) => {
                let raw_line = cur.get(..nl).ok_or(())?;
                (
                    raw_line.strip_suffix('\r').unwrap_or(raw_line),
                    cur.get(nl.saturating_add(1)..).ok_or(())?,
                )
            }
            None => (cur, ""),
        };
        if line.as_bytes().contains(&b'\r') {
            return Err(());
        }
        *rest = next;
        let trimmed = trim_toml_ws(line);
        if trimmed.is_empty() {
            continue;
        }
        if let Some(comment) = trimmed.strip_prefix('#') {
            if !is_valid_toml_comment(comment) {
                return Err(());
            }
            continue;
        }
        return Ok(Some(trimmed));
    }
    Ok(None)
}

#[inline]
fn scan_plain_quoted(s: &str, quote: u8) -> Option<(&str, &str)> {
    let rest = s.strip_prefix(char::from(quote))?;
    for (idx, &b) in rest.as_bytes().iter().enumerate() {
        if b == quote {
            return Some((rest.get(..idx)?, rest.get(idx.saturating_add(1)..)?));
        }
        if b < 0x20 || b == 0x7f || (quote == b'"' && b == b'\\') {
            return None;
        }
    }
    None
}

#[inline]
fn scan_bool_token(s: &str) -> Option<(bool, &str)> {
    let (val, after) = s
        .strip_prefix("true")
        .map(|r| (true, r))
        .or_else(|| s.strip_prefix("false").map(|r| (false, r)))?;
    after
        .as_bytes()
        .first()
        .is_none_or(|&b| !is_toml_bare_key_byte(b))
        .then_some((val, after))
}

#[inline]
fn scan_simple_scalar(s: &str) -> Option<&str> {
    if let Some(&b @ (b'"' | b'\'')) = s.as_bytes().first() {
        return scan_plain_quoted(s, b).map(|(_, after)| after);
    }
    if let Some((_, after)) = scan_bool_token(s) {
        return Some(after);
    }
    let rest = s.strip_prefix('-').unwrap_or(s);
    let end = rest
        .as_bytes()
        .iter()
        .position(|&b| !b.is_ascii_digit())
        .unwrap_or(rest.len());
    let digits = rest.get(..end)?;
    if digits.is_empty() || (digits.len() > 1 && digits.starts_with('0')) {
        return None;
    }
    let total = end.saturating_add(usize::from(rest.len() != s.len()));
    let _ = s.get(..total)?.parse::<i64>().ok()?;
    let after = s.get(total..)?;
    after
        .as_bytes()
        .first()
        .is_none_or(|&b| !is_toml_bare_key_byte(b) && b != b'.')
        .then_some(after)
}

fn scan_plain_array<'a>(
    first_val: &'a str,
    mut rest: Option<&'a str>,
    mut collect_strings: Option<&mut Vec<&'a str>>,
) -> Option<(&'a str, &'a str)> {
    let mut cur = first_val.strip_prefix('[')?;
    let mut expect_comma = false;
    loop {
        cur = trim_toml_ws(cur);
        if cur.is_empty() || cur.starts_with('#') {
            let rem = rest.as_mut()?;
            if cur
                .strip_prefix('#')
                .is_some_and(|c| !is_valid_toml_comment(c))
            {
                return None;
            }
            cur = next_toml_content_line(rem).ok()??;
            continue;
        }
        if let Some(after_close) = cur.strip_prefix(']') {
            return Some((after_close, rest.unwrap_or("")));
        }
        if expect_comma {
            cur = cur.strip_prefix(',')?;
            expect_comma = false;
            continue;
        }
        if let Some(vec) = collect_strings.as_deref_mut() {
            let (item, after) = scan_plain_quoted(cur, b'"')?;
            vec.push(item);
            cur = after;
        } else {
            cur = scan_simple_scalar(cur)?;
        }
        expect_comma = true;
    }
}

#[inline]
fn push_unique_str<'a, const N: usize>(
    seen: &mut [&'a str; N],
    len: &mut usize,
    item: &'a str,
) -> bool {
    if seen.get(..*len).is_none_or(|s| s.contains(&item)) {
        return false;
    }
    let Some(slot) = seen.get_mut(*len) else {
        return false;
    };
    *slot = item;
    *len = len.saturating_add(1);
    true
}

/// Scans a single-line flat TOML inline table `{ k = v, ... }` with duplicate-key rejection,
/// returning `(path, workspace, trailing_slice)`.
fn scan_dep_inline_table(val: &str) -> Option<(Option<&str>, Option<bool>, &str)> {
    let mut cur = val.strip_prefix('{')?;
    let (mut path, mut workspace) = (None, None);
    let mut seen = [""; 16];
    let mut seen_len = 0_usize;
    let mut expect_comma = false;
    loop {
        cur = trim_toml_ws(cur);
        if let Some(after) = cur.strip_prefix('}') {
            return Some((path, workspace, after));
        }
        if expect_comma {
            cur = trim_toml_ws(cur.strip_prefix(',')?);
            if cur.starts_with('}') {
                return None;
            }
        }
        let (key, v) = split_toml_kv(cur)?;
        if !is_valid_bare_key(key) || !push_unique_str(&mut seen, &mut seen_len, key) {
            return None;
        }
        cur = match key {
            "path" => {
                let (p, after) = scan_plain_quoted(v, b'"')?;
                path = Some(p);
                after
            }
            "workspace" => {
                let (ws, after) = scan_bool_token(v)?;
                workspace = Some(ws);
                after
            }
            _ if v.starts_with('[') => scan_plain_array(v, None, None)?.0,
            _ => scan_simple_scalar(v)?,
        };
        expect_comma = true;
    }
}

fn skip_simple_toml_value<'a>(val: &'a str, rest: &'a str) -> Option<&'a str> {
    if val.starts_with('[') {
        let (after, next_rest) = scan_plain_array(val, Some(rest), None)?;
        return has_valid_toml_trailing(after).then_some(next_rest);
    }
    if val.starts_with('{') {
        return has_valid_toml_trailing(scan_dep_inline_table(val)?.2).then_some(rest);
    }
    has_valid_toml_trailing(scan_simple_scalar(val)?).then_some(rest)
}

#[inline]
fn split_toml_kv(trimmed: &str) -> Option<(&str, &str)> {
    let (k, v) = trimmed.split_once('=')?;
    Some((trim_toml_ws(k), trim_toml_ws(v)))
}

#[inline]
fn skip_ignored_kv<'a, const N: usize>(
    key: &'a str,
    val: &'a str,
    rest: &'a str,
    seen: &mut [&'a str; N],
    seen_len: &mut usize,
) -> Option<&'a str> {
    let first_seg = key.split('.').next().unwrap_or("");
    if !key.split('.').all(is_valid_bare_key) || !push_unique_str(seen, seen_len, first_seg) {
        return None;
    }
    skip_simple_toml_value(val, rest)
}

fn parse_table_header(trimmed: &str) -> Option<&str> {
    let rest = trimmed.strip_prefix('[')?;
    if rest.starts_with('[') {
        return None;
    }
    let mut quote: Option<u8> = None;
    for (i, &b) in rest.as_bytes().iter().enumerate() {
        if let Some(q) = quote {
            if b == q {
                quote = None;
            } else if b < 0x20 || b == 0x7f || (q == b'"' && b == b'\\') {
                return None;
            }
        } else if matches!(b, b'\'' | b'"') {
            quote = Some(b);
        } else if b == b']' {
            let inner = trim_toml_ws(rest.get(..i)?);
            return (has_valid_toml_trailing(rest.get(i.saturating_add(1)..)?)
                && !inner.is_empty())
            .then_some(inner);
        } else if b == b'[' {
            return None;
        }
    }
    None
}

fn read_non_symlink_manifest<'a, const N: usize>(
    path: &Path,
    stack: &'a mut [u8; N],
    heap: &'a mut String,
) -> Option<&'a str> {
    if !is_regular_non_symlink_file(path) {
        return None;
    }
    let mut file = File::open(path).ok()?;
    let mut len = 0_usize;
    while len < N {
        match file.read(stack.get_mut(len..)?) {
            Ok(0) => return core::str::from_utf8(stack.get(..len)?).ok(),
            Ok(n) => len = len.saturating_add(n),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
    }
    let mut buf = Vec::with_capacity(N.saturating_mul(2));
    buf.extend_from_slice(stack);
    file.read_to_end(&mut buf).ok()?;
    *heap = String::from_utf8(buf).ok()?;
    Some(heap.as_str())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MemberSection {
    None,
    Package,
    Deps,
    Ignored,
}

fn classify_member_section(header: &str) -> Option<MemberSection> {
    match header {
        "package" => Some(MemberSection::Package),
        "dependencies" | "dev-dependencies" | "build-dependencies" => Some(MemberSection::Deps),
        "features" | "lib" | "lints" => Some(MemberSection::Ignored),
        _ => {
            let after_tgt = header.strip_prefix("target.")?;
            let after_cfg = if let Some(q @ (b'\'' | b'"')) = after_tgt.as_bytes().first().copied()
            {
                scan_plain_quoted(after_tgt, q)?.1
            } else {
                let dot = after_tgt.find('.')?;
                is_valid_bare_key(after_tgt.get(..dot)?).then_some(after_tgt.get(dot..)?)?
            };
            matches!(
                after_cfg,
                ".dependencies" | ".dev-dependencies" | ".build-dependencies"
            )
            .then_some(MemberSection::Deps)
        }
    }
}

fn check_ws_dep_allowed(
    dep_key: &str,
    known_members: &HashSet<PathBuf>,
    ws_deps: &HashMap<String, WsDepTarget>,
) -> bool {
    match ws_deps.get(dep_key) {
        Some(WsDepTarget::NonPath) => true,
        Some(WsDepTarget::Path(p)) => known_members.contains(p),
        Some(WsDepTarget::InvalidPath) | None => false,
    }
}

fn validate_member_dep_line<'a>(
    key: &'a str,
    val: &str,
    dir: &Path,
    known_members: &HashSet<PathBuf>,
    ws_deps: &HashMap<String, WsDepTarget>,
    seen: &mut [&'a str; 64],
    seen_len: &mut usize,
) -> Option<bool> {
    if let Some(dep_key) = key.strip_suffix(".workspace") {
        if !is_valid_bare_key(dep_key) || !push_unique_str(seen, seen_len, dep_key) {
            return None;
        }
        let (ws_flag, after) = scan_bool_token(val)?;
        return has_valid_toml_trailing(after)
            .then_some(ws_flag && check_ws_dep_allowed(dep_key, known_members, ws_deps));
    }
    if !is_valid_bare_key(key) || !push_unique_str(seen, seen_len, key) {
        return None;
    }
    if val.starts_with('"') {
        let (ver, after) = scan_plain_quoted(val, b'"')?;
        return has_valid_toml_trailing(after).then_some(!ver.is_empty());
    }
    if val.starts_with('{') {
        let (path_opt, ws_opt, after) = scan_dep_inline_table(val)?;
        if !has_valid_toml_trailing(after) {
            return None;
        }
        let path_ok = path_opt.is_none_or(|rel| {
            resolve_dep_path(dir, rel).is_some_and(|p| known_members.contains(&p))
        });
        let ws_ok =
            ws_opt.is_none_or(|flag| flag && check_ws_dep_allowed(key, known_members, ws_deps));
        return Some(path_ok && ws_ok);
    }
    None
}

enum FastParse<T> {
    Ready(Option<T>),
    Fallback,
}

fn try_validate_member_manifest_fast(
    raw: &str,
    dir: &Path,
    known_members: &HashSet<PathBuf>,
    ws_deps: &HashMap<String, WsDepTarget>,
) -> FastParse<String> {
    let mut section = MemberSection::None;
    let mut pkg_name: Option<&str> = None;
    let mut seen_sections = [""; 24];
    let mut seen_sec_len = 0_usize;
    let mut seen_keys = [""; 64];
    let mut seen_key_len = 0_usize;
    let mut policy_ok = true;
    let mut rest = raw;

    loop {
        let trimmed = match next_toml_content_line(&mut rest) {
            Ok(Some(line)) => line,
            Ok(None) => break,
            Err(()) => return FastParse::Fallback,
        };
        if let Some(inner_rest) = trimmed.strip_prefix("[[") {
            let Some((hdr, after)) = inner_rest.split_once("]]") else {
                return FastParse::Fallback;
            };
            if !has_valid_toml_trailing(after)
                || !matches!(trim_toml_ws(hdr), "bin" | "test" | "bench" | "example")
            {
                return FastParse::Fallback;
            }
            section = MemberSection::Ignored;
            seen_key_len = 0;
            continue;
        }
        if trimmed.starts_with('[') {
            let Some(header) = parse_table_header(trimmed) else {
                return FastParse::Fallback;
            };
            let Some(next_sec) = classify_member_section(header) else {
                return FastParse::Fallback;
            };
            if !push_unique_str(&mut seen_sections, &mut seen_sec_len, header) {
                return FastParse::Fallback;
            }
            section = next_sec;
            seen_key_len = 0;
            continue;
        }
        let Some((key, val)) = split_toml_kv(trimmed) else {
            return FastParse::Fallback;
        };
        match section {
            MemberSection::None => return FastParse::Fallback,
            MemberSection::Package if key == "name" => {
                if !push_unique_str(&mut seen_keys, &mut seen_key_len, "name") {
                    return FastParse::Fallback;
                }
                let Some((name, after)) = scan_plain_quoted(val, b'"') else {
                    return FastParse::Fallback;
                };
                if !has_valid_toml_trailing(after) {
                    return FastParse::Fallback;
                }
                pkg_name = Some(name);
            }
            MemberSection::Package if key == "workspace" || key.starts_with("workspace.") => {
                return FastParse::Fallback;
            }
            MemberSection::Package | MemberSection::Ignored => {
                let Some(next_r) =
                    skip_ignored_kv(key, val, rest, &mut seen_keys, &mut seen_key_len)
                else {
                    return FastParse::Fallback;
                };
                rest = next_r;
            }
            MemberSection::Deps => {
                let Some(ok) = validate_member_dep_line(
                    key,
                    val,
                    dir,
                    known_members,
                    ws_deps,
                    &mut seen_keys,
                    &mut seen_key_len,
                ) else {
                    return FastParse::Fallback;
                };
                policy_ok &= ok;
            }
        }
    }

    FastParse::Ready(
        policy_ok
            .then_some(())
            .and_then(|()| pkg_name.filter(|n| !n.is_empty()).map(String::from)),
    )
}

fn validate_member_manifest_str(
    raw: &str,
    dir: &Path,
    known_members: &HashSet<PathBuf>,
    ws_deps: &HashMap<String, WsDepTarget>,
) -> Option<String> {
    if let FastParse::Ready(res) =
        try_validate_member_manifest_fast(raw, dir, known_members, ws_deps)
    {
        return res;
    }
    let parsed: MemberCargoManifest = toml::from_str(raw).ok()?;
    let pkg = parsed.workspace.is_none().then_some(parsed.package)??;
    let name = pkg.workspace.is_none().then_some(pkg.name)??;
    (!name.is_empty()
        && dep_tables_stay_in_members(&parsed.deps, dir, known_members, ws_deps)
        && parsed
            .target
            .values()
            .all(|tgt| dep_tables_stay_in_members(tgt, dir, known_members, ws_deps)))
    .then_some(name)
}

fn validate_member_manifest(
    dir: &Path,
    known_members: &HashSet<PathBuf>,
    ws_deps: &HashMap<String, WsDepTarget>,
) -> Option<String> {
    let manifest_path = dir.join("Cargo.toml");
    let mut stack = [0_u8; 4_096];
    let mut heap = String::new();
    let raw = read_non_symlink_manifest(&manifest_path, &mut stack, &mut heap)?;
    validate_member_manifest_str(raw, dir, known_members, ws_deps)
}

struct DirectWorkspacePlan {
    canon_root: PathBuf,
    member_dirs: Vec<PathBuf>,
    known_members: HashSet<PathBuf>,
    ws_deps: HashMap<String, WsDepTarget>,
}

type FastRootFields<'a> = (Vec<&'a str>, Vec<&'a str>, HashMap<String, WsDepTarget>);

#[derive(Clone, Copy, PartialEq, Eq)]
enum RootSection {
    None,
    Workspace,
    WorkspaceDeps,
    Ignored,
}

fn parse_root_ws_dep_value(val: &str, canon_root: &Path) -> Option<WsDepTarget> {
    if val.starts_with('"') {
        let (_, after) = scan_plain_quoted(val, b'"')?;
        return has_valid_toml_trailing(after).then_some(WsDepTarget::NonPath);
    }
    let (path_opt, _, after) = scan_dep_inline_table(val)?;
    has_valid_toml_trailing(after).then(|| {
        path_opt.map_or(WsDepTarget::NonPath, |rel| {
            resolve_dep_path(canon_root, rel).map_or(WsDepTarget::InvalidPath, WsDepTarget::Path)
        })
    })
}

fn try_parse_root_manifest_fast<'a>(
    raw: &'a str,
    canon_root: &Path,
) -> FastParse<FastRootFields<'a>> {
    let mut section = RootSection::None;
    let mut seen_sections = [""; 24];
    let mut seen_sec_len = 0_usize;
    let mut seen_keys = [""; 64];
    let mut seen_key_len = 0_usize;
    let mut members: Option<Vec<&'a str>> = None;
    let mut exclude: Vec<&'a str> = Vec::new();
    let mut ws_deps: HashMap<String, WsDepTarget> = HashMap::with_capacity(128);
    let mut rest = raw;

    loop {
        let trimmed = match next_toml_content_line(&mut rest) {
            Ok(Some(line)) => line,
            Ok(None) => break,
            Err(()) => return FastParse::Fallback,
        };
        if trimmed.starts_with('[') {
            let Some(header) = parse_table_header(trimmed) else {
                return FastParse::Fallback;
            };
            let next_sec = match header {
                "workspace" => RootSection::Workspace,
                "workspace.dependencies" => RootSection::WorkspaceDeps,
                "workspace.package" => RootSection::Ignored,
                _ if header.starts_with("workspace.lints.")
                    || header.starts_with("workspace.metadata.")
                    || header.starts_with("profile.") =>
                {
                    RootSection::Ignored
                }
                _ => return FastParse::Fallback,
            };
            if !push_unique_str(&mut seen_sections, &mut seen_sec_len, header) {
                return FastParse::Fallback;
            }
            section = next_sec;
            seen_key_len = 0;
            continue;
        }
        let Some((key, val)) = split_toml_kv(trimmed) else {
            return FastParse::Fallback;
        };
        match section {
            RootSection::None => return FastParse::Fallback,
            RootSection::Workspace if key == "members" => {
                if !push_unique_str(&mut seen_keys, &mut seen_key_len, "members") {
                    return FastParse::Fallback;
                }
                let mut parsed = Vec::with_capacity(32);
                let Some((after, next_r)) = scan_plain_array(val, Some(rest), Some(&mut parsed))
                else {
                    return FastParse::Fallback;
                };
                if !has_valid_toml_trailing(after) {
                    return FastParse::Fallback;
                }
                members = Some(parsed);
                rest = next_r;
            }
            RootSection::Workspace if key == "exclude" => {
                if !push_unique_str(&mut seen_keys, &mut seen_key_len, "exclude") {
                    return FastParse::Fallback;
                }
                let Some((after, next_r)) = scan_plain_array(val, Some(rest), Some(&mut exclude))
                else {
                    return FastParse::Fallback;
                };
                if !has_valid_toml_trailing(after) {
                    return FastParse::Fallback;
                }
                rest = next_r;
            }
            RootSection::Workspace if key == "dependencies" || key.starts_with("dependencies.") => {
                return FastParse::Fallback;
            }
            RootSection::Workspace | RootSection::Ignored => {
                let Some(next_r) =
                    skip_ignored_kv(key, val, rest, &mut seen_keys, &mut seen_key_len)
                else {
                    return FastParse::Fallback;
                };
                rest = next_r;
            }
            RootSection::WorkspaceDeps => {
                if !is_valid_bare_key(key) || ws_deps.contains_key(key) {
                    return FastParse::Fallback;
                }
                let Some(target) = parse_root_ws_dep_value(val, canon_root) else {
                    return FastParse::Fallback;
                };
                ws_deps.insert(String::from(key), target);
            }
        }
    }

    FastParse::Ready(members.map(|m| (m, exclude, ws_deps)))
}

fn build_plan_from_parsed(
    canon_root: PathBuf,
    members: &[&str],
    exclude: &[&str],
    ws_deps: HashMap<String, WsDepTarget>,
) -> Option<DirectWorkspacePlan> {
    if members.is_empty() {
        return None;
    }
    let mut member_dirs = Vec::with_capacity(members.len());
    let mut known_members = HashSet::with_capacity(members.len());
    let mut verified_parents = Vec::with_capacity(4);
    for &member in members {
        if !is_plain_relative_member(member) || member_may_match_exclude(member, exclude) {
            return None;
        }
        let dir = resolve_member_dir_no_symlinks(&canon_root, member, &mut verified_parents)?;
        if !known_members.insert(dir.clone()) {
            return None;
        }
        member_dirs.push(dir);
    }
    Some(DirectWorkspacePlan {
        canon_root,
        member_dirs,
        known_members,
        ws_deps,
    })
}

fn parse_root_manifest_str(raw: &str, canon_root: &Path) -> Option<DirectWorkspacePlan> {
    if let FastParse::Ready(parsed_opt) = try_parse_root_manifest_fast(raw, canon_root) {
        let (members, exclude, ws_deps) = parsed_opt?;
        return build_plan_from_parsed(canon_root.to_path_buf(), &members, &exclude, ws_deps);
    }
    let root_manifest: RootCargoManifest = toml::from_str(raw).ok()?;
    if root_manifest.package.is_some()
        || root_manifest.patch.is_some()
        || root_manifest.replace.is_some()
    {
        return None;
    }
    let workspace = root_manifest.workspace?;
    let members = workspace.members?;
    let member_refs: Vec<&str> = members.iter().map(String::as_str).collect();
    let exclude_refs: Vec<&str> = workspace.exclude.iter().map(String::as_str).collect();
    let mut ws_deps: HashMap<String, WsDepTarget> =
        HashMap::with_capacity(workspace.dependencies.len());
    for (dep_key, spec) in workspace.dependencies {
        let target = match spec {
            DepSpec::Version(_) => WsDepTarget::NonPath,
            DepSpec::Table(tbl) => tbl.path.as_deref().map_or(WsDepTarget::NonPath, |rel| {
                resolve_dep_path(canon_root, rel)
                    .map_or(WsDepTarget::InvalidPath, WsDepTarget::Path)
            }),
        };
        ws_deps.insert(dep_key, target);
    }
    build_plan_from_parsed(
        canon_root.to_path_buf(),
        &member_refs,
        &exclude_refs,
        ws_deps,
    )
}

fn parse_direct_workspace_plan(workspace_root: &Path) -> Option<DirectWorkspacePlan> {
    let canon_root = fs::canonicalize(workspace_root).ok()?;
    let root_manifest_path = canon_root.join("Cargo.toml");
    let mut stack = [0_u8; 14_336];
    let mut heap = String::new();
    let root_raw = read_non_symlink_manifest(&root_manifest_path, &mut stack, &mut heap)?;
    parse_root_manifest_str(root_raw, &canon_root)
}

enum DirectDiscoveryOutcome {
    Fallback,
    Err(String),
    Ready {
        package_count: usize,
        rs_files: Vec<(PathBuf, u64)>,
    },
}

enum MemberScanOutcome {
    Fallback,
    Err(String),
    Ok {
        name: String,
        dir: PathBuf,
        files: Vec<(PathBuf, u64)>,
    },
}

fn scan_member_dir_direct(dir: &Path, plan: &DirectWorkspacePlan) -> MemberScanOutcome {
    let Some(name) = validate_member_manifest(dir, &plan.known_members, &plan.ws_deps) else {
        return MemberScanOutcome::Fallback;
    };
    if name == "xtask" {
        return MemberScanOutcome::Ok {
            name,
            dir: dir.to_path_buf(),
            files: Vec::new(),
        };
    }
    let mut files = Vec::new();
    match collect_rs_files(dir, 0, &mut files) {
        Ok(()) => MemberScanOutcome::Ok {
            name,
            dir: dir.to_path_buf(),
            files,
        },
        Err(e) => MemberScanOutcome::Err(e),
    }
}

/// Validates all member `Cargo.toml` manifests and walks their `.rs` files in a single parallel
/// pass, returning `DirectDiscoveryOutcome::Fallback` whenever any manifest needs `cargo metadata`.
fn discover_first_party_files_direct(workspace_root: &Path) -> DirectDiscoveryOutcome {
    let Some(plan) = parse_direct_workspace_plan(workspace_root) else {
        return DirectDiscoveryOutcome::Fallback;
    };
    let member_dirs = plan.member_dirs.as_slice();
    let workers = thread::available_parallelism()
        .map_or(1, NonZeroUsize::get)
        .min(6)
        .min(member_dirs.len().max(1));
    let next_idx = AtomicUsize::new(0);

    let run_worker = || {
        let mut local = Vec::new();
        loop {
            let idx = next_idx.fetch_add(1, Ordering::Relaxed);
            let Some(dir) = member_dirs.get(idx) else {
                break;
            };
            local.push(scan_member_dir_direct(dir, &plan));
        }
        local
    };

    let batches = thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers.saturating_sub(1));
        for _ in 0..workers.saturating_sub(1) {
            if let Ok(handle) = thread::Builder::new().spawn_scoped(scope, run_worker) {
                handles.push(handle);
            }
        }
        let mut out = Vec::with_capacity(handles.len().saturating_add(1));
        out.push(run_worker());
        for handle in handles {
            match handle.join() {
                Ok(batch) => out.push(batch),
                Err(_) => out.push(vec![MemberScanOutcome::Err(String::from(
                    "first-party discovery worker panicked",
                ))]),
            }
        }
        out
    });

    let mut seen_names = HashSet::with_capacity(member_dirs.len());
    let mut active_dirs = Vec::with_capacity(member_dirs.len());
    let mut rs_files = Vec::with_capacity(512);
    for batch in batches {
        for item in batch {
            match item {
                MemberScanOutcome::Fallback => return DirectDiscoveryOutcome::Fallback,
                MemberScanOutcome::Err(e) => return DirectDiscoveryOutcome::Err(e),
                MemberScanOutcome::Ok {
                    name,
                    dir,
                    mut files,
                } => {
                    if !seen_names.insert(name.clone()) {
                        return DirectDiscoveryOutcome::Fallback;
                    }
                    if name != "xtask" {
                        active_dirs.push(dir);
                        rs_files.append(&mut files);
                    }
                }
            }
        }
    }

    for parent in ["crates", "bins", "examples"] {
        if let Err(e) = reject_symlink_dir(&plan.canon_root.join(parent)) {
            return DirectDiscoveryOutcome::Err(e);
        }
    }

    let examples_dir = plan.canon_root.join("examples").join("rust");
    if !active_dirs.iter().any(|d| d == &examples_dir) {
        match reject_symlink_dir(&examples_dir) {
            Ok(true) => {
                if let Err(e) = collect_rs_files(&examples_dir, 0, &mut rs_files) {
                    return DirectDiscoveryOutcome::Err(e);
                }
                active_dirs.push(examples_dir);
            }
            Ok(false) => {}
            Err(e) => return DirectDiscoveryOutcome::Err(e),
        }
    }

    DirectDiscoveryOutcome::Ready {
        package_count: active_dirs.len(),
        rs_files,
    }
}

fn workspace_first_party_dirs_via_cargo(workspace_root: &Path) -> Result<Vec<PathBuf>, String> {
    let output = Command::new("cargo")
        .args(["metadata", "--no-deps", "--locked", "--format-version", "1"])
        .current_dir(workspace_root)
        .output()
        .map_err(|e| format!("failed executing `cargo metadata --no-deps --locked`: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "`cargo metadata --no-deps --locked` failed:\n{stderr}"
        ));
    }
    let meta: Value = serde_json::from_slice(&output.stdout)
        .map_err(|e| format!("failed parsing cargo metadata JSON: {e}"))?;
    let packages = meta
        .get("packages")
        .and_then(Value::as_array)
        .ok_or_else(|| "cargo metadata missing `packages` array".to_owned())?;

    let mut dirs = Vec::new();
    for pkg in packages {
        let Some(name) = pkg.get("name").and_then(Value::as_str) else {
            continue;
        };
        if name == "xtask" {
            continue;
        }
        let Some(manifest_path) = pkg.get("manifest_path").and_then(Value::as_str) else {
            continue;
        };
        if let Some(pkg_dir) = Path::new(manifest_path).parent() {
            dirs.push(pkg_dir.to_path_buf());
        }
    }
    Ok(dirs)
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "binary-crate private module cannot use pub without triggering unreachable_pub"
)]
pub(crate) fn run(workspace_root: &Path) -> Result<String, String> {
    let (package_count, mut rs_files) = match discover_first_party_files_direct(workspace_root) {
        DirectDiscoveryOutcome::Ready {
            package_count,
            rs_files,
        } => (package_count, rs_files),
        DirectDiscoveryOutcome::Err(e) => return Err(e),
        DirectDiscoveryOutcome::Fallback => {
            let mut member_dirs = workspace_first_party_dirs_via_cargo(workspace_root)?;
            let examples_dir = workspace_root.join("examples").join("rust");
            if !member_dirs.iter().any(|d| d == &examples_dir) && reject_symlink_dir(&examples_dir)?
            {
                member_dirs.push(examples_dir);
            }
            for parent in ["crates", "bins", "examples"] {
                let _ = reject_symlink_dir(&workspace_root.join(parent))?;
            }
            member_dirs.sort();
            member_dirs.dedup();
            let mut files = Vec::with_capacity(512);
            for dir in &member_dirs {
                if reject_symlink_dir(dir)? {
                    collect_rs_files(dir, 0, &mut files)?;
                }
            }
            (member_dirs.len(), files)
        }
    };

    if rs_files.is_empty() {
        return Err(String::from(
            "no-dyn scanned zero Rust source files — refusing vacuous pass",
        ));
    }

    rs_files.sort_by(|a, b| a.0.cmp(&b.0));
    let all_violations = check_files_parallel(&rs_files)?;

    if !all_violations.is_empty() {
        return Err(format!(
            "found {} zero-dyn violation(s):\n  {}",
            all_violations.len(),
            all_violations.join("\n  ")
        ));
    }

    Ok(format!(
        "no-dyn PASS: scanned {} first-party Rust source files across {} workspace packages (0 dyn / 0 Any / 0 downcasts / 0 include! / 0 #[path])",
        rs_files.len(),
        package_count
    ))
}

/// Cap worker concurrency to avoid SMT cache thrashing and per-thread syn AST arena bloat.
const MAX_WORKERS: usize = 16;

type FileCheckOutcome = Result<Vec<String>, String>;
type WorkerCheckBatch = Vec<(usize, FileCheckOutcome)>;

/// Reads `file` into a pre-allocated reusable byte buffer without `fstat` or `lseek` syscalls for
/// files under 64 KiB; larger files query `f.metadata().len()` once to grow in a single step.
fn read_file_bytes<'a>(file: &Path, buf: &'a mut Vec<u8>) -> Result<&'a str, String> {
    let mut f = File::open(file).map_err(|e| format!("failed reading {}: {e}", file.display()))?;
    if buf.is_empty() {
        buf.resize(64 * 1024, 0);
    }
    let mut used = 0usize;
    loop {
        if used == buf.len() {
            let target = f
                .metadata()
                .ok()
                .and_then(|m| usize::try_from(m.len()).ok())
                .map(|len| len.saturating_add(1))
                .filter(|&len| len > buf.len())
                .unwrap_or_else(|| buf.len().saturating_add(64 * 1024));
            buf.resize(target, 0);
        }
        let Some(dst) = buf.get_mut(used..) else {
            return Err(format!("buffer slice error reading {}", file.display()));
        };
        match f.read(dst) {
            Ok(0) => break,
            Ok(n) => used = used.saturating_add(n),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(format!("failed reading {}: {e}", file.display())),
        }
    }
    let slice = buf.get(..used).unwrap_or_default();
    std::str::from_utf8(slice).map_err(|e| format!("failed reading {}: {e}", file.display()))
}

/// Parses and visits `files` (already sorted by path) in parallel using LPT (largest-file-first)
/// dynamic scheduling, merging violations back in exact deterministic sorted-file order.
fn check_files_parallel(files: &[(PathBuf, u64)]) -> FileCheckOutcome {
    if files.len() <= 1 {
        let mut out = Vec::new();
        let mut raw_buf = Vec::new();
        for (file, _) in files {
            let src = read_file_bytes(file, &mut raw_buf)?;
            let mut found = check_source(file, src)?;
            out.append(&mut found);
        }
        return Ok(out);
    }

    let use_lpt = files.iter().any(|(_, sz)| *sz > 0);
    let mut order: Vec<usize> = (0..files.len()).collect();
    if use_lpt {
        order.sort_by(|a, b| {
            let size_a = files.get(*a).map_or(0, |f| f.1);
            let size_b = files.get(*b).map_or(0, |f| f.1);
            size_b.cmp(&size_a).then_with(|| a.cmp(b))
        });
    }

    let workers = thread::available_parallelism()
        .map_or(1, NonZeroUsize::get)
        .min(MAX_WORKERS)
        .min(files.len());
    let next_job = AtomicUsize::new(0);
    let order_ref = order.as_slice();

    let run_worker = || {
        let mut local = Vec::new();
        let mut raw_buf = vec![0u8; 64 * 1024];
        loop {
            let pos = next_job.fetch_add(1, Ordering::Relaxed);
            let Some(&orig_idx) = order_ref.get(pos) else {
                break;
            };
            if let Some((file, _)) = files.get(orig_idx) {
                let res =
                    read_file_bytes(file, &mut raw_buf).and_then(|src| check_source(file, src));
                local.push((orig_idx, res));
            }
        }
        local
    };

    let per_worker: Vec<WorkerCheckBatch> =
        thread::scope(|scope| {
            let mut handles = Vec::with_capacity(workers.saturating_sub(1));
            for _ in 0..workers.saturating_sub(1) {
                if let Ok(handle) = thread::Builder::new().spawn_scoped(scope, run_worker) {
                    handles.push(handle);
                }
            }
            let mut batches = Vec::with_capacity(handles.len().saturating_add(1));
            batches.push(run_worker());
            for handle in handles {
                batches.push(handle.join().unwrap_or_else(|_| {
                    vec![(0, Err(String::from("no-dyn worker thread panicked")))]
                }));
            }
            batches
        });

    let mut slots: Vec<Option<Result<Vec<String>, String>>> =
        (0..files.len()).map(|_| None).collect();
    for batch in per_worker {
        for (idx, res) in batch {
            if let Some(slot) = slots.get_mut(idx) {
                *slot = Some(res);
            }
        }
    }

    let mut all_violations = Vec::new();
    for slot in slots {
        let mut found =
            slot.ok_or_else(|| String::from("missing parallel no-dyn file result"))??;
        all_violations.append(&mut found);
    }
    Ok(all_violations)
}

/// Fast `d_type`-based walk avoiding per-file `lstat` syscalls while strictly rejecting symlinks.
fn collect_rs_files(dir: &Path, depth: usize, out: &mut Vec<(PathBuf, u64)>) -> Result<(), String> {
    let entries =
        fs::read_dir(dir).map_err(|e| format!("failed reading {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("dir entry error: {e}"))?;
        let path = entry.path();
        let file_type = entry
            .file_type()
            .map_err(|e| format!("metadata error at {}: {e}", path.display()))?;
        if file_type.is_symlink() {
            return Err(format!(
                "symlink forbidden in source tree: {}",
                path.display()
            ));
        }
        if file_type.is_dir() {
            // ONLY skip `<crate_root>/target`, NEVER nested `src/**/target/` Rust modules!
            if depth == 0 && path.file_name().and_then(|n| n.to_str()) == Some("target") {
                continue;
            }
            collect_rs_files(&path, depth.saturating_add(1), out)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push((path, 0));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};

    use super::{
        DirectDiscoveryOutcome, check_files_parallel, check_source, check_source_syn,
        collect_rs_files, discover_first_party_files_direct, may_contain_violation,
        read_file_bytes, workspace_first_party_dirs_via_cargo,
    };
    use crate::scratch::Scratch;

    #[test]
    fn catches_dyn_any_downcast_and_macro_dyn() {
        let bad = r"
            pub fn f(_x: &dyn core::fmt::Debug) {}
            pub struct S { err: Box<dyn std::error::Error> }
            pub fn g(a: &std::any::Any) { let _ = a.downcast_ref::<u32>(); }
            macro_rules! m { ($t:ty) => {}; }
            m!(Box<dyn Send>);
        ";
        let violations = check_source(Path::new("bad.rs"), bad).unwrap();
        assert!(
            violations.len() >= 4,
            "expected >=4 violations, got {violations:?}"
        );

        let clean = r"
            pub enum Protocol { Weth, Pendle }
            pub fn dispatch(p: Protocol) -> u8 {
                match p {
                    Protocol::Weth => 1,
                    Protocol::Pendle => 2,
                }
            }
        ";
        assert_eq!(
            check_source(Path::new("clean.rs"), clean).unwrap(),
            Vec::<String>::new()
        );
    }

    #[test]
    fn catches_qualified_include_cfg_attr_path_use_any_ufcs_downcast_and_macro_bypasses() {
        let cases = [
            ("core_include", r#"core::include!("../../outside.rs");"#),
            (
                "cfg_attr_path",
                r#"#[cfg_attr(all(), path = "../../outside.rs")] mod m;"#,
            ),
            ("use_any", r"use std::any::Any; fn f<T: Any>(_: &T) {}"),
            ("use_any_glob", r"use core::any::*;"),
            (
                "four_segment_any",
                r"fn f(x: &u32) { let _ = std::any::Any::type_id(x); }",
            ),
            (
                "ufcs_downcast",
                r"fn f(r: &Foo) { let _ = Foo::downcast_ref::<u32>(r); }",
            ),
            (
                "macro_include",
                r#"id! { core::include!("../../outside.rs"); }"#,
            ),
            (
                "macro_path_attr",
                r#"id! { #[path = "../../outside.rs"] mod m; }"#,
            ),
        ];
        for (label, src) in cases {
            let violations = check_source(Path::new("bypass.rs"), src).unwrap();
            assert!(
                !violations.is_empty(),
                "expected no-dyn to reject bypass `{label}`, got 0 violations"
            );
        }
    }

    #[test]
    fn ident_direct_visitor_positive_parity() {
        let positive_cases = [
            ("dyn_ref", "pub fn f(_x: &dyn Send) {}", "dyn_trait_object"),
            ("use_std_any", "use std::any::Any;", "any_trait"),
            (
                "use_core_any_rename",
                "use core::any::Any as A;",
                "any_trait",
            ),
            ("use_short_any", "use any::Any;", "any_trait"),
            ("use_grouped_any", "use std::{any::Any};", "any_trait"),
            ("use_short_any_glob", "use any::*;", "any_trait"),
            (
                "path_core_any",
                "pub fn f(_x: &core::any::Any) {}",
                "any_trait",
            ),
            ("path_short_any", "pub fn f(_x: &any::Any) {}", "any_trait"),
            (
                "method_downcast",
                "pub fn f(x: &Foo) { let _ = x.downcast::<u32>(); }",
                "type_erased_downcast",
            ),
            (
                "method_downcast_ref",
                "pub fn f(x: &Foo) { let _ = x.downcast_ref::<u32>(); }",
                "type_erased_downcast",
            ),
            (
                "method_downcast_mut",
                "pub fn f(x: &mut Foo) { let _ = x.downcast_mut::<u32>(); }",
                "type_erased_downcast",
            ),
            (
                "method_as_any",
                "pub fn f(x: &Foo) { let _ = x.as_any(); }",
                "type_erased_downcast",
            ),
            (
                "method_as_any_mut",
                "pub fn f(x: &mut Foo) { let _ = x.as_any_mut(); }",
                "type_erased_downcast",
            ),
            (
                "ufcs_as_any",
                "pub fn f(x: &Foo) { let _ = Foo::as_any(x); }",
                "type_erased_downcast",
            ),
            (
                "macro_dyn",
                "m!(Box<dyn core::fmt::Debug>);",
                "dyn_in_macro",
            ),
            (
                "macro_downcast_ref",
                "m!(x.downcast_ref::<u32>());",
                "downcast_in_macro",
            ),
            ("macro_any", "m!(std::any::Any);", "any_in_macro"),
            ("macro_repeated_any", "m!(any::any::Any);", "any_in_macro"),
            (
                "macro_inner_cfg_attr_path",
                r#"m!(#![cfg_attr(all(), path = "evil.rs")]);"#,
                "path_attribute",
            ),
        ];
        for (label, src, expected_kind) in positive_cases {
            let violations = check_source(Path::new("pos.rs"), src).expect("parse positive case");
            assert!(
                violations.iter().any(|v| v.contains(expected_kind)),
                "case `{label}` expected kind `{expected_kind}`, got {violations:?}"
            );
        }
    }

    #[test]
    fn ident_direct_visitor_negative_parity() {
        let negative_cases = [
            (
                "type_id_use",
                "use std::any::TypeId; pub fn f() -> TypeId { TypeId::of::<u32>() }",
            ),
            (
                "type_name_path",
                "pub fn f() -> &'static str { core::any::type_name::<u32>() }",
            ),
            (
                "other_mod_any_use",
                "use crate::my_mod::Any; pub fn f(_x: &crate::my_mod::Any) {}",
            ),
            (
                "similar_method_names",
                "pub fn f(x: &Foo) { let _ = x.downcast_custom(); let _ = x.as_any_value(); }",
            ),
            (
                "macro_benign_tokens",
                r#"m!(any::TypeId, any:::Any, include, foo::path, #!![path = "ignored.rs"]);"#,
            ),
        ];
        for (label, src) in negative_cases {
            let violations = check_source(Path::new("neg.rs"), src).expect("parse negative case");
            assert_eq!(
                violations,
                Vec::<String>::new(),
                "negative case `{label}` produced unexpected violations: {violations:?}"
            );
        }
    }

    #[test]
    fn parallel_lpt_check_matches_sequential_violation_order() {
        let scratch = Scratch::new("no-dyn-parallel-parity");
        let fixtures = [
            ("src/a_small_bad.rs", "pub fn a(_: &dyn Send) {}\n", 0usize),
            ("src/b_large_clean.rs", "pub fn b() -> u32 { 1 }\n", 8192),
            (
                "src/c_mid_bad.rs",
                "use std::any::Any;\npub fn c(x: &Foo) { let _ = x.downcast_ref::<u8>(); }\n",
                1024,
            ),
            ("src/d_tiny_clean.rs", "pub struct D;\n", 16),
            ("src/e_huge_bad.rs", "m!(Box<dyn Sync>);\n", 16384),
            ("src/f_mid_bad.rs", r#"core::include!("other.rs");"#, 512),
        ];
        for (rel, body, pad) in fixtures {
            let padding = "p".repeat(pad);
            scratch.write(rel, &format!("// {padding}\n{body}"));
        }

        let mut files = Vec::new();
        collect_rs_files(scratch.root(), 0, &mut files).expect("collect files");
        files.sort_by(|a, b| a.0.cmp(&b.0));

        let mut sequential = Vec::new();
        for (file, _) in &files {
            let src = fs::read_to_string(file).expect("read seq");
            let mut found = check_source(file, &src).expect("check seq");
            sequential.append(&mut found);
        }

        for _ in 0..3 {
            let parallel = check_files_parallel(&files).expect("check parallel");
            assert_eq!(
                parallel, sequential,
                "parallel LPT violation list must match sequential order exactly"
            );
        }
    }

    #[test]
    fn prefilter_matches_unfiltered_syn_on_adversarial_and_malformed_inputs() {
        let cases = [
            ("spaced_any_macro", "m!(any : : Any);"),
            ("comment_include", r#"m!(include /* gap */ !("a.rs"));"#),
            (
                "comment_path_attr",
                r#"#[ /* gap */ path = "outside.rs"] mod m;"#,
            ),
            (
                "inner_path_attr",
                r#"#![ /* gap */ path = "outside.rs"] mod m;"#,
            ),
            ("raw_ident_dyn", "pub fn f(_x: &r#dyn) {}"),
            ("raw_ident_any", "use std::r#any::r#Any;"),
            ("raw_ident_attr", r#"#[r#path = "outside.rs"] mod m;"#),
            ("unclosed_comment", "pub fn ok() {} /* unterminated"),
            ("unclosed_string", r#"pub const S: &str = "unterminated;"#),
            (
                "unclosed_raw_string",
                "pub const S: &str = r##\"unterminated\"#;",
            ),
            ("unmatched_delim", "pub fn broken( { }"),
            ("bad_multi_char_lit", "pub const C: char = 'dyn';"),
            ("whitespace_ff_use_any", "use std::any::\x0cAny;"),
            ("whitespace_vt_use_any", "use std::any::\x0bAny;"),
            ("whitespace_ff_include", "include\x0c!(\"outside.rs\");"),
            ("whitespace_vt_include", "include\x0b!(\"outside.rs\");"),
            (
                "whitespace_ff_inner_path_attr",
                "#!\x0c[path = \"outside.rs\"]\nmod m;",
            ),
            ("whitespace_non_ascii_use_any", "use std::any::\u{0085}Any;"),
            ("macro_lifetime_dyn", "m!('dyn);"),
            ("macro_lifetime_as_any", "m!('as_any);"),
            ("macro_lifetime_downcast", "m!('downcast);"),
            ("macro_lifetime_raw_dyn", "m!('r#dyn);"),
            ("macro_lifetime_any_path", "m!('any::Any);"),
            ("macro_lifetime_include", "m!('include!(\"outside.rs\"));"),
            (
                "cfg_attr_lifetime_path",
                "#[cfg_attr(all(), 'path)] pub fn f() {}",
            ),
            (
                "nested_cfg_attr_path",
                r#"#[cfg_attr(all(), cfg_attr(any(), path = "outside.rs"))] mod m;"#,
            ),
            (
                "benign_cfg_attr",
                "#[cfg_attr(test, allow(dead_code))] pub fn ok() {}",
            ),
            (
                "proptest_any_turbofish",
                "pub fn strat() { let _ = any::<u64>(); }",
            ),
            (
                "strings_and_comments_only",
                r##"
                    // dyn std::any::Any include!("x") #[path = "y"]
                    /* nested /* Box<dyn Send> */ downcast_ref */
                    pub const A: &str = "dyn std::any::Any #[path = \"x\"] include!()";
                    pub const B: &[u8] = b"as_any downcast";
                    pub const C: &str = r#"Box<dyn Sync> any::Any"#;
                    pub const D: char = '\'';
                    pub const E: char = '─';
                    pub const F: u8 = b'\'';
                    pub fn g<'a, 'static_like>(_x: &'a str) -> u32 { 0x10_u32 }
                "##,
            ),
        ];

        for (label, src) in cases {
            let fast = check_source(Path::new("case.rs"), src);
            let reference = check_source_syn(Path::new("case.rs"), src);
            assert_eq!(
                fast, reference,
                "prefilter diverged from syn on case `{label}`"
            );
        }

        // Verify the clean string/comment fixture actually takes the zero-syn fast path.
        assert!(
            !may_contain_violation(
                r##"// dyn
pub const S: &str = r#"Box<dyn Send> #[path = "a"]"#;
pub const C: char = '─';
"##
            ),
            "clean file with forbidden words only in comments/strings must take lexical fast path"
        );
    }

    #[test]
    fn prefilter_preserves_state_across_all_ascii_and_unicode_whitespace() {
        let violation_cases = [
            ("ff_use_any", "use std::any::\x0cAny;", "any_trait"),
            ("vt_use_any", "use std::any::\x0bAny;", "any_trait"),
            (
                "ff_include",
                "include\x0c!(\"outside.rs\");",
                "include_macro",
            ),
            (
                "vt_include",
                "include\x0b!(\"outside.rs\");",
                "include_macro",
            ),
            (
                "ff_inner_path_attr",
                "#!\x0c[path = \"outside.rs\"]\nmod m;",
                "path_attribute",
            ),
            (
                "non_ascii_nel_use_any",
                "use std::any::\u{0085}Any;",
                "any_trait",
            ),
        ];

        for (label, src, expected_kind) in violation_cases {
            assert!(
                may_contain_violation(src),
                "prefilter must not bypass syn on `{label}`"
            );
            let fast = check_source(Path::new("ws.rs"), src);
            let reference = check_source_syn(Path::new("ws.rs"), src);
            assert_eq!(
                fast, reference,
                "prefilter diverged from syn on whitespace case `{label}`"
            );
            let violations = fast.expect("valid Rust whitespace case must parse");
            assert!(
                violations.iter().any(|v| v.contains(expected_kind)),
                "whitespace case `{label}` expected kind `{expected_kind}`, got {violations:?}"
            );
        }

        let clean_ws = "pub fn\x0c clean()\x0b -> u32 {\x0c 1 \x0b}\n";
        assert!(
            !may_contain_violation(clean_ws),
            "clean Rust with ASCII VT/FF whitespace must stay on lexical fast path"
        );
        assert_eq!(
            check_source(Path::new("ws.rs"), clean_ws),
            check_source_syn(Path::new("ws.rs"), clean_ws)
        );
    }

    #[test]
    fn prefilter_checks_lifetime_identifiers_in_macros() {
        let violation_cases = [
            ("macro_lifetime_dyn", "m!('dyn);", "dyn_in_macro"),
            ("macro_lifetime_as_any", "m!('as_any);", "downcast_in_macro"),
            (
                "macro_lifetime_as_any_mut",
                "m!('as_any_mut);",
                "downcast_in_macro",
            ),
            (
                "macro_lifetime_downcast",
                "m!('downcast);",
                "downcast_in_macro",
            ),
            (
                "macro_lifetime_downcast_ref",
                "m!('downcast_ref);",
                "downcast_in_macro",
            ),
            (
                "macro_lifetime_downcast_mut",
                "m!('downcast_mut);",
                "downcast_in_macro",
            ),
            ("macro_lifetime_any_path", "m!('any::Any);", "any_in_macro"),
            (
                "macro_lifetime_include",
                "m!('include!(\"outside.rs\"));",
                "include_in_macro",
            ),
            (
                "cfg_attr_lifetime_path",
                "#[cfg_attr(all(), 'path)] pub fn f() {}",
                "path_attribute",
            ),
        ];

        for (label, src, expected_kind) in violation_cases {
            assert!(
                may_contain_violation(src),
                "prefilter must fall back to syn on lifetime case `{label}`"
            );
            let fast = check_source(Path::new("lt.rs"), src);
            let reference = check_source_syn(Path::new("lt.rs"), src);
            assert_eq!(
                fast, reference,
                "prefilter diverged from syn on lifetime case `{label}`"
            );
            let violations = fast.expect("macro lifetime case must parse");
            assert!(
                violations.iter().any(|v| v.contains(expected_kind)),
                "lifetime case `{label}` expected kind `{expected_kind}`, got {violations:?}"
            );
        }

        for (label, src) in [
            ("macro_raw_lifetime_dyn", "m!('r#dyn);"),
            ("macro_raw_lifetime_as_any", "m!('r#as_any);"),
            ("macro_raw_lifetime_downcast", "m!('r#downcast);"),
        ] {
            assert!(
                may_contain_violation(src),
                "prefilter must fall back to syn on raw lifetime case `{label}`"
            );
            assert_eq!(
                check_source(Path::new("lt.rs"), src),
                check_source_syn(Path::new("lt.rs"), src),
                "prefilter diverged from syn on raw lifetime case `{label}`"
            );
        }

        let clean_lifetimes = "pub fn ok<'a, 'static_like>(x: &'a str) -> &'a str { x }\n";
        assert!(
            !may_contain_violation(clean_lifetimes),
            "clean lifetimes must stay on lexical fast path"
        );
        assert_eq!(
            check_source(Path::new("lt.rs"), clean_lifetimes),
            check_source_syn(Path::new("lt.rs"), clean_lifetimes)
        );
    }

    #[test]
    fn prefilter_matches_unfiltered_syn_across_entire_workspace() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let ws_root = manifest_dir.parent().unwrap_or(&manifest_dir);
        let DirectDiscoveryOutcome::Ready {
            rs_files: files, ..
        } = discover_first_party_files_direct(ws_root)
        else {
            assert!(
                matches!(
                    discover_first_party_files_direct(ws_root),
                    DirectDiscoveryOutcome::Ready { .. }
                ),
                "direct discovery must succeed on workspace"
            );
            return;
        };
        assert!(
            files.len() >= 100,
            "expected substantial workspace file count, got {}",
            files.len()
        );

        let fast_skipped = std::sync::atomic::AtomicUsize::new(0);
        let syn_fallbacks = std::sync::atomic::AtomicUsize::new(0);
        let next_idx = std::sync::atomic::AtomicUsize::new(0);
        let workers = std::thread::available_parallelism()
            .map_or(1, std::num::NonZeroUsize::get)
            .min(super::MAX_WORKERS)
            .min(files.len());
        let run_worker = || {
            let mut raw_buf = vec![0u8; 64 * 1024];
            loop {
                let idx = next_idx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let Some((file, _)) = files.get(idx) else {
                    break;
                };
                let src = read_file_bytes(file, &mut raw_buf).expect("read workspace file");
                if may_contain_violation(src) {
                    syn_fallbacks.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                } else {
                    fast_skipped.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                let fast = check_source(file, src).expect("prefilter check");
                let reference = check_source_syn(file, src).expect("syn check");
                assert_eq!(fast, reference, "parity mismatch on {}", file.display());
            }
        };
        std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(workers.saturating_sub(1));
            for _ in 0..workers.saturating_sub(1) {
                if let Ok(handle) = std::thread::Builder::new().spawn_scoped(scope, run_worker) {
                    handles.push(handle);
                }
            }
            run_worker();
            for handle in handles {
                handle.join().expect("workspace prefilter worker panicked");
            }
        });
        let fast_skipped = fast_skipped.load(std::sync::atomic::Ordering::Relaxed);
        let syn_fallbacks = syn_fallbacks.load(std::sync::atomic::Ordering::Relaxed);
        // Almost every clean first-party file must bypass syn::parse_file.
        assert!(
            fast_skipped > files.len().saturating_mul(9) / 10,
            "expected >90% fast-path bypass rate, got fast_skipped={fast_skipped} syn_fallbacks={syn_fallbacks}"
        );
    }

    #[test]
    fn direct_manifest_discovery_matches_cargo_metadata_on_workspace() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let ws_root = manifest_dir.parent().unwrap_or(&manifest_dir);
        let DirectDiscoveryOutcome::Ready {
            package_count,
            mut rs_files,
        } = discover_first_party_files_direct(ws_root)
        else {
            assert!(
                matches!(
                    discover_first_party_files_direct(ws_root),
                    DirectDiscoveryOutcome::Ready { .. }
                ),
                "direct discovery must succeed on standard workspace"
            );
            return;
        };
        rs_files.sort_by(|a, b| a.0.cmp(&b.0));

        let mut cargo_dirs =
            workspace_first_party_dirs_via_cargo(ws_root).expect("cargo metadata dirs");
        let canon_root = fs::canonicalize(ws_root).expect("canonicalize ws root");
        let examples_dir = canon_root.join("examples").join("rust");
        if examples_dir.is_dir() && !cargo_dirs.iter().any(|d| d == &examples_dir) {
            cargo_dirs.push(examples_dir);
        }
        cargo_dirs.sort();
        cargo_dirs.dedup();
        let mut cargo_files = Vec::new();
        for dir in &cargo_dirs {
            if dir.is_dir() {
                collect_rs_files(dir, 0, &mut cargo_files).expect("collect cargo files");
            }
        }
        cargo_files.sort_by(|a, b| a.0.cmp(&b.0));

        assert_eq!(
            package_count,
            cargo_dirs.len(),
            "direct package count must match cargo metadata"
        );
        let direct_paths: Vec<PathBuf> = rs_files.into_iter().map(|(p, _)| p).collect();
        let cargo_paths: Vec<PathBuf> = cargo_files.into_iter().map(|(p, _)| p).collect();
        assert_eq!(
            direct_paths, cargo_paths,
            "direct file list must match cargo metadata bit-for-bit"
        );
    }

    #[test]
    fn direct_manifest_discovery_falls_back_on_non_standard_workspaces() {
        let write_member = |s: &Scratch, dir: &str, toml_body: &str| {
            s.write(&format!("{dir}/Cargo.toml"), toml_body);
            s.write(&format!("{dir}/src/lib.rs"), "pub fn ok() {}\n");
        };

        // 1. Glob member
        let s1 = Scratch::new("no-dyn-fb-glob");
        s1.write("Cargo.toml", "[workspace]\nmembers = [\"crates/*\"]\n");
        write_member(
            &s1,
            "crates/a",
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\n",
        );
        assert!(matches!(
            discover_first_party_files_direct(s1.root()),
            DirectDiscoveryOutcome::Fallback
        ));

        // 2. Root [package] (non-virtual workspace)
        let s2 = Scratch::new("no-dyn-fb-root-pkg");
        s2.write(
            "Cargo.toml",
            "[package]\nname = \"root\"\nversion = \"0.1.0\"\n[workspace]\nmembers = [\"a\"]\n",
        );
        write_member(&s2, "a", "[package]\nname = \"a\"\nversion = \"0.1.0\"\n");
        assert!(matches!(
            discover_first_party_files_direct(s2.root()),
            DirectDiscoveryOutcome::Fallback
        ));

        // 3. Out-of-members local path dependency
        let s3 = Scratch::new("no-dyn-fb-out-path");
        s3.write("Cargo.toml", "[workspace]\nmembers = [\"a\"]\n");
        write_member(
            &s3,
            "a",
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\n[dependencies]\nb = { path = \"../b\" }\n",
        );
        write_member(&s3, "b", "[package]\nname = \"b\"\nversion = \"0.1.0\"\n");
        assert!(matches!(
            discover_first_party_files_direct(s3.root()),
            DirectDiscoveryOutcome::Fallback
        ));

        // 4. Workspace dep with out-of-members path
        let s4 = Scratch::new("no-dyn-fb-ws-path");
        s4.write(
            "Cargo.toml",
            "[workspace]\nmembers = [\"a\"]\n[workspace.dependencies]\nb = { path = \"b\" }\n",
        );
        write_member(
            &s4,
            "a",
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\n[dependencies]\nb.workspace = true\n",
        );
        write_member(&s4, "b", "[package]\nname = \"b\"\nversion = \"0.1.0\"\n");
        assert!(matches!(
            discover_first_party_files_direct(s4.root()),
            DirectDiscoveryOutcome::Fallback
        ));

        // 5. Duplicate package name
        let s5 = Scratch::new("no-dyn-fb-dup-name");
        s5.write("Cargo.toml", "[workspace]\nmembers = [\"a\", \"b\"]\n");
        write_member(&s5, "a", "[package]\nname = \"dup\"\nversion = \"0.1.0\"\n");
        write_member(&s5, "b", "[package]\nname = \"dup\"\nversion = \"0.1.0\"\n");
        assert!(matches!(
            discover_first_party_files_direct(s5.root()),
            DirectDiscoveryOutcome::Fallback
        ));

        // 6. Nested [workspace] in member
        let s6 = Scratch::new("no-dyn-fb-nested-ws");
        s6.write("Cargo.toml", "[workspace]\nmembers = [\"a\"]\n");
        write_member(
            &s6,
            "a",
            "[workspace]\n[package]\nname = \"a\"\nversion = \"0.1.0\"\n",
        );
        assert!(matches!(
            discover_first_party_files_direct(s6.root()),
            DirectDiscoveryOutcome::Fallback
        ));

        // 7. Member matching [workspace].exclude
        let s7 = Scratch::new("no-dyn-fb-exclude");
        s7.write(
            "Cargo.toml",
            "[workspace]\nmembers = [\"ext/a\"]\nexclude = [\"ext/*\"]\n",
        );
        write_member(
            &s7,
            "ext/a",
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\n",
        );
        assert!(matches!(
            discover_first_party_files_direct(s7.root()),
            DirectDiscoveryOutcome::Fallback
        ));

        // 8. Valid minimal virtual workspace takes direct path and excludes xtask
        let s8 = Scratch::new("no-dyn-direct-ok");
        s8.write(
            "Cargo.toml",
            "[workspace]\nmembers = [\"crates/a\", \"xtask\"]\nexclude = [\"integrations/*\"]\n",
        );
        write_member(
            &s8,
            "crates/a",
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\n",
        );
        write_member(
            &s8,
            "xtask",
            "[package]\nname = \"xtask\"\nversion = \"0.1.0\"\n",
        );
        let outcome = discover_first_party_files_direct(s8.root());
        assert!(
            matches!(
                outcome,
                DirectDiscoveryOutcome::Ready {
                    package_count: 1,
                    ref rs_files,
                } if rs_files.len() == 1
            ),
            "expected direct Ready outcome with 1 package and 1 file on valid virtual workspace"
        );
    }

    #[cfg(unix)]
    #[test]
    fn direct_manifest_discovery_rejects_symlinks() {
        use std::os::unix::fs::symlink;

        let s = Scratch::new("no-dyn-symlink-src");
        s.write("Cargo.toml", "[workspace]\nmembers = [\"crates/a\"]\n");
        s.write(
            "crates/a/Cargo.toml",
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\n",
        );
        s.write("outside.rs", "pub fn ok() {}\n");
        fs::create_dir_all(s.root().join("crates/a/src")).expect("create src");
        symlink(
            s.root().join("outside.rs"),
            s.root().join("crates/a/src/lib.rs"),
        )
        .expect("create symlink");
        let outcome = discover_first_party_files_direct(s.root());
        assert!(
            matches!(outcome, DirectDiscoveryOutcome::Err(ref msg) if msg.contains("symlink forbidden")),
            "expected hard symlink error, not fallback or ready"
        );
    }

    #[test]
    fn fast_toml_manifest_parsers_hit_real_workspace_and_large_spill() {
        let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("workspace root");
        let plan = super::parse_direct_workspace_plan(workspace_root).expect("direct plan");
        let root_raw =
            fs::read_to_string(plan.canon_root.join("Cargo.toml")).expect("read root Cargo.toml");

        let fast_root = match super::try_parse_root_manifest_fast(&root_raw, &plan.canon_root) {
            super::FastParse::Ready(opt) => opt,
            super::FastParse::Fallback => None,
        }
        .expect("root Cargo.toml must hit fast path");
        assert_eq!(
            fast_root.0.len(),
            plan.member_dirs.len(),
            "member count matches direct plan"
        );
        assert_eq!(
            fast_root.2.len(),
            plan.ws_deps.len(),
            "workspace dep count matches direct plan"
        );

        for dir in &plan.member_dirs {
            let raw = fs::read_to_string(dir.join("Cargo.toml")).expect("read member Cargo.toml");
            let fast_name = match super::try_validate_member_manifest_fast(
                &raw,
                dir,
                &plan.known_members,
                &plan.ws_deps,
            ) {
                super::FastParse::Ready(opt) => opt,
                super::FastParse::Fallback => None,
            }
            .expect("every workspace member Cargo.toml must hit fast path");
            assert!(!fast_name.is_empty(), "member name must be non-empty");
        }

        let root_trailing_cr = format!("{root_raw}\r");
        assert!(
            matches!(
                super::try_parse_root_manifest_fast(&root_trailing_cr, &plan.canon_root),
                super::FastParse::Fallback
            ),
            "root trailing CR must defer"
        );
        assert!(
            super::parse_root_manifest_str(&root_trailing_cr, &plan.canon_root).is_none(),
            "root trailing CR must fail closed"
        );

        let scratch = Scratch::new("no-dyn-large-member");
        scratch.write("Cargo.toml", "[workspace]\nmembers = [\"crates/big\"]\n");
        let mut big_toml = String::with_capacity(5120);
        for _ in 0..80 {
            big_toml.push_str("# padding comment exceeding 4096-byte stack manifest buffer\n");
        }
        big_toml.push_str("[package]\nname = \"big\"\nversion = \"0.1.0\"\n");
        assert!(
            big_toml.len() > 4096,
            "large manifest must exceed stack buffer"
        );
        scratch.write("crates/big/Cargo.toml", &big_toml);
        scratch.write("crates/big/src/lib.rs", "pub fn ok() {}\n");
        let outcome = discover_first_party_files_direct(scratch.root());
        assert!(
            matches!(
                outcome,
                DirectDiscoveryOutcome::Ready {
                    package_count: 1,
                    ref rs_files,
                } if rs_files.len() == 1
            ),
            "large manifest spill must validate cleanly"
        );
    }

    #[test]
    fn fast_toml_manifest_parsers_defer_on_malformed_and_subtable_inputs() {
        let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("workspace root");
        let plan = super::parse_direct_workspace_plan(workspace_root).expect("direct plan");
        let dir = plan.member_dirs.first().expect("member dir");

        let valid_member = "[package]\nname = \"a\"\nversion = \"0.1.0\"\n[dependencies]\nserde.workspace = true\n";
        let trailing_cr = format!("{valid_member}\r");
        let ctrl_comment = format!("# bad{}\n{valid_member}", char::from(0x07));
        let dup_dep = format!("{valid_member}serde = \"1.0\"\n");
        let dup_inline = "[package]\nname = \"a\"\n[dependencies]\nserde = { workspace = true, workspace = true }\n";
        let double_comma_inline =
            "[package]\nname = \"a\"\n[dependencies]\nserde = { workspace = true,, }\n";
        let leading_zero_int = "[package]\nname = \"a\"\n[lints]\npriority = 01\n";

        for (label, doc) in [
            ("trailing_cr", trailing_cr.as_str()),
            ("ctrl_comment", ctrl_comment.as_str()),
            ("dup_dep", dup_dep.as_str()),
            ("dup_inline", dup_inline),
            ("double_comma_inline", double_comma_inline),
            ("leading_zero_int", leading_zero_int),
        ] {
            assert!(
                matches!(
                    super::try_validate_member_manifest_fast(
                        doc,
                        dir,
                        &plan.known_members,
                        &plan.ws_deps
                    ),
                    super::FastParse::Fallback
                ),
                "{label}: fast path must defer to toml::from_str"
            );
            assert!(
                super::validate_member_manifest_str(doc, dir, &plan.known_members, &plan.ws_deps)
                    .is_none(),
                "{label}: malformed manifest must fail closed"
            );
        }

        for (label, doc) in [
            (
                "empty_ver",
                "[package]\nname = \"a\"\n[dependencies]\nserde = \"\"\n",
            ),
            (
                "ws_false",
                "[package]\nname = \"a\"\n[dependencies]\nserde.workspace = false\n",
            ),
            (
                "unknown_ws",
                "[package]\nname = \"a\"\n[dependencies]\nmissing-dep.workspace = true\n",
            ),
        ] {
            assert_eq!(
                super::validate_member_manifest_str(doc, dir, &plan.known_members, &plan.ws_deps),
                None,
                "{label}: policy-rejected manifest must return None"
            );
        }

        for (label, doc, expected) in [
            (
                "subtable_dep",
                "[package]\nname = \"sub\"\nversion = \"0.1.0\"\n[dependencies.serde]\nworkspace = true\n",
                "sub",
            ),
            (
                "toml11_trailing_comma_inline",
                "[package]\nname = \"a\"\n[dependencies]\nserde = { workspace = true, }\n",
                "a",
            ),
        ] {
            assert!(
                matches!(
                    super::try_validate_member_manifest_fast(
                        doc,
                        dir,
                        &plan.known_members,
                        &plan.ws_deps
                    ),
                    super::FastParse::Fallback
                ),
                "{label}: defers cleanly to toml::from_str"
            );
            assert_eq!(
                super::validate_member_manifest_str(doc, dir, &plan.known_members, &plan.ws_deps)
                    .as_deref(),
                Some(expected),
                "{label}: valid TOML still validates via fallback"
            );
        }
    }
}
