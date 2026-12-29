//! AST (`syn`) + macro token-stream enforcement of Law 1: ZERO first-party `dyn Trait`,
//! `std::any::Any`, downcasting, `#[path = ...]`, or `include!` in `crates/hpm-*` and
//! `bins/hpm-cli`.

use std::fs::{self, File};
use std::io::Read as _;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use proc_macro2::{Delimiter, Group, Ident, TokenStream, TokenTree};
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

const fn is_ascii_rust_whitespace(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

const fn is_ascii_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

const fn is_ascii_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

const fn is_forbidden_prefilter_ident(ident: &[u8]) -> bool {
    matches!(
        ident,
        b"dyn" | b"downcast" | b"downcast_ref" | b"downcast_mut" | b"as_any" | b"as_any_mut"
    )
}

/// Skips a normal/byte/C string literal starting at the opening `"` at `pos`.
/// Returns `Some(next_pos)` after the closing `"`, or `None` if unterminated.
fn skip_quoted_string(bytes: &[u8], start_quote: usize) -> Option<usize> {
    let mut pos = start_quote.saturating_add(1);
    while let Some(&b) = bytes.get(pos) {
        if b == b'\\' {
            pos = pos.saturating_add(2);
            if pos > bytes.len() {
                return None;
            }
        } else if b == b'"' {
            return Some(pos.saturating_add(1));
        } else {
            pos = pos.saturating_add(1);
        }
    }
    None
}

/// Attempts to skip a raw string literal (`r#*"..."#*`, `br#*"..."#*`, `cr#*"..."#*`) starting at
/// `r_pos` (the byte index of `b'r'`).
/// - Returns `Ok(Some(next_pos))` if a complete raw string literal was consumed.
/// - Returns `Ok(None)` if `r_pos` is not a raw string literal (e.g., `r#ident` or plain ident).
/// - Returns `Err(())` if a raw string opened with `"` is unterminated before EOF.
fn try_skip_raw_string(bytes: &[u8], r_pos: usize) -> Result<Option<usize>, ()> {
    let mut pos = r_pos.saturating_add(1);
    while bytes.get(pos) == Some(&b'#') {
        pos = pos.saturating_add(1);
    }
    if bytes.get(pos) != Some(&b'"') {
        return Ok(None);
    }
    let hashes = pos.saturating_sub(r_pos.saturating_add(1));
    pos = pos.saturating_add(1);
    while let Some(&b) = bytes.get(pos) {
        if b == b'"' {
            let mut matched = 0usize;
            while matched < hashes
                && bytes.get(pos.saturating_add(1).saturating_add(matched)) == Some(&b'#')
            {
                matched = matched.saturating_add(1);
            }
            if matched == hashes {
                return Ok(Some(pos.saturating_add(1).saturating_add(hashes)));
            }
        }
        pos = pos.saturating_add(1);
    }
    Err(())
}

/// Skips an escaped char/byte literal starting at the opening `'` (where `bytes[quote + 1] == '\\'`).
fn skip_escaped_char_literal(bytes: &[u8], quote: usize) -> Option<usize> {
    let escaped = *bytes.get(quote.saturating_add(2))?;
    if escaped == b'\n' || escaped == b'\r' {
        return None;
    }
    let mut pos = quote.saturating_add(3);
    let limit = quote.saturating_add(18).min(bytes.len());
    while pos < limit {
        let b = *bytes.get(pos)?;
        if b == b'\'' {
            return Some(pos.saturating_add(1));
        }
        if b == b'\n' || b == b'\r' {
            return None;
        }
        pos = pos.saturating_add(1);
    }
    None
}

enum CharOrLifetime<'a> {
    Char { next: usize },
    Lifetime { next: usize, ident: &'a [u8] },
}

/// Skips a char literal (`'a'`, `'─'`, `'\''`, `'\u{...}'`) or lifetime (`'a`, `'static`, `'r#x`)
/// starting at `quote`. Returns `None` on malformed quotes or disallowed raw lifetimes so the
/// caller falls back to `syn`.
fn skip_char_or_lifetime<'a>(
    src: &str,
    bytes: &'a [u8],
    quote: usize,
) -> Option<CharOrLifetime<'a>> {
    let next = *bytes.get(quote.saturating_add(1))?;
    if next == b'\\' {
        return skip_escaped_char_literal(bytes, quote).map(|next| CharOrLifetime::Char { next });
    }
    if next != b'\'' && next != b'\n' && next != b'\r' {
        let ch = src.get(quote.saturating_add(1)..)?.chars().next()?;
        let after_ch = quote.saturating_add(1).saturating_add(ch.len_utf8());
        if bytes.get(after_ch) == Some(&b'\'') {
            return Some(CharOrLifetime::Char {
                next: after_ch.saturating_add(1),
            });
        }
    }
    // Raw lifetime `'r#ident`
    if next == b'r'
        && bytes.get(quote.saturating_add(2)) == Some(&b'#')
        && bytes
            .get(quote.saturating_add(3))
            .is_some_and(|&b| is_ascii_ident_start(b))
    {
        let ident_start = quote.saturating_add(3);
        let mut pos = quote.saturating_add(4);
        while bytes.get(pos).is_some_and(|&b| is_ascii_ident_continue(b)) {
            pos = pos.saturating_add(1);
        }
        if bytes.get(pos) == Some(&b'\'') || bytes.get(pos).is_some_and(|&b| b >= 0x80) {
            return None;
        }
        let ident = bytes.get(ident_start..pos)?;
        if matches!(ident, b"_" | b"self" | b"super" | b"crate" | b"Self") {
            return None;
        }
        return Some(CharOrLifetime::Lifetime { next: pos, ident });
    }
    // Standard lifetime `'ident`
    if is_ascii_ident_start(next) {
        let ident_start = quote.saturating_add(1);
        let mut pos = quote.saturating_add(2);
        while bytes.get(pos).is_some_and(|&b| is_ascii_ident_continue(b)) {
            pos = pos.saturating_add(1);
        }
        if bytes.get(pos) == Some(&b'\'') || bytes.get(pos).is_some_and(|&b| b >= 0x80) {
            return None;
        }
        let ident = bytes.get(ident_start..pos)?;
        return Some(CharOrLifetime::Lifetime { next: pos, ident });
    }
    None
}

/// Skips a byte char literal `b'...'` starting at `quote`. Returns `None` if malformed.
fn skip_byte_char_literal(bytes: &[u8], quote: usize) -> Option<usize> {
    let next = *bytes.get(quote.saturating_add(1))?;
    if next == b'\\' {
        return skip_escaped_char_literal(bytes, quote);
    }
    if next.is_ascii()
        && next != b'\''
        && next != b'\n'
        && next != b'\r'
        && bytes.get(quote.saturating_add(2)) == Some(&b'\'')
    {
        return Some(quote.saturating_add(3));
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
    if bytes.starts_with(b"#!") {
        let mut k = 2usize;
        while bytes.get(k).is_some_and(|&b| is_ascii_rust_whitespace(b)) {
            k = k.saturating_add(1);
        }
        if bytes.get(k) != Some(&b'[') {
            return true;
        }
    }

    let mut pos = 0usize;
    let mut delims = [0u8; PREFILTER_MAX_DELIM_DEPTH];
    let mut delim_depth = 0usize;
    let mut any_state = AnyPrefixState::None;
    let mut include_state = IncludeState::None;
    let mut hash_state = PrefilterHashState::None;
    let mut cfg_attr_bracket_depth: Option<usize> = None;
    let mut saw_any_colon_lt = false;
    let mut saw_capital_any = false;

    while let Some(&b) = bytes.get(pos) {
        // ASCII Rust whitespace (including `\x0b` vertical tab and `\x0c` form feed) preserves
        // token-pair state; non-ASCII whitespace falls back to `syn` via `b >= 0x80` below.
        if is_ascii_rust_whitespace(b) {
            pos = pos.saturating_add(1);
            continue;
        }

        // Line & nested block comments preserve token-pair state.
        if b == b'/' {
            match bytes.get(pos.saturating_add(1)) {
                Some(&b'/') => {
                    pos = pos.saturating_add(2);
                    while let Some(&c) = bytes.get(pos) {
                        pos = pos.saturating_add(1);
                        if c == b'\n' {
                            break;
                        }
                    }
                    continue;
                }
                Some(&b'*') => {
                    pos = pos.saturating_add(2);
                    let mut depth = 1usize;
                    while depth > 0 {
                        let Some(&c) = bytes.get(pos) else {
                            return true;
                        };
                        let next = bytes.get(pos.saturating_add(1)).copied();
                        if c == b'/' && next == Some(b'*') {
                            depth = depth.saturating_add(1);
                            pos = pos.saturating_add(2);
                        } else if c == b'*' && next == Some(b'/') {
                            depth = depth.saturating_sub(1);
                            pos = pos.saturating_add(2);
                        } else {
                            pos = pos.saturating_add(1);
                        }
                    }
                    continue;
                }
                _ => {}
            }
        }

        // Standard string literal `"..."`.
        if b == b'"' {
            let Some(next) = skip_quoted_string(bytes, pos) else {
                return true;
            };
            pos = next;
            any_state = AnyPrefixState::None;
            include_state = IncludeState::None;
            hash_state = PrefilterHashState::None;
            continue;
        }

        // Char literal or lifetime `'...`.
        if b == b'\'' {
            let Some(token) = skip_char_or_lifetime(src, bytes, pos) else {
                return true;
            };
            match token {
                CharOrLifetime::Char { next } => {
                    pos = next;
                    any_state = AnyPrefixState::None;
                    include_state = IncludeState::None;
                    hash_state = PrefilterHashState::None;
                }
                CharOrLifetime::Lifetime { next, ident } => {
                    // In macro token streams (`proc_macro2`), `'ident` and `'r#ident` tokenize as
                    // `Punct('\'')` followed by `Ident`, so inspect the lifetime identifier before
                    // skipping it.
                    if is_forbidden_prefilter_ident(ident) {
                        return true;
                    }
                    if ident == b"Any" {
                        saw_capital_any = true;
                    }
                    if cfg_attr_bracket_depth.is_some() && ident == b"path" {
                        return true;
                    }
                    pos = next;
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
            continue;
        }

        // Numeric literal `0..=9` (skip identifier-like suffix such as `0x1f`, `10_usize`).
        if b.is_ascii_digit() {
            pos = pos.saturating_add(1);
            while bytes.get(pos).is_some_and(|&c| is_ascii_ident_continue(c)) {
                pos = pos.saturating_add(1);
            }
            any_state = AnyPrefixState::None;
            include_state = IncludeState::None;
            hash_state = PrefilterHashState::None;
            continue;
        }

        // Identifiers, raw identifiers (`r#ident`), and prefixed string/char literals.
        if is_ascii_ident_start(b) {
            // Byte char literal `b'...'`.
            if b == b'b' && bytes.get(pos.saturating_add(1)) == Some(&b'\'') {
                let Some(next) = skip_byte_char_literal(bytes, pos.saturating_add(1)) else {
                    return true;
                };
                pos = next;
                any_state = AnyPrefixState::None;
                include_state = IncludeState::None;
                hash_state = PrefilterHashState::None;
                continue;
            }

            // Byte or C string literal `b"..."` / `c"..."`.
            if (b == b'b' || b == b'c') && bytes.get(pos.saturating_add(1)) == Some(&b'"') {
                let Some(next) = skip_quoted_string(bytes, pos.saturating_add(1)) else {
                    return true;
                };
                pos = next;
                any_state = AnyPrefixState::None;
                include_state = IncludeState::None;
                hash_state = PrefilterHashState::None;
                continue;
            }

            // Raw string literal `r#*"..."#*`, `br#*"..."#*`, `cr#*"..."#*`.
            let raw_r_pos = if b == b'r' {
                Some(pos)
            } else if (b == b'b' || b == b'c') && bytes.get(pos.saturating_add(1)) == Some(&b'r') {
                Some(pos.saturating_add(1))
            } else {
                None
            };
            if let Some(r_pos) = raw_r_pos {
                match try_skip_raw_string(bytes, r_pos) {
                    Ok(Some(next)) => {
                        pos = next;
                        any_state = AnyPrefixState::None;
                        include_state = IncludeState::None;
                        hash_state = PrefilterHashState::None;
                        continue;
                    }
                    Err(()) => return true,
                    Ok(None) => {}
                }
            }

            // Raw identifier `r#ident`.
            let is_raw_ident = b == b'r'
                && bytes.get(pos.saturating_add(1)) == Some(&b'#')
                && bytes
                    .get(pos.saturating_add(2))
                    .is_some_and(|&c| is_ascii_ident_start(c));
            let ident_start = if is_raw_ident {
                if hash_state == PrefilterHashState::ExpectAttrHead {
                    return true;
                }
                pos.saturating_add(2)
            } else {
                pos
            };
            let mut end = ident_start.saturating_add(1);
            while bytes.get(end).is_some_and(|&c| is_ascii_ident_continue(c)) {
                end = end.saturating_add(1);
            }
            if bytes.get(end).is_some_and(|&c| c >= 0x80) {
                return true;
            }
            let ident = bytes.get(ident_start..end).unwrap_or_default();
            pos = end;

            if is_forbidden_prefilter_ident(ident) {
                return true;
            }
            if ident == b"Any" {
                saw_capital_any = true;
            }
            if any_state == AnyPrefixState::AnyColon2 && matches!(ident, b"Any" | b"any") {
                return true;
            }
            if hash_state == PrefilterHashState::ExpectAttrHead {
                if ident == b"path" {
                    return true;
                }
                if ident == b"cfg_attr" && cfg_attr_bracket_depth.is_none() {
                    cfg_attr_bracket_depth = Some(delim_depth);
                }
            }
            if cfg_attr_bracket_depth.is_some() && ident == b"path" {
                return true;
            }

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
            continue;
        }

        // Conservative fallback on any non-ASCII byte outside comments/strings/char literals.
        if b >= 0x80 {
            return true;
        }

        // ASCII punctuation & delimiter tracking.
        pos = pos.saturating_add(1);
        match b {
            b'(' | b'[' | b'{' => {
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
            b')' | b']' | b'}' => {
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
                any_state = match any_state {
                    AnyPrefixState::AnyIdent => AnyPrefixState::AnyColon1,
                    AnyPrefixState::AnyColon1 => AnyPrefixState::AnyColon2,
                    AnyPrefixState::None | AnyPrefixState::AnyColon2 => AnyPrefixState::None,
                };
                include_state = IncludeState::None;
                hash_state = PrefilterHashState::None;
            }
            b'!' => {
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
                hash_state = PrefilterHashState::Hash;
                any_state = AnyPrefixState::None;
                include_state = IncludeState::None;
            }
            b'*' => {
                if any_state == AnyPrefixState::AnyColon2 {
                    return true;
                }
                any_state = AnyPrefixState::None;
                include_state = IncludeState::None;
                hash_state = PrefilterHashState::None;
            }
            b'<' => {
                if any_state == AnyPrefixState::AnyColon2 {
                    saw_any_colon_lt = true;
                }
                any_state = AnyPrefixState::None;
                include_state = IncludeState::None;
                hash_state = PrefilterHashState::None;
            }
            _ => {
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

fn workspace_first_party_dirs(workspace_root: &Path) -> Result<Vec<PathBuf>, String> {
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
    let mut rs_files = Vec::new();
    let mut member_dirs = workspace_first_party_dirs(workspace_root)?;
    let examples_dir = workspace_root.join("examples").join("rust");
    if !member_dirs.iter().any(|d| d == &examples_dir) && reject_symlink_dir(&examples_dir)? {
        member_dirs.push(examples_dir);
    }

    // Validate top-level parent directories are not symlinks either.
    for parent in ["crates", "bins", "examples"] {
        let _ = reject_symlink_dir(&workspace_root.join(parent))?;
    }

    member_dirs.sort();
    member_dirs.dedup();
    for dir in &member_dirs {
        if reject_symlink_dir(dir)? {
            collect_rs_files(dir, 0, &mut rs_files)?;
        }
    }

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
        member_dirs.len()
    ))
}

/// Cap worker concurrency to avoid SMT cache thrashing and per-thread syn AST arena bloat.
const MAX_WORKERS: usize = 16;

type FileCheckOutcome = Result<Vec<String>, String>;
type WorkerCheckBatch = Vec<(usize, FileCheckOutcome)>;

fn read_file_into(file: &Path, buf: &mut String) -> Result<(), String> {
    buf.clear();
    let mut f = File::open(file).map_err(|e| format!("failed reading {}: {e}", file.display()))?;
    f.read_to_string(buf)
        .map_err(|e| format!("failed reading {}: {e}", file.display()))?;
    Ok(())
}

/// Parses and visits `files` (already sorted by path) in parallel using LPT (largest-file-first)
/// dynamic scheduling, merging violations back in exact deterministic sorted-file order.
fn check_files_parallel(files: &[(PathBuf, u64)]) -> FileCheckOutcome {
    if files.len() <= 1 {
        let mut out = Vec::new();
        let mut src_buf = String::new();
        for (file, _) in files {
            read_file_into(file, &mut src_buf)?;
            let mut found = check_source(file, &src_buf)?;
            out.append(&mut found);
        }
        return Ok(out);
    }

    let mut order: Vec<usize> = (0..files.len()).collect();
    order.sort_by(|a, b| {
        let size_a = files.get(*a).map_or(0, |f| f.1);
        let size_b = files.get(*b).map_or(0, |f| f.1);
        size_b.cmp(&size_a).then_with(|| a.cmp(b))
    });

    let workers = thread::available_parallelism()
        .map_or(1, NonZeroUsize::get)
        .min(MAX_WORKERS)
        .min(files.len());
    let next_job = AtomicUsize::new(0);
    let order_ref = order.as_slice();

    let per_worker: Vec<WorkerCheckBatch> = thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            handles.push(scope.spawn(|| {
                let mut local = Vec::new();
                let mut src_buf = String::with_capacity(64 * 1024);
                loop {
                    let pos = next_job.fetch_add(1, Ordering::Relaxed);
                    let Some(&orig_idx) = order_ref.get(pos) else {
                        break;
                    };
                    if let Some((file, _)) = files.get(orig_idx) {
                        let res = read_file_into(file, &mut src_buf)
                            .and_then(|()| check_source(file, &src_buf));
                        local.push((orig_idx, res));
                    }
                }
                local
            }));
        }
        handles
            .into_iter()
            .map(|handle| {
                handle.join().unwrap_or_else(|_| {
                    vec![(0, Err(String::from("no-dyn worker thread panicked")))]
                })
            })
            .collect()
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

fn collect_rs_files(dir: &Path, depth: usize, out: &mut Vec<(PathBuf, u64)>) -> Result<(), String> {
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
            // ONLY skip `<crate_root>/target`, NEVER nested `src/**/target/` Rust modules!
            if depth == 0 && path.file_name().and_then(|n| n.to_str()) == Some("target") {
                continue;
            }
            collect_rs_files(&path, depth.saturating_add(1), out)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push((path, meta.len()));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};

    use super::{
        check_files_parallel, check_source, check_source_syn, collect_rs_files,
        may_contain_violation, workspace_first_party_dirs,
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
        let mut member_dirs = workspace_first_party_dirs(ws_root).expect("workspace dirs");
        let examples_dir = ws_root.join("examples").join("rust");
        if examples_dir.is_dir() && !member_dirs.iter().any(|d| d == &examples_dir) {
            member_dirs.push(examples_dir);
        }
        member_dirs.sort();
        member_dirs.dedup();

        let mut files = Vec::new();
        for dir in &member_dirs {
            if dir.is_dir() {
                collect_rs_files(dir, 0, &mut files).expect("collect workspace rs");
            }
        }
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
        std::thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| {
                    let mut src = String::with_capacity(64 * 1024);
                    loop {
                        let idx = next_idx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let Some((file, _)) = files.get(idx) else {
                            break;
                        };
                        super::read_file_into(file, &mut src).expect("read workspace file");
                        if may_contain_violation(&src) {
                            syn_fallbacks.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        } else {
                            fast_skipped.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                        let fast = check_source(file, &src).expect("prefilter check");
                        let reference = check_source_syn(file, &src).expect("syn check");
                        assert_eq!(fast, reference, "parity mismatch on {}", file.display());
                    }
                });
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
}
