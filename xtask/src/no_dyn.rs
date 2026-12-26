//! AST (`syn`) + macro token-stream enforcement of Law 1: ZERO first-party `dyn Trait`,
//! `std::any::Any`, downcasting, `#[path = ...]`, or `include!` in `crates/hpm-*` and
//! `bins/hpm-cli`.

use std::fs;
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

fn check_source(file: &Path, src: &str) -> Result<Vec<String>, String> {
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

/// Parses and visits `files` (already sorted by path) in parallel using LPT (largest-file-first)
/// dynamic scheduling, merging violations back in exact deterministic sorted-file order.
fn check_files_parallel(files: &[(PathBuf, u64)]) -> FileCheckOutcome {
    if files.len() <= 1 {
        let mut out = Vec::new();
        for (file, _) in files {
            let src = fs::read_to_string(file)
                .map_err(|e| format!("failed reading {}: {e}", file.display()))?;
            let mut found = check_source(file, &src)?;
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
                loop {
                    let pos = next_job.fetch_add(1, Ordering::Relaxed);
                    let Some(&orig_idx) = order_ref.get(pos) else {
                        break;
                    };
                    if let Some((file, _)) = files.get(orig_idx) {
                        let res = fs::read_to_string(file)
                            .map_err(|e| format!("failed reading {}: {e}", file.display()))
                            .and_then(|src| check_source(file, &src));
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
    use std::path::Path;

    use super::{check_files_parallel, check_source, collect_rs_files};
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
}
