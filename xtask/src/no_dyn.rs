//! AST (`syn`) + macro token-stream enforcement of Law 1: ZERO first-party `dyn Trait`,
//! `std::any::Any`, downcasting, `#[path = ...]`, or `include!` in `crates/hpm-*` and
//! `bins/hpm-cli`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use proc_macro2::{Delimiter, TokenStream, TokenTree};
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

impl NoDynVisitor<'_> {
    fn record(&mut self, kind: &'static str, detail: impl Into<String>) {
        self.violations.push(Violation {
            file: self.file.to_path_buf(),
            kind,
            detail: detail.into(),
        });
    }

    fn inspect_use_tree(&mut self, tree: &UseTree, prefix: &mut Vec<String>) {
        match tree {
            UseTree::Path(p) => {
                prefix.push(p.ident.to_string());
                self.inspect_use_tree(&p.tree, prefix);
                let _ = prefix.pop();
            }
            UseTree::Name(n) => {
                let name = n.ident.to_string();
                if is_any_use_prefix(prefix) && name == "Any" {
                    self.record(
                        "any_trait",
                        format!("forbidden `{}::Any` import", prefix.join("::")),
                    );
                }
            }
            UseTree::Rename(r) => {
                let name = r.ident.to_string();
                if is_any_use_prefix(prefix) && name == "Any" {
                    self.record(
                        "any_trait",
                        format!(
                            "forbidden `{}::Any as {}` import",
                            prefix.join("::"),
                            r.rename
                        ),
                    );
                }
            }
            UseTree::Glob(_) => {
                if is_any_use_prefix(prefix) {
                    self.record(
                        "any_trait",
                        format!(
                            "forbidden `{}::*` glob import exposing Any",
                            prefix.join("::")
                        ),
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

fn is_any_use_prefix(prefix: &[String]) -> bool {
    matches!(prefix, [a, b] if (a == "std" || a == "core") && b == "any")
        || matches!(prefix, [a] if a == "any")
}

impl<'ast> Visit<'ast> for NoDynVisitor<'_> {
    fn visit_type_trait_object(&mut self, node: &'ast TypeTraitObject) {
        self.record("dyn_trait_object", "forbidden `dyn Trait` object type");
        visit::visit_type_trait_object(self, node);
    }

    fn visit_use_tree(&mut self, node: &'ast UseTree) {
        let mut prefix = Vec::new();
        self.inspect_use_tree(node, &mut prefix);
        visit::visit_use_tree(self, node);
    }

    fn visit_path(&mut self, path: &'ast SynPath) {
        let segments: Vec<String> = path
            .segments
            .iter()
            .map(|seg| seg.ident.to_string())
            .collect();
        let is_any_path = matches!(
            segments.as_slice(),
            [a, b, c, ..] if (a == "std" || a == "core") && b == "any" && c == "Any"
        ) || matches!(
            segments.as_slice(),
            [a, b, ..] if a == "any" && b == "Any"
        );
        if is_any_path {
            self.record(
                "any_trait",
                format!("forbidden `{}` usage", segments.join("::")),
            );
        }
        visit::visit_path(self, path);
    }

    fn visit_expr_method_call(&mut self, call: &'ast ExprMethodCall) {
        let name = call.method.to_string();
        if FORBIDDEN_DOWNCAST_NAMES.contains(&name.as_str()) {
            self.record(
                "type_erased_downcast",
                format!("forbidden type-erased method call `.{name}()`"),
            );
        }
        visit::visit_expr_method_call(self, call);
    }

    fn visit_expr_call(&mut self, call: &'ast ExprCall) {
        if let Expr::Path(ep) = call.func.as_ref()
            && let Some(last) = ep.path.segments.last()
        {
            let name = last.ident.to_string();
            if FORBIDDEN_DOWNCAST_NAMES.contains(&name.as_str()) {
                self.record(
                    "type_erased_downcast",
                    format!("forbidden type-erased UFCS call `::{name}()`"),
                );
            }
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

fn scan_token_stream(stream: TokenStream, visitor: &mut NoDynVisitor<'_>, mode: TokenScanMode) {
    let trees: Vec<TokenTree> = stream.into_iter().collect();
    for (idx, tt) in trees.iter().enumerate() {
        match tt {
            TokenTree::Ident(ident) => {
                let s = ident.to_string();
                if s == "dyn" {
                    visitor.record(
                        "dyn_in_macro",
                        "forbidden `dyn` keyword inside macro invocation",
                    );
                } else if FORBIDDEN_DOWNCAST_NAMES.contains(&s.as_str()) {
                    visitor.record(
                        "downcast_in_macro",
                        format!("forbidden `{s}` identifier inside macro invocation"),
                    );
                } else if s == "include"
                    && matches!(trees.get(idx.saturating_add(1)), Some(TokenTree::Punct(p)) if p.as_char() == '!')
                {
                    visitor.record(
                        "include_in_macro",
                        "forbidden `include!` invocation inside macro tokens",
                    );
                } else if s == "Any" {
                    let prev_is_colon = idx >= 2
                        && matches!(trees.get(idx.saturating_sub(1)), Some(TokenTree::Punct(p)) if p.as_char() == ':')
                        && matches!(trees.get(idx.saturating_sub(2)), Some(TokenTree::Punct(p)) if p.as_char() == ':');
                    let prev_is_any_mod = idx >= 3
                        && matches!(trees.get(idx.saturating_sub(3)), Some(TokenTree::Ident(id)) if *id == "any");
                    if prev_is_colon && prev_is_any_mod {
                        visitor.record(
                            "any_in_macro",
                            "forbidden `any::Any` inside macro invocation",
                        );
                    }
                } else if mode == TokenScanMode::CfgAttrFallback && s == "path" {
                    visitor.record(
                        "path_attribute",
                        "forbidden `path` attribute inside `cfg_attr`",
                    );
                }
            }
            TokenTree::Punct(p) if p.as_char() == '#' => {
                let next_idx = if matches!(trees.get(idx.saturating_add(1)), Some(TokenTree::Punct(q)) if q.as_char() == '!')
                {
                    idx.saturating_add(2)
                } else {
                    idx.saturating_add(1)
                };
                if let Some(TokenTree::Group(g)) = trees.get(next_idx)
                    && g.delimiter() == Delimiter::Bracket
                {
                    let inner: Vec<TokenTree> = g.stream().into_iter().collect();
                    if matches!(inner.first(), Some(TokenTree::Ident(id)) if *id == "path") {
                        visitor.record(
                            "path_attribute",
                            "forbidden `#[path = ...]` attribute inside macro invocation",
                        );
                    } else if matches!(inner.first(), Some(TokenTree::Ident(id)) if *id == "cfg_attr")
                        && let Some(TokenTree::Group(cfg_args)) = inner.get(1)
                    {
                        visitor.inspect_cfg_attr_tokens(&cfg_args.stream());
                    }
                }
            }
            TokenTree::Group(group) => {
                scan_token_stream(group.stream(), visitor, mode);
            }
            TokenTree::Punct(_) | TokenTree::Literal(_) => {}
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

    rs_files.sort();
    let mut all_violations = Vec::new();
    for file in &rs_files {
        let src = fs::read_to_string(file)
            .map_err(|e| format!("failed reading {}: {e}", file.display()))?;
        let mut found = check_source(file, &src)?;
        all_violations.append(&mut found);
    }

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

fn collect_rs_files(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) -> Result<(), String> {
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
            out.push(path);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::check_source;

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
}
