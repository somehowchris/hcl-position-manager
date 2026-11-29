//! AST (`syn`) + macro token-stream enforcement of Law 1: ZERO first-party `dyn Trait`,
//! `std::any::Any`, downcasting, `#[path = ...]`, or `include!` in `crates/hpm-*` and
//! `bins/hpm-cli`.

use std::fs;
use std::path::{Path, PathBuf};

use syn::visit::{self, Visit};
use syn::{Attribute, ExprMethodCall, Macro, Path as SynPath, TypeTraitObject};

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

impl NoDynVisitor<'_> {
    fn record(&mut self, kind: &'static str, detail: impl Into<String>) {
        self.violations.push(Violation {
            file: self.file.to_path_buf(),
            kind,
            detail: detail.into(),
        });
    }
}

impl<'ast> Visit<'ast> for NoDynVisitor<'_> {
    fn visit_type_trait_object(&mut self, node: &'ast TypeTraitObject) {
        self.record("dyn_trait_object", "forbidden `dyn Trait` object type");
        visit::visit_type_trait_object(self, node);
    }

    fn visit_path(&mut self, path: &'ast SynPath) {
        let segments: Vec<String> = path
            .segments
            .iter()
            .map(|seg| seg.ident.to_string())
            .collect();
        let is_any_path = matches!(
            segments.as_slice(),
            [a, b, c] if (a == "std" || a == "core") && b == "any" && c == "Any"
        ) || matches!(segments.as_slice(), [a, b] if a == "any" && b == "Any");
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
        if matches!(
            name.as_str(),
            "downcast" | "downcast_ref" | "downcast_mut" | "as_any" | "as_any_mut"
        ) {
            self.record(
                "type_erased_downcast",
                format!("forbidden type-erased method call `.{name}()`"),
            );
        }
        visit::visit_expr_method_call(self, call);
    }

    fn visit_attribute(&mut self, attr: &'ast Attribute) {
        if attr.path().is_ident("path") {
            self.record(
                "path_attribute",
                "forbidden `#[path = ...]` attribute bypassing directory scan",
            );
        }
        visit::visit_attribute(self, attr);
    }

    fn visit_macro(&mut self, mac: &'ast Macro) {
        if let Some(ident) = mac.path.get_ident()
            && *ident == "include"
        {
            self.record(
                "include_macro",
                "forbidden `include!` macro bypassing directory scan",
            );
        }
        scan_token_stream_for_dyn(mac.tokens.clone(), self);
        visit::visit_macro(self, mac);
    }
}

fn scan_token_stream_for_dyn(stream: proc_macro2::TokenStream, visitor: &mut NoDynVisitor<'_>) {
    for tt in stream {
        match tt {
            proc_macro2::TokenTree::Ident(ident) if ident == "dyn" => {
                visitor.record(
                    "dyn_in_macro",
                    "forbidden `dyn` keyword inside macro invocation",
                );
            }
            proc_macro2::TokenTree::Group(group) => {
                scan_token_stream_for_dyn(group.stream(), visitor);
            }
            _ => {}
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

#[expect(
    clippy::redundant_pub_crate,
    reason = "binary-crate private module cannot use pub without triggering unreachable_pub"
)]
pub(crate) fn run(workspace_root: &Path) -> Result<String, String> {
    let mut rs_files = Vec::new();
    let crates_dir = workspace_root.join("crates");
    if crates_dir.exists() {
        let entries = fs::read_dir(&crates_dir)
            .map_err(|e| format!("failed reading {}: {e}", crates_dir.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("dir entry error: {e}"))?;
            let path = entry.path();
            let name = entry.file_name();
            if path.is_dir() && name.to_string_lossy().starts_with("hpm-") {
                collect_rs_files(&path, &mut rs_files)?;
            }
        }
    }

    let cli_dir = workspace_root.join("bins").join("hpm-cli");
    if cli_dir.exists() {
        collect_rs_files(&cli_dir, &mut rs_files)?;
    }

    let examples_dir = workspace_root.join("examples").join("rust");
    if examples_dir.exists() {
        collect_rs_files(&examples_dir, &mut rs_files)?;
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
        "no-dyn PASS: scanned {} first-party Rust source files across crates/hpm-*, bins/hpm-cli, and examples/rust (0 dyn / 0 Any / 0 downcasts)",
        rs_files.len()
    ))
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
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
            if path.file_name().and_then(|n| n.to_str()) == Some("target") {
                continue;
            }
            collect_rs_files(&path, out)?;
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
}
