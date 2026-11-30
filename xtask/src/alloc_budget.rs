//! Workspace allocation & clone-budget telemetry (`BL-112` / `ADR-024`).
//!
//! Scans non-test production source files across `crates/*/src/**/*.rs` and `bins/*/src/**/*.rs`
//! using `syn` AST visiting (skipping `#[cfg(test)]` modules/items, `#[test]` functions,
//! comments, string literals, and zero-cost `Arc::clone` / `Rc::clone` / `Bytes::clone` refcount
//! bumps) for both method-call AND fully-qualified UFCS/type-associated forms:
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
use std::fmt::{self, Write as _};
use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use syn::visit::{self, Visit};
use syn::{
    Attribute, Expr, ExprCall, ExprMethodCall, ItemConst, ItemEnum, ItemFn, ItemImpl, ItemMod,
    ItemStatic, ItemStruct, ItemTrait, Macro,
};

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
        let unbudgeted = per_crate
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
        unbudgeted.chain(stale).collect()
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

struct AllocVisitor {
    counts: AllocCounts,
}

impl<'ast> Visit<'ast> for AllocVisitor {
    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        if has_test_attr(&node.attrs) {
            return;
        }
        visit::visit_item_mod(self, node);
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        if has_test_attr(&node.attrs) {
            return;
        }
        visit::visit_item_fn(self, node);
    }

    fn visit_item_impl(&mut self, node: &'ast ItemImpl) {
        if has_test_attr(&node.attrs) {
            return;
        }
        visit::visit_item_impl(self, node);
    }

    fn visit_item_struct(&mut self, node: &'ast ItemStruct) {
        if has_test_attr(&node.attrs) {
            return;
        }
        visit::visit_item_struct(self, node);
    }

    fn visit_item_enum(&mut self, node: &'ast ItemEnum) {
        if has_test_attr(&node.attrs) {
            return;
        }
        visit::visit_item_enum(self, node);
    }

    fn visit_item_trait(&mut self, node: &'ast ItemTrait) {
        if has_test_attr(&node.attrs) {
            return;
        }
        visit::visit_item_trait(self, node);
    }

    fn visit_item_const(&mut self, node: &'ast ItemConst) {
        if has_test_attr(&node.attrs) {
            return;
        }
        visit::visit_item_const(self, node);
    }

    fn visit_item_static(&mut self, node: &'ast ItemStatic) {
        if has_test_attr(&node.attrs) {
            return;
        }
        visit::visit_item_static(self, node);
    }

    fn visit_expr_method_call(&mut self, call: &'ast ExprMethodCall) {
        let method_name = call.method.to_string();
        record_method(&mut self.counts, method_name.as_str());
        visit::visit_expr_method_call(self, call);
    }

    fn visit_expr_call(&mut self, call: &'ast ExprCall) {
        if let Expr::Path(expr_path) = call.func.as_ref()
            && let Some(last) = expr_path.path.segments.last()
            && (expr_path.path.segments.len() >= 2 || expr_path.qself.is_some())
        {
            let fn_name = last.ident.to_string();
            let is_refcount_clone = fn_name == "clone"
                && expr_path.qself.is_none()
                && is_zero_cost_refcount_path(&expr_path.path);
            if !is_refcount_clone {
                record_method(&mut self.counts, fn_name.as_str());
            }
        }
        visit::visit_expr_call(self, call);
    }

    fn visit_macro(&mut self, mac: &'ast Macro) {
        scan_macro_tokens(mac.tokens.clone(), &mut self.counts);
        visit::visit_macro(self, mac);
    }
}

/// Returns `true` when `path` is an explicit O(1) refcount bump (`Arc::clone`, `Rc::clone`,
/// `Bytes::clone`, or module-qualified variants like `std::sync::Arc::clone`, `bytes::Bytes::clone`).
fn is_zero_cost_refcount_path(path: &syn::Path) -> bool {
    let segs = &path.segments;
    if segs.len() < 2 {
        return false;
    }
    let Some(penultimate) = segs.iter().nth(segs.len().saturating_sub(2)) else {
        return false;
    };
    is_zero_cost_refcount_ident(penultimate.ident.to_string().as_str())
}

fn is_zero_cost_refcount_ident(ident: &str) -> bool {
    matches!(ident, "Arc" | "Rc" | "Bytes")
}

const fn record_method(counts: &mut AllocCounts, name: &str) {
    match name.as_bytes() {
        b"clone" => counts.clone = counts.clone.saturating_add(1),
        b"cloned" => counts.cloned = counts.cloned.saturating_add(1),
        b"clone_from" => counts.clone_from = counts.clone_from.saturating_add(1),
        b"to_owned" => counts.to_owned = counts.to_owned.saturating_add(1),
        b"to_string" => counts.to_string = counts.to_string.saturating_add(1),
        _ => {}
    }
}

/// Scans macro token streams (e.g., `format!`, `vec!`, `smallvec!`, `tracing::info!`) for both
/// method-call (`.clone()`, `.to_owned()`, `.to_string()`, `.cloned()`, `.clone_from(...)`) AND
/// fully-qualified (`Foo::clone(...)`, `Clone::clone(...)`, `ToOwned::to_owned(...)`,
/// `ToString::to_string(...)`, `<T as Clone>::clone(...)`) forms while exempting O(1) refcount
/// bumps (`Arc::clone`, `Rc::clone`, `Bytes::clone`).
fn scan_macro_tokens(stream: proc_macro2::TokenStream, counts: &mut AllocCounts) {
    let tokens: Vec<proc_macro2::TokenTree> = stream.into_iter().collect();
    let mut idx = 0usize;
    while idx < tokens.len() {
        let Some(tt) = tokens.get(idx) else {
            break;
        };
        if let proc_macro2::TokenTree::Group(group) = tt {
            scan_macro_tokens(group.stream(), counts);
        } else if let proc_macro2::TokenTree::Punct(p) = tt
            && p.as_char() == '.'
            && let Some(proc_macro2::TokenTree::Ident(ident)) = tokens.get(idx.saturating_add(1))
            && let Some(proc_macro2::TokenTree::Group(call_args)) =
                tokens.get(idx.saturating_add(2))
            && call_args.delimiter() == proc_macro2::Delimiter::Parenthesis
        {
            let name = ident.to_string();
            record_method(counts, name.as_str());
        } else if let proc_macro2::TokenTree::Punct(p1) = tt
            && p1.as_char() == ':'
            && p1.spacing() == proc_macro2::Spacing::Joint
            && let Some(proc_macro2::TokenTree::Punct(p2)) = tokens.get(idx.saturating_add(1))
            && p2.as_char() == ':'
            && let Some(proc_macro2::TokenTree::Ident(ident)) = tokens.get(idx.saturating_add(2))
            && let Some(proc_macro2::TokenTree::Group(call_args)) =
                tokens.get(idx.saturating_add(3))
            && call_args.delimiter() == proc_macro2::Delimiter::Parenthesis
        {
            let name = ident.to_string();
            let is_refcount_clone = name == "clone"
                && idx > 0
                && matches!(
                    tokens.get(idx.saturating_sub(1)),
                    Some(proc_macro2::TokenTree::Ident(prev))
                        if is_zero_cost_refcount_ident(prev.to_string().as_str())
                );
            if !is_refcount_clone {
                record_method(counts, name.as_str());
            }
        }
        idx = idx.saturating_add(1);
    }
}

/// Returns `true` iff `attrs` marks a test-only item (`#[test]` or `#[cfg(test)]` /
/// `#[cfg(all(test, ...))]`, while NOT treating `#[cfg(not(test))]` as test-only).
fn has_test_attr(attrs: &[Attribute]) -> bool {
    for attr in attrs {
        if attr.path().is_ident("test") {
            return true;
        }
        if attr.path().is_ident("cfg") {
            let mut is_test = false;
            let _ = attr.parse_nested_meta(|meta| {
                if meta.path.is_ident("test") {
                    is_test = true;
                } else if meta.path.is_ident("all") {
                    let _ = meta.parse_nested_meta(|inner| {
                        if inner.path.is_ident("test") {
                            is_test = true;
                        }
                        Ok(())
                    });
                }
                Ok(())
            });
            if is_test {
                return true;
            }
        }
    }
    false
}

fn scan_source(file: &Path, src: &str) -> Result<AllocCounts, String> {
    let parsed = syn::parse_file(src)
        .map_err(|e| format!("failed to parse Rust file {}: {e}", file.display()))?;
    let mut visitor = AllocVisitor {
        counts: AllocCounts {
            files: 1,
            ..AllocCounts::default()
        },
    };
    visitor.visit_file(&parsed);
    Ok(visitor.counts)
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

/// Non-test allocation counts of every crate under `crates/` and `bins/` that has a `src/`.
fn count_workspace(workspace_root: &Path) -> Result<BTreeMap<String, AllocCounts>, String> {
    let mut per_crate: BTreeMap<String, AllocCounts> = BTreeMap::new();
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
            let mut rs_files = Vec::new();
            collect_rs_files(&src_dir, &mut rs_files)?;
            rs_files.sort();

            let mut crate_counts = AllocCounts::default();
            for file in &rs_files {
                let src = fs::read_to_string(file)
                    .map_err(|e| format!("failed reading {}: {e}", file.display()))?;
                let file_counts = scan_source(file, &src)?;
                crate_counts.add_assign(file_counts);
            }
            if per_crate.insert(crate_name.clone(), crate_counts).is_some() {
                return Err(format!(
                    "crate directory name `{crate_name}` appears under both crates/ and bins/"
                ));
            }
        }
    }
    Ok(per_crate)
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
            collect_rs_files(&path, out)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::{Path, PathBuf};

    use super::{AllocBudgetConfig, AllocCounts, Budget, BudgetViolation, scan_source};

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
        let counts = scan_source(Path::new("sample.rs"), src).unwrap();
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
        let counts = scan_source(Path::new("qualified.rs"), src).unwrap();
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

    /// A scratch workspace removed on drop.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(tag: &str) -> Self {
            let root = std::env::temp_dir()
                .join(format!("xtask-alloc-budget-{tag}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(&root).expect("create scratch root");
            Self(root)
        }

        fn write(&self, rel: &str, text: &str) {
            let path = self.0.join(rel);
            fs::create_dir_all(path.parent().expect("parent")).expect("create parent");
            fs::write(path, text).expect("write fixture");
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn alloc_budget_new_crate_needs_an_entry() {
        let scratch = Scratch::new("new-crate");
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
        let ok = super::run(&scratch.0, &flags);
        assert!(ok.is_ok(), "{ok:?}");

        scratch.write("crates/hpm-new/src/lib.rs", "pub fn g() {}\n");
        let err = super::run(&scratch.0, &flags).expect_err("a new crate needs an entry");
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
        let err = super::run(&scratch.0, &flags).expect_err("over the ceiling");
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
}
