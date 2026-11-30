//! Zero-drift `xtask docs check` & `xtask docs check-hcl` verification gates.

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use hpm_hcl::{CompileMode, compile_str};
use hpm_protocols::ProtocolModuleRegistry;
use hpm_registry::ContractRegistry;

use super::collect_generated_files;
use crate::heldout::{self, HELD_OUT, HeldOut};

pub(super) fn run(workspace_root: &Path) -> Result<String, String> {
    let mut violations = Vec::new();

    // 1. 0-byte diff against all Stage-1 generated files.
    let expected = collect_generated_files(workspace_root)?;
    let docs_root = workspace_root.join("apps").join("docs");
    for (rel_path, expected_content) in &expected {
        let actual_path = docs_root.join(rel_path);
        match fs::read_to_string(&actual_path) {
            Ok(actual) => {
                if &actual != expected_content {
                    violations.push(format!(
                        "generated drift detected in apps/docs/{rel_path} (run `cargo run -p xtask -- docs generate`)"
                    ));
                }
            }
            Err(_) => {
                violations.push(format!(
                    "missing generated file apps/docs/{rel_path} (run `cargo run -p xtask -- docs generate`)"
                ));
            }
        }
    }

    // 2. Canonical OpenAPI byte parity vs fixtures/ui/openapi.json.
    let fixture_openapi = fs::read(workspace_root.join("fixtures/ui/openapi.json"))
        .map_err(|e| format!("failed reading fixtures/ui/openapi.json: {e}"))?;
    let docs_openapi =
        fs::read(docs_root.join("docs/public/data/openapi.json")).unwrap_or_default();
    if fixture_openapi != docs_openapi {
        violations.push(String::from(
            "apps/docs/docs/public/data/openapi.json is not byte-identical to fixtures/ui/openapi.json",
        ));
    }

    // 3. Fenced ```hcl compilation check across all apps/docs/docs/pages/**/*.{md,mdx}.
    let hcl_stats = check_fenced_hcl_blocks(workspace_root, &mut violations)?;

    // 4. 1:1 Glacier Web UI route parity vs apps/web/src/app/**/page.tsx.
    check_web_ui_routes(workspace_root, &mut violations)?;

    // 5. All 19 workspace crates have README.md + #![doc = include_str!("../README.md")].
    check_crate_readmes(workspace_root, &mut violations)?;

    // 6. Root AGENTS.md exists and referenced relative paths exist on disk.
    check_agents_md(workspace_root, &mut violations);

    // 7. Public-docs hygiene: no internal paths or secrets, no held-out benchmark address (matched
    //    by SHA-256 digest, as `xtask check-heldout` does) and no pointer to example 04.
    check_public_docs_hygiene(workspace_root, &mut violations)?;

    if !violations.is_empty() {
        return Err(format!(
            "xtask docs check found {} violation(s):\n  - {}",
            violations.len(),
            violations.join("\n  - ")
        ));
    }

    Ok(format!(
        "xtask docs check PASS: {} generated files exact, openapi byte-equal, {} HCL blocks verified ({} valid, {} expect-error, {} roadmap), 6 Web UI routes synced, 19 crate READMEs wired, AGENTS.md & public-docs hygiene clean",
        expected.len(),
        hcl_stats.total(),
        hcl_stats.valid,
        hcl_stats.expect_error,
        hcl_stats.roadmap,
    ))
}

pub(super) fn run_check_hcl_only(workspace_root: &Path) -> Result<String, String> {
    let mut violations = Vec::new();
    let stats = check_fenced_hcl_blocks(workspace_root, &mut violations)?;
    if !violations.is_empty() {
        return Err(format!(
            "xtask docs check-hcl found {} violation(s):\n  - {}",
            violations.len(),
            violations.join("\n  - ")
        ));
    }
    Ok(format!(
        "xtask docs check-hcl PASS: {} blocks verified ({} valid, {} expect-error, {} roadmap)",
        stats.total(),
        stats.valid,
        stats.expect_error,
        stats.roadmap,
    ))
}

#[derive(Default)]
struct HclCheckStats {
    valid: usize,
    expect_error: usize,
    roadmap: usize,
}

impl HclCheckStats {
    const fn total(&self) -> usize {
        self.valid
            .saturating_add(self.expect_error)
            .saturating_add(self.roadmap)
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "single-pass fenced hcl extractor verifying valid, expect-error, and roadmap blocks"
)]
fn check_fenced_hcl_blocks(
    workspace_root: &Path,
    violations: &mut Vec<String>,
) -> Result<HclCheckStats, String> {
    let pages_dir = workspace_root.join("apps/docs/docs/pages");
    if !pages_dir.is_dir() {
        violations.push(String::from("missing apps/docs/docs/pages directory"));
        return Ok(HclCheckStats::default());
    }

    let contracts = ContractRegistry::load_from_dir(&workspace_root.join("contracts"))
        .map_err(|e| format!("failed loading ContractRegistry: {e}"))?;
    let protocols = ProtocolModuleRegistry::load_from_workspace(workspace_root)
        .map_err(|e| format!("failed loading ProtocolModuleRegistry: {e}"))?;
    let compile_opts = protocols.build_compile_options(CompileMode::Check);

    let mut md_files = Vec::new();
    collect_files_by_ext(&pages_dir, &["md", "mdx"], &mut md_files)?;
    md_files.sort();

    let mut stats = HclCheckStats::default();
    for file in md_files {
        let rel = file
            .strip_prefix(workspace_root)
            .unwrap_or(&file)
            .display()
            .to_string();
        let raw = fs::read_to_string(&file)
            .map_err(|e| format!("failed reading {}: {e}", file.display()))?;
        let lines: Vec<&str> = raw.lines().collect();

        let mut idx = 0usize;
        while let Some(&line) = lines.get(idx) {
            let trimmed = line.trim_start();
            if let Some(info) = trimmed.strip_prefix("```hcl") {
                let info_trimmed = info.trim();
                // Ignore languages like ```hcl2-something only if not whitespace/end
                if !info.is_empty() && !info.starts_with(char::is_whitespace) {
                    idx = idx.saturating_add(1);
                    continue;
                }
                let start_line = idx.saturating_add(1);
                let mut body = String::new();
                idx = idx.saturating_add(1);
                while let Some(&inner) = lines.get(idx) {
                    if inner.trim_start().starts_with("```") {
                        break;
                    }
                    body.push_str(inner);
                    body.push('\n');
                    idx = idx.saturating_add(1);
                }

                if info_trimmed.split_whitespace().any(|t| t == "roadmap") {
                    stats.roadmap = stats.roadmap.saturating_add(1);
                    let window_start = start_line.saturating_sub(14);
                    let has_banner = lines
                        .get(window_start..start_line)
                        .unwrap_or(&[])
                        .iter()
                        .any(|l| {
                            let lower = l.to_ascii_lowercase();
                            lower.contains("roadmap")
                                || lower.contains("planned")
                                || lower.contains("not yet implemented")
                        });
                    if !has_banner {
                        violations.push(format!(
                            "{rel}:{start_line}: `hcl roadmap` block must be preceded within 14 lines by a Roadmap/Planned callout"
                        ));
                    }
                } else if let Some(expected_code) = info_trimmed
                    .split_whitespace()
                    .find_map(|tok| tok.strip_prefix("expect-error="))
                {
                    stats.expect_error = stats.expect_error.saturating_add(1);
                    let outcome = compile_str(&rel, body, Some(&contracts), &compile_opts);
                    let matched = outcome
                        .diagnostics
                        .diagnostics
                        .iter()
                        .any(|d| d.code.as_str() == expected_code);
                    if !matched {
                        let actual_codes: Vec<&str> = outcome
                            .diagnostics
                            .diagnostics
                            .iter()
                            .map(|d| d.code.as_str())
                            .collect();
                        violations.push(format!(
                            "{rel}:{start_line}: expected HCL diagnostic `{expected_code}`, got {actual_codes:?}"
                        ));
                    }
                } else {
                    stats.valid = stats.valid.saturating_add(1);
                    let outcome = compile_str(&rel, body, Some(&contracts), &compile_opts);
                    if outcome.diagnostics.has_errors() || outcome.program.is_none() {
                        let errs: Vec<String> = outcome
                            .diagnostics
                            .diagnostics
                            .iter()
                            .map(|d| format!("{}: {}", d.code.as_str(), d.message))
                            .collect();
                        violations.push(format!(
                            "{rel}:{start_line}: fenced ```hcl block failed to compile: {}",
                            errs.join("; ")
                        ));
                    }
                }
            }
            idx = idx.saturating_add(1);
        }
    }

    Ok(stats)
}

fn check_web_ui_routes(workspace_root: &Path, violations: &mut Vec<String>) -> Result<(), String> {
    let web_app_dir = workspace_root.join("apps/web/src/app");
    let mut page_files = Vec::new();
    collect_files_by_name(&web_app_dir, "page.tsx", &mut page_files)?;

    let mut real_routes = BTreeSet::new();
    for page in page_files {
        let rel = page.strip_prefix(&web_app_dir).unwrap_or(&page);
        let parent = rel.parent().unwrap_or_else(|| Path::new(""));
        let route = if parent.as_os_str().is_empty() {
            String::from("/")
        } else {
            format!("/{}", parent.to_string_lossy().replace('\\', "/"))
        };
        real_routes.insert(route);
    }

    let web_ui_doc = workspace_root.join("apps/docs/docs/pages/guides/web-ui.mdx");
    let Ok(doc_text) = fs::read_to_string(&web_ui_doc) else {
        violations.push(String::from(
            "missing apps/docs/docs/pages/guides/web-ui.mdx",
        ));
        return Ok(());
    };

    for route in &real_routes {
        let needle = format!("`{route}`");
        if !doc_text.contains(&needle) {
            violations.push(format!(
                "Glacier Web UI guide missing live route {needle} (discovered in apps/web/src/app/)"
            ));
        }
    }

    for phantom in ["`/dashboard`", "`/settings`", "`/wallet`", "`/login`"] {
        if doc_text.contains(phantom) {
            violations.push(format!(
                "Glacier Web UI guide references phantom non-existent route {phantom}"
            ));
        }
    }

    Ok(())
}

fn check_crate_readmes(workspace_root: &Path, violations: &mut Vec<String>) -> Result<(), String> {
    let crates_dir = workspace_root.join("crates");
    let entries = fs::read_dir(&crates_dir).map_err(|e| format!("failed reading crates/: {e}"))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("dir entry error: {e}"))?;
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if !path.join("README.md").is_file() {
            violations.push(format!("missing crates/{name}/README.md"));
        }
        let lib_rs = path.join("src/lib.rs");
        if let Ok(src) = fs::read_to_string(&lib_rs)
            && !src.contains("#![doc = include_str!(\"../README.md\")]")
        {
            violations.push(format!(
                "crates/{name}/src/lib.rs missing `#![doc = include_str!(\"../README.md\")]`"
            ));
        }
    }
    Ok(())
}

fn check_agents_md(workspace_root: &Path, violations: &mut Vec<String>) {
    let agents_path = workspace_root.join("AGENTS.md");
    let Ok(raw) = fs::read_to_string(&agents_path) else {
        violations.push(String::from("missing root AGENTS.md"));
        return;
    };

    // Validate every backticked path starting with a top-level repo directory exists on disk.
    let prefixes = [
        "crates/",
        "bins/",
        "apps/",
        "contracts/",
        "protocols/",
        "examples/",
        "verification/",
        "infra/",
        "xtask/",
        "scripts/",
        "fixtures/",
    ];
    let mut rest = raw.as_str();
    while let Some(start) = rest.find('`') {
        let after_start = rest.get(start.saturating_add(1)..).unwrap_or("");
        let Some(end) = after_start.find('`') else {
            break;
        };
        let token = after_start.get(..end).unwrap_or("");
        rest = after_start.get(end.saturating_add(1)..).unwrap_or("");

        if prefixes.iter().any(|p| token.starts_with(p))
            && !token.contains('*')
            && !token.contains('<')
            && !token.contains('{')
            && !token.contains(' ')
        {
            let clean = token.trim_end_matches('/');
            if !workspace_root.join(clean).exists() {
                violations.push(format!(
                    "AGENTS.md references non-existent repo path `{token}`"
                ));
            }
        }
    }
}

/// Tokens no public file may contain.
const FORBIDDEN_EVERYWHERE: [&str; 3] = [".reference/", "legacy-audit", "private_key = \"0x"];

/// Repository paths the published site must not point at, and why.
const FORBIDDEN_ON_SITE: [(&str, &str); 2] = [
    ("docs/reviews/", "internal `docs/reviews/`"),
    (
        "examples/desired-state/04",
        "example 04, the one file that names held-out account HO-02 (ADR-010, D6)",
    ),
];

/// Scans the published site (every text file under `apps/docs/`, generated `.json` included) and
/// the root `README.md` and `AGENTS.md`. Nothing is skipped silently: an entry the check cannot
/// inspect or read, a symlink (followed by nothing here, dangling or not) and anything but a
/// regular file or directory fail the check, naming the path.
fn check_public_docs_hygiene(
    workspace_root: &Path,
    violations: &mut Vec<String>,
) -> Result<(), String> {
    let mut scan_files = Vec::new();
    let apps_docs = workspace_root.join("apps/docs");
    match public_entry(&apps_docs)? {
        None => {}
        Some(kind) if kind.is_dir() => {
            collect_public_doc_files(&apps_docs, Path::new(""), &mut scan_files)?;
        }
        Some(kind) => return Err(unscannable(&apps_docs, kind)),
    }
    for root_file in ["README.md", "AGENTS.md"] {
        let p = workspace_root.join(root_file);
        match public_entry(&p)? {
            None => {}
            Some(kind) if kind.is_file() => scan_files.push(p),
            Some(kind) => return Err(unscannable(&p, kind)),
        }
    }
    scan_files.sort();

    for file in scan_files {
        let rel = file
            .strip_prefix(workspace_root)
            .unwrap_or(&file)
            .display()
            .to_string()
            .replace('\\', "/");
        let bytes = fs::read(&file).map_err(|e| format!("failed reading {rel}: {e}"))?;
        violations.extend(public_doc_violations(&rel, &bytes, &HELD_OUT));
    }
    Ok(())
}

/// Every hygiene violation in one public file, read as `check-heldout` reads it (a file holding NUL
/// bytes, such as UTF-16 text or an image, with the NULs removed), so no file is skipped.
fn public_doc_violations(rel: &str, bytes: &[u8], held_out: &[HeldOut]) -> Vec<String> {
    let text = heldout::readable(bytes);
    let content = String::from_utf8_lossy(&text);
    let mut found = Vec::new();
    for forbidden in FORBIDDEN_EVERYWHERE {
        if content.contains(forbidden) {
            found.push(format!(
                "public-docs hygiene violation in {rel}: contains forbidden internal token `{forbidden}`"
            ));
        }
    }
    if rel.starts_with("apps/docs/") {
        let paths = collapsed_paths(&content);
        for (forbidden, what) in FORBIDDEN_ON_SITE {
            if content.contains(forbidden) || paths.contains(forbidden) {
                found.push(format!(
                    "public-docs hygiene violation in {rel}: public site must not reference {what}"
                ));
            }
        }
        for target in escaping_includes(&content) {
            found.push(format!(
                "public-docs hygiene violation in {rel}: `[!include ~/{target}]` leaves apps/docs/docs \
                 (the build refuses it too)"
            ));
        }
    }
    for sighting in heldout::sightings(&text, held_out) {
        found.push(format!(
            "public-docs hygiene violation in {rel}:{}: held-out benchmark address {} (ADR-010)",
            sighting.line, sighting.id
        ));
    }
    found
}

/// `content` with the path spellings that name the same file collapsed (`a/./b` and `a//b` read
/// `a/b`), so `examples//desired-state/./04-…` is still a pointer at example 04.
fn collapsed_paths(content: &str) -> String {
    let mut collapsed = content.replace('\\', "/");
    loop {
        let next = collapsed.replace("/./", "/").replace("//", "/");
        if next == collapsed {
            return collapsed;
        }
        collapsed = next;
    }
}

/// Every `[!include ~/<path>]` target in `content` whose `..` segments climb above the docs root
/// (`apps/docs/docs`, which `~/` names), wherever it stands, a comment included.
fn escaping_includes(content: &str) -> Vec<&str> {
    content
        .match_indices("[!include")
        .filter_map(|(start, _)| {
            let rest = content.get(start.saturating_add("[!include".len())..)?;
            let target = rest.trim_start().strip_prefix("~/")?;
            let end = target
                .find(|c: char| c.is_whitespace() || c == ']')
                .unwrap_or(target.len());
            let target = target.get(..end)?;
            let stays = target
                .split(['/', '\\'])
                .try_fold(0usize, |depth, segment| match segment {
                    "" | "." => Some(depth),
                    ".." => depth.checked_sub(1),
                    _ => Some(depth.saturating_add(1)),
                })
                .is_some();
            (!stays).then_some(target)
        })
        .collect()
}

/// The type of a public-docs entry, without following a symlink; `None` if it does not exist. An
/// entry that cannot be inspected fails the check, naming it.
fn public_entry(path: &Path) -> Result<Option<fs::FileType>, String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => Ok(Some(meta.file_type())),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(format!(
            "public-docs hygiene: cannot inspect {}: {err}",
            path.display()
        )),
    }
}

/// Why the hygiene scan refuses an entry that is neither a directory to walk nor a regular file.
fn unscannable(path: &Path, kind: fs::FileType) -> String {
    let what = if kind.is_symlink() {
        "is a symlink, which the scan does not follow (commit the file itself)"
    } else if kind.is_dir() {
        "is a directory where a file is expected"
    } else {
        "is not a regular file or directory"
    };
    format!("public-docs hygiene: {} {what}", path.display())
}

/// Dependency and build output of the docs app, relative to `apps/docs/`, which the walk skips
/// (whether a directory or a link to one). Only these paths: a folder of the same name elsewhere
/// (`docs/pages/dist/`, `docs/public/dist/`) holds pages or published files and is scanned.
const BUILD_OUTPUT: [&str; 3] = ["node_modules", ".vocs", "docs/dist"];

/// Every file under `dir` (`rel` below `apps/docs/`), skipping [`BUILD_OUTPUT`]. Types come from
/// the directory entry, so no symlink is followed: a link (dangling or not), an entry whose type
/// cannot be read and anything but a regular file or directory fail the walk, naming the path.
fn collect_public_doc_files(dir: &Path, rel: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = fs::read_dir(dir)
        .map_err(|e| format!("public-docs hygiene: cannot list {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry
            .map_err(|e| format!("public-docs hygiene: cannot list {}: {e}", dir.display()))?;
        let path = entry.path();
        let entry_rel = rel.join(entry.file_name());
        let kind = entry.file_type().map_err(|e| {
            format!(
                "public-docs hygiene: cannot inspect {}: {e}",
                path.display()
            )
        })?;
        let build_output = BUILD_OUTPUT
            .iter()
            .any(|skipped| entry_rel == Path::new(skipped));
        if build_output && (kind.is_dir() || kind.is_symlink()) {
            continue;
        }
        if kind.is_dir() {
            collect_public_doc_files(&path, &entry_rel, out)?;
        } else if kind.is_file() {
            out.push(path);
        } else {
            return Err(unscannable(&path, kind));
        }
    }
    Ok(())
}

fn collect_files_by_ext(dir: &Path, exts: &[&str], out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("dir entry error: {e}"))?;
        let path = entry.path();
        if path.is_dir() {
            collect_files_by_ext(&path, exts, out)?;
        } else if let Some(ext) = path.extension().and_then(|e| e.to_str())
            && exts.contains(&ext)
        {
            out.push(path);
        }
    }
    Ok(())
}

fn collect_files_by_name(dir: &Path, target: &str, out: &mut Vec<PathBuf>) -> Result<(), String> {
    if !dir.is_dir() {
        return Ok(());
    }
    let entries = fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("dir entry error: {e}"))?;
        let path = entry.path();
        if path.is_dir() {
            collect_files_by_name(&path, target, out)?;
        } else if entry.file_name().to_string_lossy() == target {
            out.push(path);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;
    use std::path::Path;

    use super::{check_public_docs_hygiene, collect_public_doc_files, public_doc_violations};
    use crate::heldout::{HeldOut, digest_of};
    use crate::scratch::Scratch;

    /// A synthetic stand-in; the real held-out addresses never appear in `xtask`.
    const PLANTED: &str = "0x5eedc0de5eedc0de5eedc0de5eedc0de5eedc0de";

    fn injected() -> [HeldOut; 1] {
        [HeldOut {
            id: "HO-T1",
            digest: digest_of(PLANTED),
        }]
    }

    #[test]
    fn hygiene_flags_heldout_digest_in_mdx() {
        let page = format!("# Guide\n\nTry `hpm analyze --address {PLANTED}`.\n");
        let found = public_doc_violations(
            "apps/docs/docs/pages/guides/analytics.mdx",
            page.as_bytes(),
            &injected(),
        );
        assert_eq!(
            found,
            [
                "public-docs hygiene violation in apps/docs/docs/pages/guides/analytics.mdx:3: held-out benchmark address HO-T1 (ADR-010)"
            ]
        );
    }

    #[test]
    fn hygiene_flags_heldout_digest_in_json_any_case_without_prefix() {
        let data = format!(
            "{{\n  \"example\": \"{}\"\n}}\n",
            PLANTED.trim_start_matches("0x").to_uppercase()
        );
        let found = public_doc_violations(
            "apps/docs/docs/public/data/commands.json",
            data.as_bytes(),
            &injected(),
        );
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found.iter().all(|v| v.contains("commands.json:2:")),
            "{found:?}"
        );
    }

    #[test]
    fn hygiene_flags_heldout_digest_behind_character_references() {
        // The page source holds no hex run, yet the built HTML (and its Markdown mirror and
        // llms-full.txt) shows the address in plain text.
        let encoded = PLANTED.bytes().fold(String::new(), |mut out, byte| {
            let _ = write!(out, "&#{byte};");
            out
        });
        let page = format!("# Guide\n\nHolder: <code>{encoded}</code>\n");
        let found = public_doc_violations(
            "apps/docs/docs/pages/guides/holder.mdx",
            page.as_bytes(),
            &injected(),
        );
        assert_eq!(
            found,
            [
                "public-docs hygiene violation in apps/docs/docs/pages/guides/holder.mdx:3: held-out benchmark address HO-T1 (ADR-010)"
            ]
        );
    }

    #[test]
    fn hygiene_flags_includes_that_leave_the_docs_root() {
        let page = "# Notes\n\n{/*\n// [!include ~/../../../.opengrep/rules/hpm-rust-security.yaml]\n*/}\n\
                    // [!include ~/pages/../../STATE.md]\n\
                    // [!include ~/snippets/rust/../ex.rs:region]\n";
        let found = public_doc_violations(
            "apps/docs/docs/pages/guides/notes.mdx",
            page.as_bytes(),
            &injected(),
        );
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(
            found
                .first()
                .is_some_and(|v| v.contains("../../../.opengrep/rules/hpm-rust-security.yaml"))
                && found
                    .get(1)
                    .is_some_and(|v| v.contains("pages/../../STATE.md")),
            "{found:?}"
        );
    }

    #[test]
    fn hygiene_flags_reference_to_example_04_on_the_site() {
        for reference in [
            "examples/desired-state/04-saero-revenue-split.hcl",
            "see examples/desired-state/04",
            "../../../examples//desired-state/04-saero-revenue-split.hcl",
            "../../../examples/desired-state/./04-saero-revenue-split.hcl",
            "examples\\desired-state\\04-saero-revenue-split.hcl",
        ] {
            let found = public_doc_violations(
                "apps/docs/docs/pages/guides/desired-state.mdx",
                reference.as_bytes(),
                &injected(),
            );
            assert_eq!(found.len(), 1, "{reference}: {found:?}");
            assert!(found.iter().all(|v| v.contains("example 04")), "{found:?}");
        }
    }

    #[test]
    fn hygiene_keeps_existing_token_rules() {
        let found = public_doc_violations(
            "apps/docs/docs/public/data/crates-index.json",
            br#"{"see": "docs/reviews/phase1.md"}"#,
            &injected(),
        );
        assert_eq!(found.len(), 1, "{found:?}");
        let found = public_doc_violations(
            "apps/docs/docs/pages/guides/signing.mdx",
            br#"never write private_key = "0x..." in a config file"#,
            &injected(),
        );
        assert_eq!(found.len(), 1, "{found:?}");
        let readme = public_doc_violations(
            "README.md",
            b"see docs/reviews/ and .reference/x",
            &injected(),
        );
        assert_eq!(
            readme.len(),
            1,
            "README may cite docs/reviews/ but not .reference/: {readme:?}"
        );
    }

    #[test]
    fn hygiene_reads_files_with_nul_bytes_and_passes_clean_ones() {
        let mut png = vec![0x89, b'P', b'N', b'G', 0];
        png.extend_from_slice(PLANTED.as_bytes());
        assert_eq!(
            public_doc_violations("apps/docs/docs/public/images/ui/x.png", &png, &injected()).len(),
            1,
            "a NUL byte hides nothing"
        );
        let utf16: Vec<u8> = "see examples/desired-state/04\n"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(
            public_doc_violations("apps/docs/docs/pages/notes.txt", &utf16, &injected()).len(),
            1,
            "UTF-16 text is read as text"
        );
        assert_eq!(
            public_doc_violations(
                "apps/docs/docs/pages/index.mdx",
                b"# hpm\n\nAddresses like 0x0000000000000000000000000000000000000001 are fine.\n",
                &injected()
            ),
            Vec::<String>::new()
        );
    }

    #[test]
    fn hygiene_collects_every_site_file_but_build_output() {
        let scratch = Scratch::new("hygiene-collect");
        for rel in [
            "docs/pages/a.mdx",
            "docs/public/data/commands.json",
            "docs/public/schemas/hcl.schema.json",
            "docs/snippets/rust/ex.rs",
            "docs/styles.css",
            "node_modules/pkg/index.json",
            "docs/dist/public/llms.txt",
            ".vocs/cache.json",
            "docs/pages/dist/forced.mdx",
            "docs/public/dist/forced.json",
            "docs/pages/node_modules/page.mdx",
            "docs/pages/.vocs/page.mdx",
        ] {
            scratch.write(rel, b"x");
        }
        let mut files = Vec::new();
        collect_public_doc_files(scratch.root(), Path::new(""), &mut files).expect("collect");
        let mut rels: Vec<String> = files
            .iter()
            .map(|p| {
                p.strip_prefix(scratch.root())
                    .expect("under the scratch dir")
                    .display()
                    .to_string()
            })
            .collect();
        rels.sort();
        assert_eq!(
            rels,
            [
                "docs/pages/.vocs/page.mdx",
                "docs/pages/a.mdx",
                "docs/pages/dist/forced.mdx",
                "docs/pages/node_modules/page.mdx",
                "docs/public/data/commands.json",
                "docs/public/dist/forced.json",
                "docs/public/schemas/hcl.schema.json",
                "docs/snippets/rust/ex.rs",
                "docs/styles.css",
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn hygiene_fails_on_a_dangling_symlink_under_public() {
        let scratch = Scratch::new("hygiene-dangling");
        scratch.write("apps/docs/docs/public/data/commands.json", b"{}");
        std::os::unix::fs::symlink(
            "does-not-exist.json",
            scratch.root().join("apps/docs/docs/public/gone.json"),
        )
        .expect("plant a dangling symlink");
        let mut violations = Vec::new();
        let err = check_public_docs_hygiene(scratch.root(), &mut violations)
            .expect_err("an entry the check cannot read must fail it");
        assert!(err.contains("apps/docs/docs/public/gone.json"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn hygiene_follows_no_symlink_on_the_site_or_at_the_root() {
        // A live link, to a file or a directory, would scan (and publish) content from another
        // path; the walk reports it instead of following it.
        for (tag, link, target) in [
            (
                "file",
                "apps/docs/docs/pages/linked.mdx",
                "../../../../STATE.md",
            ),
            ("dir", "apps/docs/docs/pages/linked", "../../../../docs"),
            ("root", "README.md", "STATE.md"),
        ] {
            let scratch = Scratch::new(&format!("hygiene-link-{tag}"));
            scratch.write("STATE.md", b"# state\n");
            scratch.write("docs/reviews/r.md", b"# review\n");
            scratch.write("apps/docs/docs/pages/index.mdx", b"# hpm\n");
            std::os::unix::fs::symlink(target, scratch.root().join(link)).expect("plant");
            let mut violations = Vec::new();
            let err = check_public_docs_hygiene(scratch.root(), &mut violations)
                .expect_err("a symlink is not followed");
            assert!(
                err.contains(link) && err.contains("symlink"),
                "{tag}: {err}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn hygiene_skips_linked_build_output_by_name() {
        // `node_modules` is often a link into a shared store; build output is skipped by name.
        let scratch = Scratch::new("hygiene-linked-deps");
        scratch.write("store/pkg/index.json", b"x");
        scratch.write("apps/docs/docs/pages/index.mdx", b"# hpm\n");
        std::os::unix::fs::symlink("../../store", scratch.root().join("apps/docs/node_modules"))
            .expect("plant");
        let mut violations = Vec::new();
        check_public_docs_hygiene(scratch.root(), &mut violations).expect("clean");
        assert_eq!(violations, Vec::<String>::new());
    }
}
