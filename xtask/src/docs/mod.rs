//! Zero-drift 3-stage documentation automation (`cargo xtask docs <generate|check|check-hcl|assemble>`).
//!
//! - Stage 1 (`generate` / `check`): emits deterministic reference MDX, `sidebar-generated.ts`,
//!   offline golden CLI snapshots, cycle-bounded `openapi.vocs.json`, `/data/*.json`,
//!   `/schemas/*.json`, the Glacier Ledger palette CSS, rustdoc bar colours, and `OpenAPI`
//!   override pages directly from live Rust crates and manifests.
//! - Stage 2 (external): `npm --prefix apps/docs run build && npm --prefix apps/docs run audit-md`.
//! - Stage 3 (`assemble`): builds clean staged stable `rustdoc`, mounts `/rustdoc/` + static
//!   `/rustdoc/index.html`, mirrors `assets/md/**/*.md` -> root `*.md` (asserting 0 collisions),
//!   and emits curated `/llms.txt` (`<= 4,000` tokens), topic shards `/llms-{cli,hcl,protocols,crates}.txt`,
//!   `/docs-manifest.json`, and `.nojekyll`.

mod assemble;
mod check;
mod cli;
mod contract;
mod crates;
mod hcl;
mod openapi;
mod protocols;
mod theme;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use sha2::{Digest as _, Sha256};

/// Map of paths relative to `apps/docs/` -> exact UTF-8 file contents produced by Stage 1.
#[expect(clippy::redundant_pub_crate, reason = "shared across docs submodules")]
pub(super) type GeneratedFiles = BTreeMap<String, String>;

#[expect(
    clippy::redundant_pub_crate,
    reason = "binary-crate private module cannot use pub without triggering unreachable_pub"
)]
pub(crate) fn run(workspace_root: &Path, args: &[String]) -> Result<String, String> {
    let Some(subcmd) = args.first().map(String::as_str) else {
        return Err(String::from(
            "usage: cargo run -p xtask -- docs <generate|check|check-hcl|assemble>",
        ));
    };
    let rest = args.get(1..).unwrap_or(&[]);

    match subcmd {
        "generate" => run_generate(workspace_root),
        "check" => check::run(workspace_root),
        "check-hcl" => check::run_check_hcl_only(workspace_root),
        "assemble" => assemble::run(workspace_root, rest, &crate::heldout::HELD_OUT),
        other => Err(format!(
            "unknown `xtask docs` subcommand '{other}'; expected generate, check, check-hcl, or assemble"
        )),
    }
}

/// Whether Vocs' search index includes a page.
#[derive(Clone, Copy)]
enum SearchIndexing {
    Indexed,
    Unindexed,
}

/// Frontmatter for a generated page. Ask AI is off on every page: Vocs has no global switch.
/// `Unindexed` adds `searchPriority: 0`, which makes Vocs skip the page in its search index.
fn page_frontmatter(title: &str, description: Option<&str>, search: SearchIndexing) -> String {
    let mut out = format!("---\ntitle: {title}\n");
    if let Some(description) = description {
        let _ = writeln!(out, "description: {description}");
    }
    out.push_str("showAskAi: false\n");
    if matches!(search, SearchIndexing::Unindexed) {
        out.push_str("searchPriority: 0\n");
    }
    out.push_str("---\n\n");
    out
}

/// Inserts a generated file and fails loudly if two generators collide on the same output path.
#[expect(clippy::redundant_pub_crate, reason = "shared across docs submodules")]
pub(super) fn insert_unique(
    files: &mut GeneratedFiles,
    key: String,
    content: String,
) -> Result<(), String> {
    if files.contains_key(&key) {
        return Err(format!(
            "duplicate generated docs file path collision: apps/docs/{key}"
        ));
    }
    files.insert(key, content);
    Ok(())
}

#[expect(clippy::redundant_pub_crate, reason = "shared across docs submodules")]
pub(super) fn collect_generated_files(workspace_root: &Path) -> Result<GeneratedFiles, String> {
    let mut files = GeneratedFiles::new();

    let cli_entries = cli::generate(workspace_root, &mut files)?;
    hcl::generate(&mut files)?;
    protocols::generate(workspace_root, &mut files)?;
    theme::generate(workspace_root, &mut files)?;
    let crate_entries = crates::generate(workspace_root, &mut files)?;
    openapi::generate(workspace_root, &mut files)?;

    let sidebar_ts = render_sidebar_ts(&cli_entries, &crate_entries);
    insert_unique(&mut files, String::from("sidebar-generated.ts"), sidebar_ts)?;

    sync_marked_snippets(workspace_root, &mut files)?;

    Ok(files)
}

/// Synchronizes fenced code blocks bracketed by `{/* hpm:snippet-start <path> <lang> */}` and
/// `{/* hpm:snippet-end */}` directly inside hand-authored guides so HTML, `.md` mirrors, and
/// Vocs's full-text search index all carry the exact compiled Rust SDK and golden CLI outputs
/// with zero unexpanded `[!include` directives.
fn sync_marked_snippets(workspace_root: &Path, files: &mut GeneratedFiles) -> Result<(), String> {
    const MARKED_GUIDES: [&str; 3] = [
        "docs/pages/guides/cli.mdx",
        "docs/pages/guides/hcl.mdx",
        "docs/pages/guides/rust-sdk.mdx",
    ];

    let docs_root = workspace_root.join("apps").join("docs");
    for rel_guide in MARKED_GUIDES {
        let abs = docs_root.join(rel_guide);
        let raw = fs::read_to_string(&abs)
            .map_err(|e| format!("failed reading {}: {e}", abs.display()))?;
        let mut out = String::with_capacity(raw.len().saturating_add(4096));
        let mut lines = raw.lines();
        let mut matched_any = false;

        while let Some(line) = lines.next() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed
                .strip_prefix("{/* hpm:snippet-start ")
                .and_then(|s| s.strip_suffix(" */}"))
            {
                let mut parts = rest.split_whitespace();
                let Some(snippet_rel) = parts.next() else {
                    return Err(format!(
                        "{rel_guide}: malformed snippet-start marker: {line}"
                    ));
                };
                let lang = parts.next().unwrap_or("text");
                let key = format!("docs/{snippet_rel}");
                let snippet_body = files.get(&key).ok_or_else(|| {
                    format!("{rel_guide}: missing generated snippet '{key}' for marker")
                })?;

                matched_any = true;
                out.push_str(line);
                out.push('\n');
                let _ = writeln!(out, "```{lang}");
                out.push_str(snippet_body.trim_end_matches('\n'));
                out.push_str("\n```\n");

                let mut found_end = false;
                for inner in lines.by_ref() {
                    if inner.trim() == "{/* hpm:snippet-end */}" {
                        out.push_str(inner);
                        out.push('\n');
                        found_end = true;
                        break;
                    }
                }
                if !found_end {
                    return Err(format!(
                        "{rel_guide}: unterminated snippet-start marker for '{snippet_rel}'"
                    ));
                }
            } else {
                out.push_str(line);
                out.push('\n');
            }
        }

        if matched_any {
            insert_unique(files, rel_guide.to_owned(), out)?;
        }
    }
    Ok(())
}

fn run_generate(workspace_root: &Path) -> Result<String, String> {
    let files = collect_generated_files(workspace_root)?;
    let docs_root = workspace_root.join("apps").join("docs");

    for (rel_path, content) in &files {
        let abs = docs_root.join(rel_path);
        if let Some(parent) = abs.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed creating {}: {e}", parent.display()))?;
        }
        fs::write(&abs, content.as_bytes())
            .map_err(|e| format!("failed writing {}: {e}", abs.display()))?;
    }

    Ok(format!(
        "xtask docs generate PASS: wrote {} deterministic files under apps/docs/",
        files.len()
    ))
}

fn render_sidebar_ts(cli_entries: &[String], crate_entries: &[String]) -> String {
    let mut out = String::with_capacity(4096);
    out.push_str("// AUTO-GENERATED BY `cargo xtask docs generate` — DO NOT EDIT BY HAND.\n\n");

    out.push_str("export const cliReferenceSidebar = [\n");
    out.push_str("  { text: 'Overview', link: '/reference/cli' },\n");
    for name in cli_entries {
        let slug = cli::subcommand_slug(name);
        let _ = writeln!(
            out,
            "  {{ text: 'hpm {name}', link: '/reference/cli/{slug}' }},"
        );
    }
    out.push_str("]\n\n");

    out.push_str(
        "export const hclReferenceSidebar = [\n\
         \x20 { text: 'Blocks and attributes', link: '/reference/hcl' },\n\
         \x20 { text: 'Builtins', link: '/reference/hcl/builtins' },\n\
         \x20 { text: 'Diagnostics', link: '/reference/hcl/diagnostics' },\n\
         ]\n\n",
    );

    out.push_str(
        "export const protocolsReferenceSidebar = [\n\
         \x20 { text: 'Protocol modules', link: '/reference/protocols' },\n\
         \x20 { text: 'Contracts', link: '/reference/protocols/contracts' },\n\
         ]\n\n",
    );

    out.push_str("export const cratesReferenceSidebar = [\n");
    out.push_str("  { text: 'Overview', link: '/reference/crates' },\n");
    for name in crate_entries {
        let _ = writeln!(
            out,
            "  {{ text: '{name}', link: '/reference/crates/{name}' }},"
        );
    }
    out.push_str("]\n");
    out
}

/// Escapes inline Markdown table text so MDX never mistakes angle brackets, braces, or pipes for JSX.
#[expect(clippy::redundant_pub_crate, reason = "shared across docs submodules")]
pub(super) fn mdx_escape_cell(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '|' => out.push_str("\\|"),
            '\n' | '\r' => out.push(' '),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '{' => out.push_str("\\{"),
            '}' => out.push_str("\\}"),
            other => out.push(other),
        }
    }
    out
}

#[expect(clippy::redundant_pub_crate, reason = "shared across docs submodules")]
pub(super) fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex::encode(digest)
}

#[cfg(test)]
mod tests {
    use super::{SearchIndexing, page_frontmatter};

    #[test]
    fn page_frontmatter_turns_off_ask_ai() {
        assert_eq!(
            page_frontmatter("T", None, SearchIndexing::Indexed),
            "---\ntitle: T\nshowAskAi: false\n---\n\n",
            "title only"
        );
        assert_eq!(
            page_frontmatter("T", Some("D"), SearchIndexing::Indexed),
            "---\ntitle: T\ndescription: D\nshowAskAi: false\n---\n\n",
            "title and description"
        );
        assert_eq!(
            page_frontmatter("T", None, SearchIndexing::Unindexed),
            "---\ntitle: T\nshowAskAi: false\nsearchPriority: 0\n---\n\n",
            "kept out of search"
        );
    }
}
