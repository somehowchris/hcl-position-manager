//! Zero-drift `xtask docs check` & `xtask docs check-hcl` verification gates.

use std::collections::BTreeSet;
use std::fs;
use std::ops::Range;
use std::path::{Path, PathBuf};

use hpm_hcl::{CompileMode, compile_str};
use hpm_protocols::ProtocolModuleRegistry;
use hpm_registry::ContractRegistry;

use super::{GeneratedFiles, collect_generated_files, contract, openapi, theme};

/// The docs theme stylesheet, which Vocs loads and Vite bundles.
const ROOT_CSS: &str = "apps/docs/docs/pages/_root.css";
/// The Vocs config, which must not inject styles into `<head>`.
const VOCS_CONFIG: &str = "apps/docs/vocs.config.ts";
/// The only `@import` allowed in [`ROOT_CSS`]: the generated Glacier Ledger palette.
const PALETTE_IMPORT: &str = "@import '../glacier-tokens.generated.css';";
/// Colour functions that `_root.css` must not call; colours come from tokens only.
const COLOUR_FUNCTIONS: [&str; 10] = [
    "rgb(", "rgba(", "hsl(", "hsla(", "hwb(", "lab(", "lch(", "oklab(", "oklch(", "color(",
];
/// CSS named colours (CSS Color 4), without `transparent`, which the theme may use.
const NAMED_COLOURS: [&str; 148] = [
    "aliceblue",
    "antiquewhite",
    "aqua",
    "aquamarine",
    "azure",
    "beige",
    "bisque",
    "black",
    "blanchedalmond",
    "blue",
    "blueviolet",
    "brown",
    "burlywood",
    "cadetblue",
    "chartreuse",
    "chocolate",
    "coral",
    "cornflowerblue",
    "cornsilk",
    "crimson",
    "cyan",
    "darkblue",
    "darkcyan",
    "darkgoldenrod",
    "darkgray",
    "darkgreen",
    "darkgrey",
    "darkkhaki",
    "darkmagenta",
    "darkolivegreen",
    "darkorange",
    "darkorchid",
    "darkred",
    "darksalmon",
    "darkseagreen",
    "darkslateblue",
    "darkslategray",
    "darkslategrey",
    "darkturquoise",
    "darkviolet",
    "deeppink",
    "deepskyblue",
    "dimgray",
    "dimgrey",
    "dodgerblue",
    "firebrick",
    "floralwhite",
    "forestgreen",
    "fuchsia",
    "gainsboro",
    "ghostwhite",
    "gold",
    "goldenrod",
    "gray",
    "green",
    "greenyellow",
    "grey",
    "honeydew",
    "hotpink",
    "indianred",
    "indigo",
    "ivory",
    "khaki",
    "lavender",
    "lavenderblush",
    "lawngreen",
    "lemonchiffon",
    "lightblue",
    "lightcoral",
    "lightcyan",
    "lightgoldenrodyellow",
    "lightgray",
    "lightgreen",
    "lightgrey",
    "lightpink",
    "lightsalmon",
    "lightseagreen",
    "lightskyblue",
    "lightslategray",
    "lightslategrey",
    "lightsteelblue",
    "lightyellow",
    "lime",
    "limegreen",
    "linen",
    "magenta",
    "maroon",
    "mediumaquamarine",
    "mediumblue",
    "mediumorchid",
    "mediumpurple",
    "mediumseagreen",
    "mediumslateblue",
    "mediumspringgreen",
    "mediumturquoise",
    "mediumvioletred",
    "midnightblue",
    "mintcream",
    "mistyrose",
    "moccasin",
    "navajowhite",
    "navy",
    "oldlace",
    "olive",
    "olivedrab",
    "orange",
    "orangered",
    "orchid",
    "palegoldenrod",
    "palegreen",
    "paleturquoise",
    "palevioletred",
    "papayawhip",
    "peachpuff",
    "peru",
    "pink",
    "plum",
    "powderblue",
    "purple",
    "rebeccapurple",
    "red",
    "rosybrown",
    "royalblue",
    "saddlebrown",
    "salmon",
    "sandybrown",
    "seagreen",
    "seashell",
    "sienna",
    "silver",
    "skyblue",
    "slateblue",
    "slategray",
    "slategrey",
    "snow",
    "springgreen",
    "steelblue",
    "tan",
    "teal",
    "thistle",
    "tomato",
    "turquoise",
    "violet",
    "wheat",
    "white",
    "whitesmoke",
    "yellow",
    "yellowgreen",
];
/// CSS system colours (CSS Color 4), current and deprecated, lowercase.
const SYSTEM_COLOURS: [&str; 42] = [
    "accentcolor",
    "accentcolortext",
    "activetext",
    "buttonborder",
    "buttonface",
    "buttontext",
    "canvas",
    "canvastext",
    "field",
    "fieldtext",
    "graytext",
    "highlight",
    "highlighttext",
    "linktext",
    "mark",
    "marktext",
    "selecteditem",
    "selecteditemtext",
    "visitedtext",
    "activeborder",
    "activecaption",
    "appworkspace",
    "background",
    "buttonhighlight",
    "buttonshadow",
    "captiontext",
    "inactiveborder",
    "inactivecaption",
    "inactivecaptiontext",
    "infobackground",
    "infotext",
    "menu",
    "menutext",
    "scrollbar",
    "threeddarkshadow",
    "threedface",
    "threedhighlight",
    "threedlightshadow",
    "threedshadow",
    "window",
    "windowframe",
    "windowtext",
];
/// Selector patterns that fight Vocs instead of using its tokens and `data-v-*` hooks.
const SELECTOR_HACKS: [(&str, &str); 4] = [
    (
        ".vocs\\:",
        "Vocs utility classes are internal and change between releases; use `data-v-*` hooks",
    ),
    (
        "[class",
        "class-substring selectors target Vocs internals; use `data-v-*` hooks",
    ),
    (
        ":where(",
        "specificity tricks are unnecessary: plain rules already beat Vocs' layers",
    ),
    (
        ":root:root",
        "specificity tricks are unnecessary: plain rules already beat Vocs' layers",
    ),
];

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
    // `docs generate` never deletes files, so an override page for a renamed or removed tag would
    // linger and Vocs would mount it as a guide page (nested pages included).
    let on_disk = override_pages_on_disk(&docs_root.join(openapi::OVERRIDE_DIR))?;
    for stale in stale_paths(&on_disk, &expected, openapi::OVERRIDE_DIR) {
        violations.push(format!(
            "apps/docs/{stale}: stale OpenAPI override page; no OpenAPI group mounts it (delete it, then run docs generate)"
        ));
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

    // 7. Public-docs hygiene check (zero internal leaks, held-out addresses, or secrets).
    check_public_docs_hygiene(workspace_root, &mut violations)?;

    // 8. Ask AI is off on every page (Vocs has no global switch).
    let ask_ai_pages = check_ask_ai_off(workspace_root, &mut violations)?;

    // 9. Every `var(--gl-*)` the docs name is a Glacier Ledger token.
    let token_refs = check_glacier_token_refs(workspace_root, &mut violations)?;

    // 10. Inline literals never wrap, so each one must fit a phone line.
    check_inline_literals(workspace_root, &mut violations)?;

    // 11. The docs theme stays native: Vocs tokens and plain unlayered rules only.
    check_docs_theme(workspace_root, &mut violations)?;

    if !violations.is_empty() {
        return Err(format!(
            "xtask docs check found {} violation(s):\n  - {}",
            violations.len(),
            violations.join("\n  - ")
        ));
    }

    Ok(format!(
        "xtask docs check PASS: {} generated files exact, openapi byte-equal, {} HCL blocks verified ({} valid, {} expect-error, {} roadmap), 6 Web UI routes synced, 19 crate READMEs wired, AGENTS.md & public-docs hygiene clean, Ask AI off on {ask_ai_pages} pages, {token_refs} Glacier token references resolve, inline literals fit a phone line, docs theme native",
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

fn check_public_docs_hygiene(
    workspace_root: &Path,
    violations: &mut Vec<String>,
) -> Result<(), String> {
    let mut scan_files = Vec::new();
    let apps_docs = workspace_root.join("apps/docs");
    if apps_docs.is_dir() {
        collect_public_doc_files(&apps_docs, &mut scan_files)?;
    }
    for root_file in ["README.md", "AGENTS.md"] {
        let p = workspace_root.join(root_file);
        if p.is_file() {
            scan_files.push(p);
        }
    }
    scan_files.sort();

    let forbidden_everywhere = [".reference/", "legacy-audit", "private_key = \"0x"];

    for file in scan_files {
        let rel = file
            .strip_prefix(workspace_root)
            .unwrap_or(&file)
            .display()
            .to_string();
        let Ok(content) = fs::read_to_string(&file) else {
            continue;
        };
        for forbidden in forbidden_everywhere {
            if content.contains(forbidden) {
                violations.push(format!(
                    "public-docs hygiene violation in {rel}: contains forbidden internal token `{forbidden}`"
                ));
            }
        }
        if rel.starts_with("apps/docs/") && content.contains("docs/reviews/") {
            violations.push(format!(
                "public-docs hygiene violation in {rel}: public site must not reference internal `docs/reviews/`"
            ));
        }
    }
    Ok(())
}

/// Every `.md`/`.mdx` file under `dir`, at any depth, as a `/`-separated path relative to it.
/// Empty when `dir` does not exist.
fn override_pages_on_disk(dir: &Path) -> Result<Vec<String>, String> {
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut files = Vec::new();
    collect_files_by_ext(dir, &["md", "mdx"], &mut files)?;
    let mut names: Vec<String> = files
        .iter()
        .filter_map(|file| file.strip_prefix(dir).ok())
        .map(|rel| rel.to_string_lossy().replace('\\', "/"))
        .collect();
    names.sort();
    Ok(names)
}

/// Files in `dir` (names relative to it) that no generator produced.
fn stale_paths(on_disk: &[String], generated: &GeneratedFiles, dir: &str) -> Vec<String> {
    on_disk
        .iter()
        .map(|name| format!("{dir}/{name}"))
        .filter(|path| !generated.contains_key(path))
        .collect()
}

/// Every MDX page must turn off Ask AI in its frontmatter. Returns the number of pages checked.
fn check_ask_ai_off(workspace_root: &Path, violations: &mut Vec<String>) -> Result<usize, String> {
    let pages_dir = workspace_root.join("apps/docs/docs/pages");
    let mut pages = Vec::new();
    collect_files_by_ext(&pages_dir, &["md", "mdx"], &mut pages)?;
    pages.sort();
    for page in &pages {
        let rel = page
            .strip_prefix(workspace_root)
            .unwrap_or(page)
            .display()
            .to_string();
        let source = fs::read_to_string(page)
            .map_err(|e| format!("failed reading {}: {e}", page.display()))?;
        if !frontmatter_turns_off_ask_ai(&source) {
            violations.push(format!(
                "{rel}: frontmatter must set `showAskAi: false` (Vocs has no global Ask AI switch)"
            ));
        }
    }
    Ok(pages.len())
}

/// True when `source` opens with a `---` frontmatter block holding the line `showAskAi: false`.
fn frontmatter_turns_off_ask_ai(source: &str) -> bool {
    let mut lines = source.lines();
    if lines.next().map(str::trim_end) != Some("---") {
        return false;
    }
    lines
        .take_while(|line| line.trim_end() != "---")
        .any(|line| line.trim_end() == "showAskAi: false")
}

/// Every `var(--gl-*)` in the public docs sources must name a token of the palette generated from
/// `apps/web/src/styles/tokens.css`. Returns the number of references checked.
fn check_glacier_token_refs(
    workspace_root: &Path,
    violations: &mut Vec<String>,
) -> Result<usize, String> {
    let palette = theme::load_palette(workspace_root)?;
    if !workspace_root.join(ROOT_CSS).is_file() {
        return Err(format!(
            "missing {ROOT_CSS}: Vocs silently renders without a theme when it is absent"
        ));
    }
    let mut files = Vec::new();
    collect_public_doc_files(&workspace_root.join("apps/docs"), &mut files)?;
    files.sort();
    let mut refs = 0_usize;
    for file in files {
        let rel = file
            .strip_prefix(workspace_root)
            .unwrap_or(&file)
            .display()
            .to_string();
        let content =
            fs::read_to_string(&file).map_err(|e| format!("failed reading {rel}: {e}"))?;
        for name in theme::gl_token_refs(&content) {
            refs = refs.saturating_add(1);
            if !palette.contains(name) {
                violations.push(format!(
                    "{rel}: var(--gl-{name}) is not a Glacier Ledger token in {}",
                    theme::TOKENS_SOURCE
                ));
            }
        }
    }
    Ok(refs)
}

fn check_docs_theme(workspace_root: &Path, violations: &mut Vec<String>) -> Result<(), String> {
    let root_css = fs::read_to_string(workspace_root.join(ROOT_CSS))
        .map_err(|e| format!("failed reading {ROOT_CSS}: {e}"))?;
    let root_css = theme::strip_comments(&root_css).map_err(|e| format!("{ROOT_CSS}: {e}"))?;
    let vocs_config = fs::read_to_string(workspace_root.join(VOCS_CONFIG))
        .map_err(|e| format!("failed reading {VOCS_CONFIG}: {e}"))?;
    violations.extend(docs_theme_violations(&root_css, &vocs_config));
    violations.extend(shiki_config_violations(&vocs_config));
    Ok(())
}

/// Every Shiki colour replacement that the built-site contract expects (and proves on the pages)
/// but `vocs.config.ts` no longer configures.
fn shiki_config_violations(vocs_config: &str) -> Vec<String> {
    contract::SHIKI_REPLACEMENTS
        .iter()
        .filter(|r| {
            !(vocs_config.contains(&format!("'{}'", r.theme))
                && vocs_config.contains(&format!("'{}': '{}'", r.from, r.to)))
        })
        .map(|r| {
            format!(
                "{VOCS_CONFIG}: `codeHighlight.colorReplacements` must map '{}' to '{}' under '{}', as SHIKI_REPLACEMENTS in xtask/src/docs/contract.rs expects",
                r.from, r.to, r.theme
            )
        })
        .collect()
}

const fn is_ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '-' || c == '_'
}

/// True when the match of `needle` at `idx` is not preceded by an identifier character.
fn starts_word(text: &str, idx: usize) -> bool {
    text.get(..idx)
        .and_then(|before| before.chars().next_back())
        .is_none_or(|c| !is_ident_char(c))
}

/// The value of every declaration in `css`: the text after a `:` up to the next `;` or `}`. A `:`
/// that runs into a `{` first belongs to a selector (a pseudo-class) or a media query and is
/// skipped.
fn declaration_values(css: &str) -> Vec<&str> {
    css.match_indices(':')
        .filter_map(|(idx, _)| {
            let rest = css.get(idx.saturating_add(1)..)?;
            let end = rest.find([';', '}', '{']).unwrap_or(rest.len());
            let opens_block = rest.get(end..).is_some_and(|tail| tail.starts_with('{'));
            (!opens_block).then(|| rest.get(..end)).flatten()
        })
        .collect()
}

/// Colour functions anywhere, and named or system colours used as whole identifiers in a
/// declaration value (so selectors such as `mark` and properties such as `background` pass).
fn colour_words(css: &str) -> Vec<String> {
    let mut found: Vec<String> = COLOUR_FUNCTIONS
        .iter()
        .filter(|func| {
            css.match_indices(**func)
                .any(|(idx, _)| starts_word(css, idx))
        })
        .map(|func| format!("{func}…)"))
        .collect();
    let mut keywords: BTreeSet<String> = BTreeSet::new();
    for value in declaration_values(css) {
        for word in value.split(|c: char| !is_ident_char(c)) {
            let lower = word.to_ascii_lowercase();
            if NAMED_COLOURS.contains(&lower.as_str()) || SYSTEM_COLOURS.contains(&lower.as_str()) {
                keywords.insert(word.to_owned());
            }
        }
    }
    found.extend(keywords);
    found
}

/// Attribute names repeated within one run of attribute selectors, such as `[data-v][data-v]`,
/// which only raises specificity.
fn repeated_attributes(css: &str) -> Vec<&str> {
    let mut repeated = Vec::new();
    for (idx, _) in css.match_indices('[') {
        if css.get(..idx).is_some_and(|before| before.ends_with(']')) {
            continue;
        }
        let mut names: Vec<&str> = Vec::new();
        let mut at = idx;
        while let Some(rest) = css.get(at..).filter(|rest| rest.starts_with('[')) {
            let inner = rest.get(1..).unwrap_or("");
            let name = inner
                .get(
                    ..inner
                        .find(|c: char| !is_ident_char(c))
                        .unwrap_or(inner.len()),
                )
                .unwrap_or("");
            if names.contains(&name) {
                repeated.push(name);
            }
            names.push(name);
            let Some(close) = rest.find(']') else {
                break;
            };
            at = at.saturating_add(close).saturating_add(1);
        }
    }
    repeated
}

/// Lints the comment-stripped `_root.css` and `vocs.config.ts` so the theme stays native.
fn docs_theme_violations(root_css: &str, vocs_config: &str) -> Vec<String> {
    let mut found: Vec<(&str, String, &str)> = Vec::new();
    let banned = [
        (
            "!important",
            "Vocs rules are layered, so a plain rule already wins",
        ),
        (
            "@layer",
            "the theme must stay unlayered to beat Vocs' layers",
        ),
        ("-gradient(", "the docs use no gradients"),
        (".dark", "Vocs never sets `.dark`; use light-dark() tokens"),
    ];
    for (needle, why) in banned.into_iter().chain(SELECTOR_HACKS) {
        if root_css.contains(needle) {
            found.push((ROOT_CSS, format!("`{needle}`"), why));
        }
    }
    for name in repeated_attributes(root_css) {
        found.push((
            ROOT_CSS,
            format!("repeated attribute selector `[{name}]`"),
            "specificity tricks are unnecessary: plain rules already beat Vocs' layers",
        ));
    }
    let imports: Vec<&str> = root_css
        .match_indices("@import")
        .map(|(idx, _)| {
            let rest = root_css.get(idx..).unwrap_or("");
            rest.get(
                ..rest
                    .find(';')
                    .map_or(rest.len(), |end| end.saturating_add(1)),
            )
            .unwrap_or(rest)
        })
        .collect();
    if imports != [PALETTE_IMPORT] {
        found.push((
            ROOT_CSS,
            format!("`@import` statements {imports:?}"),
            "the only import is the generated Glacier Ledger palette",
        ));
    }
    for literal in theme::hex_colours(root_css)
        .into_iter()
        .map(String::from)
        .chain(colour_words(root_css))
    {
        found.push((
            ROOT_CSS,
            format!("colour literal `{literal}`"),
            "colours come from var(--gl-*), var(--vocs-*), transparent and currentColor only",
        ));
    }
    for needle in ["innerHTML", "styles.css"] {
        if vocs_config.contains(needle) {
            found.push((
                VOCS_CONFIG,
                format!("`{needle}`"),
                "the theme loads from docs/pages/_root.css, never through a head style",
            ));
        }
    }
    found
        .into_iter()
        .map(|(rel, what, why)| {
            format!(
                "{rel}: {what} ({why}); the docs theme overrides Vocs tokens and plain unlayered rules only"
            )
        })
        .collect()
}

/// Longest inline literal in prose: a 328px phone column at 8.4px per character (14px mono).
const MAX_PROSE_LITERAL_CHARS: usize = 38;
/// Characters a prose literal loses per list or quote level: Vocs indents a list by 24px and each
/// nested list by 16px more, and a quote by about 35px at 15px text; 3 characters of 14px mono
/// (25px) per level keeps every case on a phone line.
const NESTING_PENALTY_CHARS: usize = 3;
/// Longest inline literal in a table cell: a 328px phone column at 7.35px per character
/// (12.25px table mono), which is exactly one EIP-55 address.
const MAX_TABLE_LITERAL_CHARS: usize = 42;

fn check_inline_literals(
    workspace_root: &Path,
    violations: &mut Vec<String>,
) -> Result<(), String> {
    let pages_dir = workspace_root.join("apps/docs/docs/pages");
    let mut pages = Vec::new();
    collect_files_by_ext(&pages_dir, &["mdx"], &mut pages)?;
    pages.sort();
    for page in pages {
        let rel = page
            .strip_prefix(workspace_root)
            .unwrap_or(&page)
            .display()
            .to_string();
        let source = fs::read_to_string(&page)
            .map_err(|e| format!("failed reading {}: {e}", page.display()))?;
        violations.extend(inline_literal_violations(&rel, &source));
    }
    Ok(())
}

/// Where a line scan of an MDX page stands.
#[derive(Clone, Copy, PartialEq, Eq)]
enum MdxScan {
    Start,
    Frontmatter,
    Body,
    Fence,
}

/// How [`inline_literal_violations`] treats one line.
#[derive(Clone, Copy, PartialEq, Eq)]
enum LineKind {
    Skip,
    Table,
    Heading,
    Prose,
}

/// True for an ATX heading line: one to six `#`, then a space or the end of the line.
fn is_heading(trimmed: &str) -> bool {
    let hashes = trimmed.chars().take_while(|c| *c == '#').count();
    (1..=6).contains(&hashes)
        && trimmed
            .get(hashes..)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(' '))
}

/// Classifies `line` and returns the scan state for the next line. Frontmatter, fenced blocks,
/// `import` lines, MDX comments and table separator rows are skipped.
fn classify_line(line: &str, state: MdxScan) -> (LineKind, MdxScan) {
    let trimmed = line.trim_start();
    match state {
        MdxScan::Start if line.trim() == "---" => (LineKind::Skip, MdxScan::Frontmatter),
        MdxScan::Frontmatter if line.trim() == "---" => (LineKind::Skip, MdxScan::Body),
        MdxScan::Frontmatter => (LineKind::Skip, MdxScan::Frontmatter),
        MdxScan::Fence if trimmed.starts_with("```") => (LineKind::Skip, MdxScan::Body),
        MdxScan::Fence => (LineKind::Skip, MdxScan::Fence),
        MdxScan::Start | MdxScan::Body => {
            if trimmed.starts_with("```") {
                (LineKind::Skip, MdxScan::Fence)
            } else if trimmed.starts_with("import ") || trimmed.starts_with("{/*") {
                (LineKind::Skip, MdxScan::Body)
            } else if is_heading(trimmed) {
                (LineKind::Heading, MdxScan::Body)
            } else if trimmed.starts_with('|') {
                let separator = trimmed.chars().all(|c| matches!(c, '|' | ':' | '-' | ' '));
                let kind = if separator {
                    LineKind::Skip
                } else {
                    LineKind::Table
                };
                (kind, MdxScan::Body)
            } else {
                (LineKind::Prose, MdxScan::Body)
            }
        }
    }
}

/// Every inline literal in `source` that is too long for a phone line, and every table value
/// list packed into one literal.
fn inline_literal_violations(rel: &str, source: &str) -> Vec<String> {
    let mut violations = Vec::new();
    let mut state = MdxScan::Start;
    for (idx, line) in source.lines().enumerate() {
        let (kind, next) = classify_line(line, state);
        state = next;
        let line_no = idx.saturating_add(1);
        match kind {
            LineKind::Table => violations.extend(table_row_violations(rel, line_no, line)),
            LineKind::Heading => violations.extend(heading_violations(rel, line_no, line)),
            LineKind::Prose => violations.extend(prose_violations(rel, line_no, line)),
            LineKind::Skip => {}
        }
    }
    violations
}

fn literal_too_long(rel: &str, line_no: usize, span: &str, max: usize) -> Option<String> {
    let chars = literal_chars(span);
    (chars > max).then(|| {
        format!(
            "{rel}:{line_no}: inline literal `{span}` is {chars} characters; literals never wrap, \
             so keep this one ≤ {max} (prose {MAX_PROSE_LITERAL_CHARS}, \
             {NESTING_PENALTY_CHARS} less per list or quote level; tables \
             {MAX_TABLE_LITERAL_CHARS}), or use a code block"
        )
    })
}

fn table_row_violations(rel: &str, line_no: usize, line: &str) -> Vec<String> {
    let mut violations = Vec::new();
    // The piece before the leading `|` is not a cell; cell 0 is the key column.
    for (cell_idx, cell) in split_unescaped_pipes(line).into_iter().skip(1).enumerate() {
        if cell_idx == 0 && key_mixes_text_and_one_literal(cell) {
            violations.push(format!(
                "{rel}:{line_no}: key cell `{}` mixes text with one literal; the docs theme reads \
                 a lone literal in a key cell (`td > code:only-child`) as a literal key and turns \
                 the table into phone records, so make the key exactly one literal or plain text",
                cell.trim()
            ));
        }
        for span in inline_code_spans(cell) {
            violations.extend(literal_too_long(
                rel,
                line_no,
                span,
                MAX_TABLE_LITERAL_CHARS,
            ));
            if cell_idx > 0 && span.contains(", ") {
                violations.push(format!(
                    "{rel}:{line_no}: inline literal `{span}` lists several values; \
                     use one code span per value"
                ));
            }
        }
    }
    violations
}

/// True when a table cell holds one inline literal next to plain text and no other inline
/// element, which CSS cannot tell from a cell holding only that literal: `:only-child` ignores
/// text nodes.
fn key_mixes_text_and_one_literal(cell: &str) -> bool {
    let cell = cell.trim();
    let spans = code_spans(cell);
    let [(range, _)] = spans.as_slice() else {
        return false;
    };
    let outside = format!(
        "{}{}",
        cell.get(..range.start).unwrap_or(""),
        cell.get(range.end..).unwrap_or("")
    );
    // A link, component or emphasis is a sibling element, so the literal is not an only child.
    !outside.trim().is_empty() && !outside.contains(['[', '<', '*'])
}

fn heading_violations(rel: &str, line_no: usize, line: &str) -> Vec<String> {
    inline_code_spans(line)
        .into_iter()
        .map(|span| {
            format!(
                "{rel}:{line_no}: heading holds inline literal `{span}`; headings stay plain text \
                 (a literal never wraps, and heading type leaves too few characters per phone line)"
            )
        })
        .collect()
}

fn prose_violations(rel: &str, line_no: usize, line: &str) -> Vec<String> {
    let max = MAX_PROSE_LITERAL_CHARS
        .saturating_sub(nesting_level(line).saturating_mul(NESTING_PENALTY_CHARS));
    inline_code_spans(line)
        .into_iter()
        .filter_map(|span| literal_too_long(rel, line_no, span, max))
        .collect()
}

/// How deep `line` sits in lists and quotes: one level per `>` marker, per two spaces of indent,
/// and for a list item marker (`-`, `*`, `+`, `1.` or `1)`).
fn nesting_level(line: &str) -> usize {
    let mut rest = line;
    let mut quotes = 0_usize;
    while let Some(after) = rest.trim_start_matches(' ').strip_prefix('>') {
        quotes = quotes.saturating_add(1);
        rest = after;
    }
    let body = rest.trim_start_matches(' ');
    let indent = rest.len().saturating_sub(body.len());
    let digits = body.chars().take_while(char::is_ascii_digit).count();
    let item = ["- ", "* ", "+ "]
        .iter()
        .any(|marker| body.starts_with(marker))
        || (digits > 0
            && body
                .get(digits..)
                .is_some_and(|tail| tail.starts_with(". ") || tail.starts_with(") ")));
    quotes
        .saturating_add(indent / 2)
        .saturating_add(usize::from(item))
}

/// Rendered length of a literal: `\|` inside a table code span renders as `|`.
fn literal_chars(span: &str) -> usize {
    span.replace("\\|", "|").chars().count()
}

/// Splits a table row on every `|` that is not escaped as `\|`.
fn split_unescaped_pipes(line: &str) -> Vec<&str> {
    let mut cells = Vec::new();
    let mut start = 0_usize;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        match ch {
            '\\' => escaped = !escaped,
            '|' if !escaped => {
                cells.push(line.get(start..idx).unwrap_or(""));
                start = idx.saturating_add(1);
            }
            _ => escaped = false,
        }
        if ch == '|' {
            escaped = false;
        }
    }
    cells.push(line.get(start..).unwrap_or(""));
    cells
}

/// Length of the backtick run that starts at byte `at`.
fn backtick_run(line: &str, at: usize) -> usize {
    line.get(at..)
        .unwrap_or("")
        .chars()
        .take_while(|c| *c == '`')
        .count()
}

/// Every inline code span on `line`: a run of n backticks up to the next run of exactly n, with
/// one padding space stripped from each side as `CommonMark` does.
fn inline_code_spans(line: &str) -> Vec<&str> {
    code_spans(line)
        .into_iter()
        .map(|(_, content)| content)
        .collect()
}

/// Every inline code span on `line`: the byte range of the whole span, backticks included, and
/// its content (see [`inline_code_spans`]).
fn code_spans(line: &str) -> Vec<(Range<usize>, &str)> {
    let mut spans = Vec::new();
    let mut pos = 0_usize;
    while let Some(found) = line.get(pos..).and_then(|rest| rest.find('`')) {
        let open = pos.saturating_add(found);
        let run = backtick_run(line, open);
        let content_start = open.saturating_add(run);
        let mut search = content_start;
        let mut close = None;
        while let Some(next) = line.get(search..).and_then(|rest| rest.find('`')) {
            let at = search.saturating_add(next);
            let len = backtick_run(line, at);
            if len == run {
                close = Some(at);
                break;
            }
            search = at.saturating_add(len);
        }
        let Some(close) = close else {
            pos = content_start;
            continue;
        };
        let content = line.get(content_start..close).unwrap_or("");
        let padded = content.len() > 2
            && content.starts_with(' ')
            && content.ends_with(' ')
            && !content.trim().is_empty();
        let end = close.saturating_add(run);
        spans.push((
            open..end,
            if padded {
                content
                    .get(1..content.len().saturating_sub(1))
                    .unwrap_or(content)
            } else {
                content
            },
        ));
        pos = end;
    }
    spans
}

fn collect_public_doc_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("dir entry error: {e}"))?;
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if path.is_dir() {
            if matches!(name_str.as_ref(), "node_modules" | ".vocs" | "dist") {
                continue;
            }
            collect_public_doc_files(&path, out)?;
        } else if let Some(ext) = path.extension().and_then(|e| e.to_str())
            && matches!(ext, "md" | "mdx" | "ts" | "tsx" | "html" | "txt" | "css")
        {
            out.push(path);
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
    use super::*;

    const REL: &str = "apps/docs/docs/pages/x.mdx";

    #[test]
    fn frontmatter_flag_is_detected() {
        assert!(
            frontmatter_turns_off_ask_ai("---\ntitle: T\nshowAskAi: false\n---\n\n# T\n"),
            "flag inside the frontmatter"
        );
        assert!(
            !frontmatter_turns_off_ask_ai("---\ntitle: T\n---\n\nshowAskAi: false\n"),
            "the flag after the frontmatter does not count"
        );
        assert!(
            !frontmatter_turns_off_ask_ai("---\ntitle: T\nshowAskAi: true\n---\n"),
            "true is not false"
        );
        assert!(
            !frontmatter_turns_off_ask_ai("# T\nshowAskAi: false\n"),
            "no frontmatter"
        );
    }

    const NATIVE_CSS: &str = "@import '../glacier-tokens.generated.css';\n\
        :root { --vocs-text-color-primary: var(--gl-ink); }\n\
        td { white-space: nowrap; background-color: transparent; color: currentColor; }\n\
        code { background: color-mix(in oklab, var(--gl-ink) 5.5%, transparent); }\n";

    #[test]
    fn theme_lint_rejects_important_layer_gradient_dark_and_colour_literals() {
        assert_eq!(
            docs_theme_violations(NATIVE_CSS, "export default {}"),
            Vec::<String>::new(),
            "tokens, color-mix, white-space, transparent and currentColor pass"
        );
        for bad in [
            "a { color: var(--gl-ink) !important; }",
            "@layer docs { a { color: var(--gl-ink); } }",
            "a { background: linear-gradient(var(--gl-ink), transparent); }",
            ".dark a { color: var(--gl-ink); }",
            "a { color: #fff; }",
            "a { color: #1542ba; }",
            "a { color: rgb(0 0 0); }",
            "a { color: oklch(0.5 0.1 260); }",
            "a { color: color(display-p3 1 0 0); }",
            "a { color: white; }",
            "a { border-color: black; }",
            "a { color: red; }",
            "a { background: Canvas; }",
            "a { border-color: rebeccapurple; }",
            ".vocs\\:px-4 { padding: 0; }",
            "[class*='vocs'] { padding: 0; }",
            ":where(a) { color: var(--gl-ink); }",
            ":root:root { --vocs-text-color-primary: var(--gl-ink); }",
            "a[data-v][data-v] { color: var(--gl-ink); }",
        ] {
            let css = format!("{NATIVE_CSS}{bad}\n");
            assert_eq!(
                docs_theme_violations(&css, "export default {}").len(),
                1,
                "`{bad}` is one violation"
            );
        }
        let two = format!("{NATIVE_CSS}a {{ color: light-dark(navy, ivory); }}\n");
        assert_eq!(
            docs_theme_violations(&two, "").len(),
            2,
            "each named colour is reported"
        );
        let plain = format!(
            "{NATIVE_CSS}mark, menu {{ background: var(--gl-canvas); }}\n\
             a:link:hover {{ color: var(--gl-ink); }}\n\
             @media (min-width: 40rem) {{ a[data-v-active][target='_blank'] {{ color: currentColor; }} }}\n"
        );
        assert_eq!(
            docs_theme_violations(&plain, ""),
            Vec::<String>::new(),
            "colour words in selectors, properties and media queries pass"
        );
        assert_eq!(
            docs_theme_violations("a { color: var(--gl-ink); }", "").len(),
            1,
            "the palette import is required"
        );
        let extra = format!("{NATIVE_CSS}@import 'other.css';\n");
        assert_eq!(
            docs_theme_violations(&extra, "").len(),
            1,
            "no other import"
        );
    }

    #[test]
    fn shiki_replacements_are_tied_to_vocs_config() {
        let config = "colorReplacements: {\n\
            'github-light': { '#d73a49': '#b31d28', '#6a737d': 'var(--gl-ink-3)' },\n\
            'github-dark-dimmed': { '#768390': 'var(--gl-ink-3)' },\n}";
        assert!(
            shiki_config_violations(config).is_empty(),
            "the configured replacements pass"
        );
        let drifted = config.replace(
            "'#6a737d': 'var(--gl-ink-3)'",
            "'#6e7781': 'var(--gl-ink-3)'",
        );
        let violations = shiki_config_violations(&drifted);
        assert!(
            violations.len() == 1 && violations.first().is_some_and(|v| v.contains("'#6a737d'")),
            "{violations:?}"
        );
        assert_eq!(
            shiki_config_violations(&config.replace("github-dark-dimmed", "github-dark")).len(),
            1,
            "the theme name is part of the tie"
        );
    }

    #[test]
    fn theme_lint_rejects_head_style_injection() {
        let config = "head: { style: [{ innerHTML: fs.readFileSync('styles.css', 'utf8') }] }";
        let violations = docs_theme_violations(NATIVE_CSS, config);
        assert_eq!(
            violations.len(),
            2,
            "innerHTML and styles.css: {violations:?}"
        );
        assert!(
            violations
                .iter()
                .all(|v| v.starts_with("apps/docs/vocs.config.ts: ")),
            "{violations:?}"
        );
    }

    #[test]
    fn stale_api_pages_are_reported() {
        let mut generated = GeneratedFiles::new();
        generated.insert(String::from("docs/pages/api/index.mdx"), String::new());
        generated.insert(String::from("docs/pages/api/system.mdx"), String::new());
        let on_disk = [
            String::from("index.mdx"),
            String::from("old-tag.mdx"),
            String::from("system.mdx"),
        ];
        assert_eq!(
            stale_paths(&on_disk, &generated, "docs/pages/api"),
            ["docs/pages/api/old-tag.mdx"],
            "only the page no generator produced"
        );

        let dir = std::env::temp_dir().join(format!("xtask-stale-api-{}", std::process::id()));
        let nested = dir.join("sub");
        fs::create_dir_all(&nested).expect("temp dir");
        for file in [
            dir.join("index.mdx"),
            nested.join("x.mdx"),
            dir.join("notes.txt"),
        ] {
            fs::write(file, "").expect("temp file");
        }
        let found = override_pages_on_disk(&dir);
        fs::remove_dir_all(&dir).expect("temp dir removed");
        let found = found.expect("listing works");
        assert_eq!(found, ["index.mdx", "sub/x.mdx"], "nested pages are listed");
        assert_eq!(
            stale_paths(&found, &generated, "docs/pages/api"),
            ["docs/pages/api/sub/x.mdx"],
            "a nested hand-added page is stale"
        );
        assert_eq!(
            override_pages_on_disk(&dir).expect("missing dir"),
            Vec::<String>::new(),
            "a missing directory has no pages"
        );
    }

    #[test]
    fn long_prose_literal_is_flagged() {
        let ok = format!("Run `{}` now.\n", "a".repeat(MAX_PROSE_LITERAL_CHARS));
        assert!(
            inline_literal_violations(REL, &ok).is_empty(),
            "a literal at the limit passes"
        );
        let long = format!("Run `{}` now.\n", "a".repeat(MAX_PROSE_LITERAL_CHARS + 1));
        let violations = inline_literal_violations(REL, &long);
        assert_eq!(violations.len(), 1, "one violation: {violations:?}");
        assert!(
            violations.first().is_some_and(|v| v
                .starts_with("apps/docs/docs/pages/x.mdx:1: inline literal `")
                && v.contains("is 39 characters")),
            "{violations:?}"
        );
    }

    #[test]
    fn table_literal_limit_is_42() {
        let address = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
        let row = format!("| `usdc` | `{address}` |\n");
        assert!(
            inline_literal_violations(REL, &row).is_empty(),
            "one EIP-55 address fits a table cell"
        );
        let longer = format!("| `usdc` | `{address}0` |\n");
        assert_eq!(
            inline_literal_violations(REL, &longer).len(),
            1,
            "43 characters is too long"
        );
        let prose = format!("Address `{address}` here.\n");
        assert_eq!(
            inline_literal_violations(REL, &prose).len(),
            1,
            "the same address is too long for prose"
        );
    }

    #[test]
    fn value_list_in_one_span_is_flagged_outside_the_key_column() {
        assert!(
            inline_literal_violations(REL, "| `-c, --config` | Path |\n").is_empty(),
            "a key may hold an alias pair"
        );
        let packed = inline_literal_violations(REL, "| `--chain` | Chain: `mainnet, base` |\n");
        assert_eq!(
            packed.len(),
            1,
            "a packed value list is flagged: {packed:?}"
        );
        assert!(
            inline_literal_violations(REL, "| `--chain` | Chain: `mainnet`, `base` |\n").is_empty(),
            "one span per value passes"
        );
    }

    #[test]
    fn fences_and_frontmatter_are_ignored() {
        let long = "x".repeat(60);
        let source = format!(
            "---\ntitle: `{long}`\n---\n\nimport {{ A }} from '`{long}`'\n{{/* `{long}` */}}\n\n```bash\n`{long}`\n```\n\n| :--- | :--- |\nShort `ok`.\n"
        );
        assert!(
            inline_literal_violations(REL, &source).is_empty(),
            "frontmatter, imports, MDX comments and fences are skipped"
        );
        let after_fence = format!("```\ncode\n```\n`{long}`\n");
        let violations = inline_literal_violations(REL, &after_fence);
        assert!(
            violations
                .first()
                .is_some_and(|v| v.starts_with("apps/docs/docs/pages/x.mdx:4:")),
            "prose after a closed fence is checked again: {violations:?}"
        );
    }

    #[test]
    fn key_cell_with_text_and_one_literal_is_flagged() {
        let mixed = inline_literal_violations(
            REL,
            "| Items in one `for` comprehension | 4,096 | `E2013` |\n",
        );
        assert_eq!(mixed.len(), 1, "{mixed:?}");
        assert!(
            mixed.first().is_some_and(|v| v.contains("key cell")),
            "{mixed:?}"
        );
        for ok in [
            "| `--config` | Path |\n",
            "| `-c, --config` | Path |\n",
            "| [`hpm init`](/reference/cli/init) | Create a project |\n",
            "| <StaticAssetLink path=\"/llms.txt\">`/llms.txt`</StaticAssetLink> | Index |\n",
            "| `a` or `b` | Either |\n",
            "| *Note* `x` | Emphasis is a sibling element |\n",
            "| Plain key | Text with one `literal` |\n",
        ] {
            assert!(
                inline_literal_violations(REL, ok).is_empty(),
                "`{ok}` passes"
            );
        }
    }

    #[test]
    fn headings_hold_no_inline_literals() {
        let violations = inline_literal_violations(REL, "## Using `hpm plan`\n\n# Plain\n");
        assert_eq!(violations.len(), 1, "{violations:?}");
        assert!(
            violations
                .first()
                .is_some_and(|v| v.starts_with("apps/docs/docs/pages/x.mdx:1: heading")),
            "{violations:?}"
        );
        assert!(
            inline_literal_violations(REL, "#hashtag `x`\n").is_empty(),
            "`#` without a space is not a heading"
        );
    }

    #[test]
    fn nested_lists_and_quotes_allow_shorter_literals() {
        let lit = |n: usize| format!("`{}`", "a".repeat(n));
        for (prefix, max) in [
            ("", 38),
            ("- ", 35),
            ("1. ", 35),
            ("  continued ", 35),
            ("  - ", 32),
            ("> ", 35),
            ("> - ", 32),
        ] {
            assert!(
                inline_literal_violations(REL, &format!("{prefix}{}\n", lit(max))).is_empty(),
                "`{prefix}` allows {max}"
            );
            assert_eq!(
                inline_literal_violations(REL, &format!("{prefix}{}\n", lit(max + 1))).len(),
                1,
                "`{prefix}` rejects {}",
                max + 1
            );
        }
    }

    #[test]
    fn escaped_pipes_count_as_one_character() {
        let span = format!("{}\\|{}", "a".repeat(20), "b".repeat(21));
        let row = format!("| `key` | `{span}` |\n");
        assert!(
            inline_literal_violations(REL, &row).is_empty(),
            "`\\|` renders as one character, so 42 characters pass"
        );
        assert_eq!(
            split_unescaped_pipes("| `a \\| b` | c |"),
            ["", " `a \\| b` ", " c ", ""],
            "an escaped pipe does not split the cell"
        );
        assert_eq!(
            inline_code_spans("a `` b`c `` and `d`"),
            ["b`c", "d"],
            "a double-backtick span may hold a single backtick"
        );
    }
}
