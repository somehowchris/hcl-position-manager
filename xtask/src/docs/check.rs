//! Zero-drift `xtask docs check` & `xtask docs check-hcl` verification gates.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::ops::Range;
use std::path::{Path, PathBuf};

use hpm_hcl::{CompileMode, compile_any_str};
use hpm_protocols::ProtocolModuleRegistry;
use hpm_registry::ContractRegistry;

use super::{GeneratedFiles, collect_generated_files, contract, openapi, theme};
use crate::heldout::{self, HELD_OUT, HeldOut};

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
/// Selector patterns that fight Vocs instead of using its tokens and `data-v-*` hooks. Classes
/// and ids are checked by [`selector_violations`].
const SELECTOR_HACKS: [(&str, &str); 3] = [
    (
        "[class",
        "class-substring selectors target Vocs internals; use `data-v-*` hooks",
    ),
    (
        "[style",
        "inline-style selectors target Vocs internals (such as its scheme on <html>); use `data-v-*` hooks and light-dark() tokens",
    ),
    (":where(", SPECIFICITY_WHY),
];
/// Why a selector that only raises specificity is rejected.
const SPECIFICITY_WHY: &str =
    "specificity tricks are unnecessary: plain rules already beat Vocs' layers";
/// Pseudo-classes whose arguments describe the element itself, so an attribute repeated inside
/// them only raises specificity (`:has()` arguments describe other elements).
const SAME_ELEMENT_PSEUDOS: [&str; 4] = ["is", "not", "where", "matches"];

fn check_generated_docs_step(workspace_root: &Path) -> Result<(usize, Vec<String>), String> {
    let mut violations = Vec::new();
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
    Ok((expected.len(), violations))
}

struct RemainingDocsChecks {
    hcl_stats: HclCheckStats,
    web_ui_routes: usize,
    crate_readmes: usize,
    ask_ai_pages: usize,
    token_refs: usize,
    violations: Vec<String>,
}

struct SmallDocsChecks {
    step2: Result<Vec<String>, String>,
    step4: Result<(usize, Vec<String>), String>,
    step6: Vec<String>,
    step11: Result<Vec<String>, String>,
}

fn check_openapi_parity(workspace_root: &Path, docs_root: &Path) -> Result<Vec<String>, String> {
    let mut violations = Vec::new();
    let fixture_openapi = fs::read(workspace_root.join("fixtures/ui/openapi.json"))
        .map_err(|e| format!("failed reading fixtures/ui/openapi.json: {e}"))?;
    let docs_openapi =
        fs::read(docs_root.join("docs/public/data/openapi.json")).unwrap_or_default();
    if fixture_openapi != docs_openapi {
        violations.push(String::from(
            "apps/docs/docs/public/data/openapi.json is not byte-identical to fixtures/ui/openapi.json",
        ));
    }
    Ok(violations)
}

fn run_small_docs_checks(workspace_root: &Path, docs_root: &Path) -> SmallDocsChecks {
    let step2 = check_openapi_parity(workspace_root, docs_root);
    let mut step4_v = Vec::new();
    let step4 = check_web_ui_routes(workspace_root, &mut step4_v).map(|n| (n, step4_v));
    let mut step6 = Vec::new();
    check_agents_md(workspace_root, &mut step6);
    let mut step11_v = Vec::new();
    let step11 = check_docs_theme(workspace_root, &mut step11_v).map(|()| step11_v);
    SmallDocsChecks {
        step2,
        step4,
        step6,
        step11,
    }
}

fn run_remaining_docs_checks(workspace_root: &Path) -> Result<RemainingDocsChecks, String> {
    let docs_root = workspace_root.join("apps").join("docs");

    // Overlap all independent Steps 2–11 concurrently while preserving exact deterministic
    // Step 2 -> 3 -> 4 -> 5 -> 6 -> 7 -> 8 -> 9 -> 10 -> 11 error priority and violation order.
    let (small_res, step3_res, step5_res, step7_res, step8_10_res) = std::thread::scope(|scope| {
        let step3_handle = std::thread::Builder::new()
            .spawn_scoped(scope, || {
                let mut v = Vec::new();
                check_fenced_hcl_blocks(workspace_root, &mut v).map(|stats| (stats, v))
            })
            .ok();
        let step5_handle = std::thread::Builder::new()
            .spawn_scoped(scope, || {
                let mut v = Vec::new();
                check_crate_readmes(workspace_root, &mut v).map(|n| (n, v))
            })
            .ok();
        let step8_10_handle = std::thread::Builder::new()
            .spawn_scoped(scope, || {
                let mut v = Vec::new();
                check_pages_and_token_refs(workspace_root, &mut v)
                    .map(|(pages, refs)| (pages, refs, v))
            })
            .ok();
        let small_handle = std::thread::Builder::new()
            .spawn_scoped(scope, || run_small_docs_checks(workspace_root, &docs_root))
            .ok();

        // Run Step 7 (critical path) directly on the current thread at t = 0.
        let mut step7_v = Vec::new();
        let step7_res =
            check_public_docs_hygiene_parallel(workspace_root, &mut step7_v).map(|()| step7_v);

        let small_res = small_handle.map_or_else(
            || Ok(run_small_docs_checks(workspace_root, &docs_root)),
            |h| {
                h.join()
                    .map_err(|_| String::from("docs check helper worker panicked"))
            },
        );
        let step3_res = step3_handle.map_or_else(
            || {
                let mut v = Vec::new();
                check_fenced_hcl_blocks(workspace_root, &mut v).map(|stats| (stats, v))
            },
            |h| {
                h.join()
                    .unwrap_or_else(|_| Err(String::from("docs check Step 3 worker panicked")))
            },
        );
        let step5_res = step5_handle.map_or_else(
            || {
                let mut v = Vec::new();
                check_crate_readmes(workspace_root, &mut v).map(|n| (n, v))
            },
            |h| {
                h.join()
                    .unwrap_or_else(|_| Err(String::from("docs check Step 5 worker panicked")))
            },
        );
        let step8_10_res = step8_10_handle.map_or_else(
            || {
                let mut v = Vec::new();
                check_pages_and_token_refs(workspace_root, &mut v)
                    .map(|(pages, refs)| (pages, refs, v))
            },
            |h| {
                h.join()
                    .unwrap_or_else(|_| Err(String::from("docs check Steps 8-10 worker panicked")))
            },
        );
        (small_res, step3_res, step5_res, step7_res, step8_10_res)
    });

    let small = small_res?;
    let mut violations = small.step2?;
    let (hcl_stats, step3_v) = step3_res?;
    violations.extend(step3_v);
    let (web_ui_routes, step4_v) = small.step4?;
    violations.extend(step4_v);
    let (crate_readmes, step5_v) = step5_res?;
    violations.extend(step5_v);
    violations.extend(small.step6);
    violations.extend(step7_res?);
    let (ask_ai_pages, token_refs, step8_10_v) = step8_10_res?;
    violations.extend(step8_10_v);
    violations.extend(small.step11?);

    Ok(RemainingDocsChecks {
        hcl_stats,
        web_ui_routes,
        crate_readmes,
        ask_ai_pages,
        token_refs,
        violations,
    })
}

pub(super) fn run(workspace_root: &Path) -> Result<String, String> {
    // Overlap Step 1 (Stage-1 generated-file drift & stale override check) concurrently with
    // Steps 2–11, merging violations and errors in exact deterministic Step 1..=11 order.
    let (step1_res, rest_res) = std::thread::scope(|scope| {
        let step1 = std::thread::Builder::new()
            .spawn_scoped(scope, || check_generated_docs_step(workspace_root))
            .ok();
        let rest = run_remaining_docs_checks(workspace_root);
        let step1_joined = step1.map_or_else(
            || check_generated_docs_step(workspace_root),
            |handle| {
                handle
                    .join()
                    .unwrap_or_else(|_| Err(String::from("docs check Step 1 worker panicked")))
            },
        );
        (step1_joined, rest)
    });

    let (expected_len, mut violations) = step1_res?;
    let rest = rest_res?;
    violations.extend(rest.violations);

    if !violations.is_empty() {
        return Err(format!(
            "xtask docs check found {} violation(s):\n  - {}",
            violations.len(),
            violations.join("\n  - ")
        ));
    }

    Ok(format!(
        "xtask docs check PASS: {expected_len} generated files exact, openapi byte-equal, {} HCL blocks verified ({} valid, {} expect-error, {} roadmap), {} Web UI routes synced, {} crate READMEs wired, AGENTS.md & public-docs hygiene clean, Ask AI off on {} pages, {} Glacier token references resolve, inline literals fit a phone line, docs theme native",
        rest.hcl_stats.total(),
        rest.hcl_stats.valid,
        rest.hcl_stats.expect_error,
        rest.hcl_stats.roadmap,
        rest.web_ui_routes,
        rest.crate_readmes,
        rest.ask_ai_pages,
        rest.token_refs,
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

/// Parses a `CommonMark` fenced code opener (` ``` `, ` ```` `, `~~~`, etc.) returning
/// `(fence_char, fence_len, info_string)`.
fn parse_fence_open(line: &str) -> Option<(char, usize, &str)> {
    let trimmed = line.trim_start();
    let first = trimmed.chars().next()?;
    if first != '`' && first != '~' {
        return None;
    }
    let count = trimmed.chars().take_while(|&c| c == first).count();
    if count < 3 {
        return None;
    }
    let info = trimmed.get(count..).unwrap_or("");
    // Backtick fences cannot contain backticks in their info string (CommonMark §4.5).
    if first == '`' && info.contains('`') {
        return None;
    }
    Some((first, count, info))
}

fn is_fence_close(line: &str, fence_char: char, min_len: usize) -> bool {
    let trimmed = line.trim_start();
    let count = trimmed.chars().take_while(|&c| c == fence_char).count();
    count >= min_len && trimmed.get(count..).unwrap_or("").trim().is_empty()
}

enum ExtractedHclKind {
    Unclosed,
    Roadmap { has_banner: bool },
    ExpectError { expected_code: String, body: String },
    Valid { body: String },
}

struct ExtractedHclBlock {
    start_line: usize,
    kind: ExtractedHclKind,
}

struct ExtractedHclFile {
    rel: String,
    blocks: Vec<ExtractedHclBlock>,
}

fn contains_hcl_ascii_ci(bytes: &[u8]) -> bool {
    bytes
        .windows(3)
        .any(|w| matches!(w, [b'h' | b'H', b'c' | b'C', b'l' | b'L']))
}

fn extract_fenced_hcl_blocks_in_source(raw: &str) -> Vec<ExtractedHclBlock> {
    if !contains_hcl_ascii_ci(raw.as_bytes()) {
        return Vec::new();
    }
    let mut blocks = Vec::new();
    let mut recent_lines = [""; 14];
    let mut iter = raw.lines().enumerate();
    while let Some((fence_line_idx, line)) = iter.next() {
        let Some((fence_char, fence_len, info)) = parse_fence_open(line) else {
            if let Some(slot) = recent_lines.get_mut(fence_line_idx % 14) {
                *slot = line;
            }
            continue;
        };
        let info_trimmed = info.trim();
        let mut info_tokens = info_trimmed.split_whitespace();
        let lang = info_tokens.next().unwrap_or("");
        let is_hcl = lang.eq_ignore_ascii_case("hcl");
        let start_line = fence_line_idx.saturating_add(1);
        let rest_tokens: Vec<&str> = if is_hcl {
            info_tokens.collect()
        } else {
            Vec::new()
        };
        let is_roadmap = is_hcl
            && rest_tokens
                .iter()
                .any(|t| t.eq_ignore_ascii_case("roadmap"));
        // Strictly BEFORE `fence_line_idx`, matching `lines[fence_line_idx.saturating_sub(14)..fence_line_idx]`.
        let has_banner = is_roadmap
            && recent_lines.iter().any(|&l| {
                let lower = l.to_ascii_lowercase();
                lower.contains("roadmap")
                    || lower.contains("planned")
                    || lower.contains("not yet implemented")
            });
        if let Some(slot) = recent_lines.get_mut(fence_line_idx % 14) {
            *slot = line;
        }

        let mut body = String::new();
        let mut closed = false;
        for (inner_idx, inner) in iter.by_ref() {
            if let Some(slot) = recent_lines.get_mut(inner_idx % 14) {
                *slot = inner;
            }
            if is_fence_close(inner, fence_char, fence_len) {
                closed = true;
                break;
            }
            if is_hcl && !is_roadmap {
                body.push_str(inner);
                body.push('\n');
            }
        }

        if !closed && is_hcl {
            blocks.push(ExtractedHclBlock {
                start_line,
                kind: ExtractedHclKind::Unclosed,
            });
            break;
        }

        if is_hcl {
            let kind = if is_roadmap {
                ExtractedHclKind::Roadmap { has_banner }
            } else if let Some(expected_code) = rest_tokens
                .iter()
                .find_map(|tok| tok.strip_prefix("expect-error="))
            {
                ExtractedHclKind::ExpectError {
                    expected_code: expected_code.to_owned(),
                    body,
                }
            } else {
                ExtractedHclKind::Valid { body }
            };
            blocks.push(ExtractedHclBlock { start_line, kind });
        }
    }
    blocks
}

fn collect_and_extract_hcl_files(
    workspace_root: &Path,
    pages_dir: &Path,
) -> Result<Vec<ExtractedHclFile>, String> {
    let mut md_files = Vec::new();
    collect_files_by_ext(pages_dir, &["md", "mdx"], &mut md_files)?;
    md_files.sort();
    let mut extracted = Vec::new();
    for file in md_files {
        let raw = fs::read_to_string(&file)
            .map_err(|e| format!("failed reading {}: {e}", file.display()))?;
        let blocks = extract_fenced_hcl_blocks_in_source(&raw);
        if !blocks.is_empty() {
            let rel = file
                .strip_prefix(workspace_root)
                .unwrap_or(&file)
                .display()
                .to_string();
            extracted.push(ExtractedHclFile { rel, blocks });
        }
    }
    Ok(extracted)
}

fn compile_extracted_hcl_block(
    rel: &str,
    block: &ExtractedHclBlock,
    contracts: &ContractRegistry,
    compile_opts: &hpm_hcl::CompileOptions,
) -> Option<String> {
    match &block.kind {
        ExtractedHclKind::ExpectError {
            expected_code,
            body,
        } => {
            let outcome = compile_any_str(rel, body.clone(), Some(contracts), compile_opts);
            let matched = outcome
                .diagnostics
                .diagnostics
                .iter()
                .any(|d| d.code.as_str() == expected_code.as_str());
            if matched {
                None
            } else {
                let actual_codes: Vec<&str> = outcome
                    .diagnostics
                    .diagnostics
                    .iter()
                    .map(|d| d.code.as_str())
                    .collect();
                Some(format!(
                    "{rel}:{}: expected HCL diagnostic `{expected_code}`, got {actual_codes:?}",
                    block.start_line
                ))
            }
        }
        ExtractedHclKind::Valid { body } => {
            let outcome = compile_any_str(rel, body.clone(), Some(contracts), compile_opts);
            if outcome.diagnostics.has_errors() || outcome.file.is_none() {
                let errs: Vec<String> = outcome
                    .diagnostics
                    .diagnostics
                    .iter()
                    .map(|d| format!("{}: {}", d.code.as_str(), d.message))
                    .collect();
                Some(format!(
                    "{rel}:{}: fenced ```hcl block failed to compile: {}",
                    block.start_line,
                    errs.join("; ")
                ))
            } else {
                None
            }
        }
        ExtractedHclKind::Unclosed | ExtractedHclKind::Roadmap { .. } => None,
    }
}

fn compile_hcl_jobs_parallel(
    extracted_files: &[ExtractedHclFile],
    jobs: &[(usize, usize)],
    contracts: &ContractRegistry,
    compile_opts: &hpm_hcl::CompileOptions,
) -> Vec<Option<String>> {
    let run_one = |job_idx: usize| -> Option<String> {
        let &(file_idx, block_idx) = jobs.get(job_idx)?;
        let file = extracted_files.get(file_idx)?;
        let block = file.blocks.get(block_idx)?;
        compile_extracted_hcl_block(&file.rel, block, contracts, compile_opts)
    };
    let workers = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(jobs.len())
        .min(8);
    if workers <= 1 {
        return (0..jobs.len()).map(run_one).collect();
    }
    let next_job = std::sync::atomic::AtomicUsize::new(0);
    let mut results: Vec<(usize, Option<String>)> = std::thread::scope(|scope| {
        let run_worker = || {
            let mut local = Vec::new();
            loop {
                let job_idx = next_job.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if job_idx >= jobs.len() {
                    break;
                }
                local.push((job_idx, run_one(job_idx)));
            }
            local
        };
        let spawned = workers.saturating_sub(1);
        let mut handles = Vec::with_capacity(spawned);
        for _ in 0..spawned {
            if let Ok(h) = std::thread::Builder::new().spawn_scoped(scope, run_worker) {
                handles.push(h);
            }
        }
        let mut merged = Vec::with_capacity(jobs.len());
        merged.extend(run_worker());
        for h in handles {
            if let Ok(part) = h.join() {
                merged.extend(part);
            }
        }
        merged
    });
    results.sort_unstable_by_key(|(idx, _)| *idx);
    results.into_iter().map(|(_, v)| v).collect()
}

fn check_fenced_hcl_blocks(
    workspace_root: &Path,
    violations: &mut Vec<String>,
) -> Result<HclCheckStats, String> {
    let pages_dir = workspace_root.join("apps/docs/docs/pages");
    if !pages_dir.is_dir() {
        violations.push(String::from("missing apps/docs/docs/pages directory"));
        return Ok(HclCheckStats::default());
    }

    // Overlap ContractRegistry loading, ProtocolModuleRegistry loading + CompileOptions build,
    // and walking/extracting fenced HCL blocks from all docs pages concurrently.
    let (contracts_res, compile_opts_res, extracted_res) = std::thread::scope(|scope| {
        let contracts_handle = std::thread::Builder::new()
            .spawn_scoped(scope, || {
                ContractRegistry::load_from_dir(&workspace_root.join("contracts"))
                    .map_err(|e| format!("failed loading ContractRegistry: {e}"))
            })
            .ok();
        let extracted_handle = std::thread::Builder::new()
            .spawn_scoped(scope, || {
                collect_and_extract_hcl_files(workspace_root, &pages_dir)
            })
            .ok();
        let compile_opts_res = ProtocolModuleRegistry::load_from_workspace(workspace_root)
            .map_err(|e| format!("failed loading ProtocolModuleRegistry: {e}"))
            .map(|protocols| protocols.build_compile_options(CompileMode::Check));
        let contracts_res = contracts_handle.map_or_else(
            || {
                ContractRegistry::load_from_dir(&workspace_root.join("contracts"))
                    .map_err(|e| format!("failed loading ContractRegistry: {e}"))
            },
            |h| {
                h.join()
                    .unwrap_or_else(|_| Err(String::from("ContractRegistry worker panicked")))
            },
        );
        let extracted_res = extracted_handle.map_or_else(
            || collect_and_extract_hcl_files(workspace_root, &pages_dir),
            |h| {
                h.join()
                    .unwrap_or_else(|_| Err(String::from("docs HCL extraction worker panicked")))
            },
        );
        (contracts_res, compile_opts_res, extracted_res)
    });

    let contracts = contracts_res?;
    let compile_opts = compile_opts_res?;
    let extracted_files = extracted_res?;

    let mut compile_jobs = Vec::new();
    for (file_idx, file) in extracted_files.iter().enumerate() {
        for (block_idx, block) in file.blocks.iter().enumerate() {
            if matches!(
                block.kind,
                ExtractedHclKind::ExpectError { .. } | ExtractedHclKind::Valid { .. }
            ) {
                compile_jobs.push((file_idx, block_idx));
            }
        }
    }
    let compiled =
        compile_hcl_jobs_parallel(&extracted_files, &compile_jobs, &contracts, &compile_opts);

    let mut stats = HclCheckStats::default();
    let mut compiled_iter = compiled.into_iter();
    for file in &extracted_files {
        for block in &file.blocks {
            match block.kind {
                ExtractedHclKind::Unclosed => {
                    violations.push(format!(
                        "{}:{}: unclosed fenced `hcl` code block",
                        file.rel, block.start_line
                    ));
                }
                ExtractedHclKind::Roadmap { has_banner } => {
                    stats.roadmap = stats.roadmap.saturating_add(1);
                    if !has_banner {
                        violations.push(format!(
                            "{}:{}: `hcl roadmap` block must be preceded within 14 lines by a Roadmap/Planned callout",
                            file.rel, block.start_line
                        ));
                    }
                }
                ExtractedHclKind::ExpectError { .. } => {
                    stats.expect_error = stats.expect_error.saturating_add(1);
                    if let Some(Some(msg)) = compiled_iter.next() {
                        violations.push(msg);
                    }
                }
                ExtractedHclKind::Valid { .. } => {
                    stats.valid = stats.valid.saturating_add(1);
                    if let Some(Some(msg)) = compiled_iter.next() {
                        violations.push(msg);
                    }
                }
            }
        }
    }

    Ok(stats)
}

fn check_web_ui_routes(
    workspace_root: &Path,
    violations: &mut Vec<String>,
) -> Result<usize, String> {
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
        return Ok(real_routes.len());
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

    Ok(real_routes.len())
}

fn parsed_has_readme_doc_attr(parsed: &syn::File) -> bool {
    parsed.attrs.iter().any(|attr| {
        if !matches!(attr.style, syn::AttrStyle::Inner(_)) || !attr.path().is_ident("doc") {
            return false;
        }
        let syn::Meta::NameValue(nv) = &attr.meta else {
            return false;
        };
        let syn::Expr::Macro(m) = &nv.value else {
            return false;
        };
        let is_include_str = m
            .mac
            .path
            .segments
            .last()
            .is_some_and(|s| s.ident == "include_str");
        if !is_include_str {
            return false;
        }
        syn::parse2::<syn::LitStr>(m.mac.tokens.clone())
            .is_ok_and(|lit| lit.value() == "../README.md")
    })
}

fn skip_nested_block_comment(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start.saturating_add(2);
    let mut depth = 1usize;
    while i < bytes.len() {
        if bytes.get(i..i.saturating_add(2)) == Some(b"/*") {
            depth = depth.saturating_add(1);
            i = i.saturating_add(2);
        } else if bytes.get(i..i.saturating_add(2)) == Some(b"*/") {
            depth = depth.saturating_sub(1);
            i = i.saturating_add(2);
            if depth == 0 {
                return Some(i);
            }
        } else {
            i = i.saturating_add(1);
        }
    }
    None
}

fn skip_inner_attr_brackets(bytes: &[u8], open_bracket: usize) -> Option<usize> {
    let mut i = open_bracket.saturating_add(1);
    let mut depth = 1usize;
    let mut in_string = false;
    while let Some(&b) = bytes.get(i) {
        if in_string {
            if b == b'\\' {
                i = i.saturating_add(2);
                continue;
            }
            if b == b'"' {
                in_string = false;
            }
            i = i.saturating_add(1);
            continue;
        }
        match b {
            b'"' => {
                in_string = true;
                i = i.saturating_add(1);
            }
            b'r' if matches!(bytes.get(i.saturating_add(1)), Some(b'"' | b'#')) => {
                return None;
            }
            b'\''
                if bytes.get(i.saturating_add(1)) == Some(&b'\\')
                    || bytes.get(i.saturating_add(2)) == Some(&b'\'') =>
            {
                return None;
            }
            b'/' if bytes.get(i.saturating_add(1)) == Some(&b'/') => {
                i = i.saturating_add(2);
                while let Some(&c) = bytes.get(i) {
                    i = i.saturating_add(1);
                    if c == b'\n' {
                        break;
                    }
                }
            }
            b'/' if bytes.get(i.saturating_add(1)) == Some(&b'*') => return None,
            b'[' => {
                depth = depth.saturating_add(1);
                i = i.saturating_add(1);
            }
            b']' => {
                depth = depth.saturating_sub(1);
                i = i.saturating_add(1);
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => i = i.saturating_add(1),
        }
    }
    None
}

/// Returns the UTF-8 byte offset right after the crate's leading comments and `#![...]` inner
/// attributes so `syn::parse_file` only needs to parse the small header. Returns `None` on any
/// exotic lexical construct (shebang, raw string / char literal / block comment inside `#![...]`,
/// unclosed delimiter) so callers transparently fall back to full `syn::parse_file(src)`.
fn leading_inner_attr_prefix_end(src: &str) -> Option<usize> {
    let bytes = src.as_bytes();
    let mut i: usize = if bytes.starts_with(&[0xef, 0xbb, 0xbf]) {
        3
    } else {
        0
    };

    // Shebang at start of file (`#!` not followed by optional whitespace + `[`) -> full parse.
    if bytes.get(i..i.saturating_add(2)) == Some(b"#!") {
        let mut probe = i.saturating_add(2);
        while let Some(&b) = bytes.get(probe) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                probe = probe.saturating_add(1);
            } else {
                break;
            }
        }
        if bytes.get(probe) != Some(&b'[') {
            return None;
        }
    }

    loop {
        while let Some(&b) = bytes.get(i) {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
                i = i.saturating_add(1);
            } else if b >= 0x80 {
                let ch = src.get(i..)?.chars().next()?;
                if ch.is_whitespace() {
                    i = i.saturating_add(ch.len_utf8());
                } else {
                    break;
                }
            } else {
                break;
            }
        }

        if bytes.get(i..i.saturating_add(2)) == Some(b"//") {
            // `///` (not `////`) is an outer doc comment -> crate header ends before it.
            if bytes.get(i.saturating_add(2)) == Some(&b'/')
                && bytes.get(i.saturating_add(3)) != Some(&b'/')
            {
                return Some(i);
            }
            i = i.saturating_add(2);
            while let Some(&b) = bytes.get(i) {
                i = i.saturating_add(1);
                if b == b'\n' {
                    break;
                }
            }
            continue;
        }

        if bytes.get(i..i.saturating_add(2)) == Some(b"/*") {
            // `/**` (not `/**/` or `/***`) is an outer block doc comment -> crate header ends.
            if bytes.get(i.saturating_add(2)) == Some(&b'*')
                && !matches!(bytes.get(i.saturating_add(3)), Some(b'*' | b'/'))
            {
                return Some(i);
            }
            i = skip_nested_block_comment(bytes, i)?;
            continue;
        }

        if bytes.get(i..i.saturating_add(2)) == Some(b"#!") {
            let mut j = i.saturating_add(2);
            while let Some(&b) = bytes.get(j) {
                if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                    j = j.saturating_add(1);
                } else {
                    break;
                }
            }
            if bytes.get(j) == Some(&b'[') {
                i = skip_inner_attr_brackets(bytes, j)?;
                continue;
            }
            return None;
        }

        return Some(i);
    }
}

fn lib_has_readme_doc_attr(src: &str) -> Result<bool, String> {
    if let Some(end) = leading_inner_attr_prefix_end(src)
        && let Some(prefix) = src.get(..end)
        && let Some(rest) = src.get(end..)
        && !rest.contains("#!")
        && let Ok(parsed) = syn::parse_file(prefix)
    {
        return Ok(parsed_has_readme_doc_attr(&parsed));
    }
    let parsed = syn::parse_file(src).map_err(|e| format!("failed parsing lib.rs: {e}"))?;
    Ok(parsed_has_readme_doc_attr(&parsed))
}

fn check_crate_readmes(
    workspace_root: &Path,
    violations: &mut Vec<String>,
) -> Result<usize, String> {
    let crates_dir = workspace_root.join("crates");
    let entries = fs::read_dir(&crates_dir).map_err(|e| format!("failed reading crates/: {e}"))?;
    let mut checked = 0usize;
    for entry in entries {
        let entry = entry.map_err(|e| format!("dir entry error: {e}"))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("metadata error at {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            violations.push(format!("symlink forbidden in crates/: {}", path.display()));
            continue;
        }
        if !meta.is_dir() {
            continue;
        }
        checked = checked.saturating_add(1);
        let name = entry.file_name().to_string_lossy().into_owned();
        if !path.join("README.md").is_file() {
            violations.push(format!("missing crates/{name}/README.md"));
        }
        let lib_rs = path.join("src/lib.rs");
        match fs::read_to_string(&lib_rs) {
            Ok(src) => match lib_has_readme_doc_attr(&src) {
                Ok(true) => {}
                Ok(false) => violations.push(format!(
                    "crates/{name}/src/lib.rs missing active `#![doc = include_str!(\"../README.md\")]`"
                )),
                Err(err) => violations.push(format!("crates/{name}/src/lib.rs: {err}")),
            },
            Err(err) => violations.push(format!(
                "missing or unreadable crates/{name}/src/lib.rs: {err}"
            )),
        }
    }
    Ok(checked)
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

/// Parallel LPT-scheduled variant of [`check_public_docs_hygiene`] that scans every public file
/// concurrently across worker threads while reassembling errors and violations in exact sorted
/// path order. Delegates to [`check_public_docs_hygiene`] when at most one worker is available.
fn check_public_docs_hygiene_parallel(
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

    let workers = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(scan_files.len())
        .min(8);
    if workers <= 1 {
        return check_public_docs_hygiene(workspace_root, violations);
    }

    // Schedule largest files first (LPT) so multi-hundred-KB assets never tail-stall.
    let mut order: Vec<(usize, u64)> = scan_files
        .iter()
        .enumerate()
        .map(|(idx, path)| (idx, fs::metadata(path).map_or(0, |meta| meta.len())))
        .collect();
    order.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let next_job = std::sync::atomic::AtomicUsize::new(0);
    let mut results: Vec<(usize, Result<Vec<String>, String>)> = std::thread::scope(|scope| {
        let run_worker = || {
            let mut local = Vec::new();
            loop {
                let job = next_job.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let Some(&(orig_idx, _)) = order.get(job) else {
                    break;
                };
                let Some(file) = scan_files.get(orig_idx) else {
                    break;
                };
                let rel = file
                    .strip_prefix(workspace_root)
                    .unwrap_or(file)
                    .display()
                    .to_string()
                    .replace('\\', "/");
                let outcome = fs::read(file)
                    .map_err(|e| format!("failed reading {rel}: {e}"))
                    .map(|bytes| public_doc_violations(&rel, &bytes, &HELD_OUT));
                local.push((orig_idx, outcome));
            }
            local
        };
        let spawned = workers.saturating_sub(1);
        let mut handles = Vec::with_capacity(spawned);
        for _ in 0..spawned {
            if let Ok(handle) = std::thread::Builder::new().spawn_scoped(scope, run_worker) {
                handles.push(handle);
            }
        }
        let mut merged = Vec::with_capacity(scan_files.len());
        merged.extend(run_worker());
        for handle in handles {
            if let Ok(part) = handle.join() {
                merged.extend(part);
            }
        }
        merged
    });
    results.sort_unstable_by_key(|(idx, _)| *idx);

    for (_, outcome) in results {
        violations.extend(outcome?);
    }
    Ok(())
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

const HYGIENE_REFERENCE: u8 = 1 << 0;
const HYGIENE_LEGACY_AUDIT: u8 = 1 << 1;
const HYGIENE_PRIVATE_KEY: u8 = 1 << 2;
const HYGIENE_REVIEWS: u8 = 1 << 3;
const HYGIENE_DESIRED_STATE: u8 = 1 << 4;
const HYGIENE_INCLUDE: u8 = 1 << 5;
const HYGIENE_SITE_TRIGGER_MASK: u8 = HYGIENE_REVIEWS | HYGIENE_DESIRED_STATE | HYGIENE_INCLUDE;

/// Single-allocation NUL-byte stripper bit-identical to [`heldout::readable`], avoiding repeated
/// `Vec` doublings on binary assets while borrowing zero-copy when no NUL byte is present.
fn strip_nul_bytes(bytes: &[u8]) -> Cow<'_, [u8]> {
    let Some(first_nul) = bytes.iter().position(|&b| b == 0) else {
        return Cow::Borrowed(bytes);
    };
    let mut out = Vec::with_capacity(bytes.len());
    if let Some(head) = bytes.get(..first_nul) {
        out.extend_from_slice(head);
    }
    let mut pos = first_nul.saturating_add(1);
    while let Some(tail) = bytes.get(pos..) {
        let Some(rel_nul) = tail.iter().position(|&b| b == 0) else {
            out.extend_from_slice(tail);
            break;
        };
        if let Some(chunk) = tail.get(..rel_nul) {
            out.extend_from_slice(chunk);
        }
        pos = pos.saturating_add(rel_nul).saturating_add(1);
    }
    Cow::Owned(out)
}

#[inline]
const fn swar_eq_byte(word: u64, byte: u8) -> u64 {
    let x = word ^ u64::from_le_bytes([byte; 8]);
    x.wrapping_sub(0x0101_0101_0101_0101) & !x & 0x8080_8080_8080_8080
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HygieneScope {
    RootDoc,
    PublishedSite,
}

#[inline]
fn check_hygiene_anchor(haystack: &[u8], pos: usize, b: u8, scope: HygieneScope, mask: &mut u8) {
    let on_site = scope == HygieneScope::PublishedSite;
    match b {
        b'.' if (*mask & HYGIENE_REFERENCE) == 0
            && haystack.get(pos..pos.saturating_add(11)) == Some(b".reference/") =>
        {
            *mask |= HYGIENE_REFERENCE;
        }
        b'-' => {
            if (*mask & HYGIENE_LEGACY_AUDIT) == 0
                && let Some(start) = pos.checked_sub(6)
                && haystack.get(start..pos.saturating_add(6)) == Some(b"legacy-audit")
            {
                *mask |= HYGIENE_LEGACY_AUDIT;
            }
            if on_site
                && (*mask & HYGIENE_DESIRED_STATE) == 0
                && let Some(start) = pos.checked_sub(7)
                && haystack.get(start..pos.saturating_add(6)) == Some(b"desired-state")
            {
                *mask |= HYGIENE_DESIRED_STATE;
            }
        }
        b'_' if (*mask & HYGIENE_PRIVATE_KEY) == 0
            && let Some(start) = pos.checked_sub(7)
            && haystack.get(start..pos.saturating_add(10)) == Some(b"private_key = \"0x") =>
        {
            *mask |= HYGIENE_PRIVATE_KEY;
        }
        b'v' if on_site
            && (*mask & HYGIENE_REVIEWS) == 0
            && let Some(start) = pos.checked_sub(2)
            && haystack.get(start..pos.saturating_add(5)) == Some(b"reviews") =>
        {
            *mask |= HYGIENE_REVIEWS;
        }
        b'[' if on_site
            && (*mask & HYGIENE_INCLUDE) == 0
            && haystack.get(pos..pos.saturating_add(9)) == Some(b"[!include") =>
        {
            *mask |= HYGIENE_INCLUDE;
        }
        _ => {}
    }
}

/// Safe `u64` SWAR single-pass byte scanner for the pure-ASCII hygiene tokens and site triggers.
///
/// Pure-ASCII needles are invariant under `String::from_utf8_lossy`, and [`collapsed_paths`] only
/// collapses path separators / `.` / `seg/..` at delimiter boundaries, so `"docs/reviews/"` and
/// `"examples/desired-state/04"` can appear in the raw or collapsed text only if the raw bytes
/// already contain `b"reviews"` or `b"desired-state"`.
fn scan_hygiene_triggers(haystack: &[u8], scope: HygieneScope) -> u8 {
    let on_site = scope == HygieneScope::PublishedSite;
    let mut mask = 0u8;
    let full_mask = if on_site { 0b0011_1111 } else { 0b0000_0111 };
    let (chunks, remainder) = haystack.as_chunks::<8>();
    let remainder_offset = chunks.len().saturating_mul(8);
    for (chunk_idx, &arr) in chunks.iter().enumerate() {
        let word = u64::from_le_bytes(arr);
        let mut hits =
            swar_eq_byte(word, b'.') | swar_eq_byte(word, b'-') | swar_eq_byte(word, b'_');
        if on_site {
            hits |= swar_eq_byte(word, b'v') | swar_eq_byte(word, b'[');
        }
        if hits != 0 {
            let base = chunk_idx.saturating_mul(8);
            while hits != 0 {
                let lane = usize::try_from(hits.trailing_zeros() >> 3).unwrap_or(0);
                let pos = base.saturating_add(lane);
                if let Some(&b) = haystack.get(pos) {
                    check_hygiene_anchor(haystack, pos, b, scope, &mut mask);
                }
                hits &= hits.wrapping_sub(1);
            }
            if mask == full_mask {
                return mask;
            }
        }
    }
    for (offset, &b) in remainder.iter().enumerate() {
        let pos = remainder_offset.saturating_add(offset);
        check_hygiene_anchor(haystack, pos, b, scope, &mut mask);
    }
    mask
}

/// Every hygiene violation in one public file, read as `check-heldout` reads it (a file holding NUL
/// bytes, such as UTF-16 text or an image, with the NULs removed), so no file is skipped.
fn public_doc_violations(rel: &str, bytes: &[u8], held_out: &[HeldOut]) -> Vec<String> {
    let text = strip_nul_bytes(bytes);
    let scope = if rel.starts_with("apps/docs/") {
        HygieneScope::PublishedSite
    } else {
        HygieneScope::RootDoc
    };
    let triggers = scan_hygiene_triggers(&text, scope);
    let mut found = Vec::new();
    for (idx, forbidden) in FORBIDDEN_EVERYWHERE.iter().enumerate() {
        let bit = 1u8.wrapping_shl(u32::try_from(idx).unwrap_or(0));
        if (triggers & bit) != 0 {
            found.push(format!(
                "public-docs hygiene violation in {rel}: contains forbidden internal token `{forbidden}`"
            ));
        }
    }
    if scope == HygieneScope::PublishedSite && (triggers & HYGIENE_SITE_TRIGGER_MASK) != 0 {
        let content = String::from_utf8_lossy(&text);
        if (triggers & (HYGIENE_REVIEWS | HYGIENE_DESIRED_STATE)) != 0 {
            let paths = collapsed_paths(&content);
            let collapsed_differs = matches!(paths, Cow::Owned(_));
            for (forbidden, what) in FORBIDDEN_ON_SITE {
                if content.contains(forbidden) || (collapsed_differs && paths.contains(forbidden)) {
                    found.push(format!(
                        "public-docs hygiene violation in {rel}: public site must not reference {what}"
                    ));
                }
            }
        }
        if (triggers & HYGIENE_INCLUDE) != 0 {
            for target in escaping_includes(&content) {
                found.push(format!(
                    "public-docs hygiene violation in {rel}: `[!include ~/{target}]` leaves apps/docs/docs \
                     (the build refuses it too)"
                ));
            }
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

/// Returns `true` when `content` contains any sequence that [`collapsed_paths`] may normalize
/// (`\`, `//`, `/./`, or `/../`).
fn needs_path_collapse(content: &str) -> bool {
    let bytes = content.as_bytes();
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        if b == b'\\' {
            return true;
        }
        if b == b'/' {
            match bytes.get(i.saturating_add(1)) {
                Some(b'/') => return true,
                Some(b'.') => match bytes.get(i.saturating_add(2)) {
                    Some(b'/') => return true,
                    Some(b'.') if bytes.get(i.saturating_add(3)) == Some(&b'/') => return true,
                    _ => {}
                },
                _ => {}
            }
        }
        i = i.saturating_add(1);
    }
    false
}

/// True when `c` delimits the start of a path segment before `/../`.
const fn is_path_seg_delim(c: char) -> bool {
    c == '/' || c.is_whitespace() || matches!(c, '"' | '\'' | '`' | '(' | '[')
}

/// `content` with path spellings collapsed (`a/./b`, `a//b`, and `a/x/../b` all normalize to
/// `a/b`), so `examples/desired-state/x/../04-…` and `docs/specs/../reviews/…` still trip
/// `FORBIDDEN_ON_SITE` (`#582` #10).
///
/// Uses a zero-allocation `Cow::Borrowed` fast path when no normalization trigger is present and
/// a linear-time `O(N)` single-pass stack-truncate normalizer otherwise.
fn collapsed_paths(content: &str) -> Cow<'_, str> {
    if !needs_path_collapse(content) {
        return Cow::Borrowed(content);
    }
    let bytes = content.as_bytes();
    let mut out = String::with_capacity(content.len());
    let mut pos = 0usize;
    while pos < bytes.len() {
        let Some(tail) = bytes.get(pos..) else {
            break;
        };
        let Some(rel) = tail.iter().position(|&b| matches!(b, b'/' | b'\\')) else {
            if let Some(chunk) = content.get(pos..) {
                out.push_str(chunk);
            }
            break;
        };
        let sep_pos = pos.saturating_add(rel);
        if rel > 0
            && let Some(chunk) = content.get(pos..sep_pos)
        {
            out.push_str(chunk);
        }
        pos = sep_pos.saturating_add(1);

        if out.ends_with('/') {
            // Collapse `//` -> `/`.
            continue;
        }
        if out.ends_with("/.") {
            // Collapse `/./` -> `/` (leaving the leading `/`).
            let _ = out.pop();
            continue;
        }
        if out.ends_with("/..") {
            let prefix_len = out.len().saturating_sub(3);
            let prefix = out.get(..prefix_len).unwrap_or("");
            let seg_start = prefix
                .char_indices()
                .rfind(|&(_, ch)| is_path_seg_delim(ch))
                .map_or(0, |(idx, ch)| idx.saturating_add(ch.len_utf8()));
            let seg = prefix.get(seg_start..).unwrap_or("");
            if !seg.is_empty() && seg != "." && seg != ".." {
                out.truncate(seg_start);
                // Absorb any immediately following redundant `/` (or `\`) and `./` (or `.\`)
                // that share the collapsed trailing separator.
                while let Some(&next) = bytes.get(pos) {
                    if matches!(next, b'/' | b'\\') {
                        pos = pos.saturating_add(1);
                    } else if next == b'.'
                        && matches!(bytes.get(pos.saturating_add(1)), Some(b'/' | b'\\'))
                    {
                        pos = pos.saturating_add(2);
                    } else {
                        break;
                    }
                }
                continue;
            }
        }
        out.push('/');
    }
    Cow::Owned(out)
}

fn path_stays_within_root(target: &str) -> bool {
    target
        .split(['/', '\\'])
        .try_fold(0usize, |depth, segment| match segment {
            "" | "." => Some(depth),
            ".." => depth.checked_sub(1),
            _ => Some(depth.saturating_add(1)),
        })
        .is_some()
}

/// Every `[!include <target>]` in `content` (whether `~/...`, relative `../../../...`, or
/// absolute `/...`) that escapes `apps/docs/docs`, wherever it stands (`#582` #10).
fn escaping_includes(content: &str) -> Vec<&str> {
    content
        .match_indices("[!include")
        .filter_map(|(start, _)| {
            let rest = content.get(start.saturating_add("[!include".len())..)?;
            // Vocs directives require whitespace between `[!include` and the target path;
            // skipping non-whitespace avoids matching regex literals like `\[!include\s+...`.
            if !rest.starts_with(char::is_whitespace) {
                return None;
            }
            let trimmed = rest.trim_start();
            let end = trimmed
                .find(|c: char| c.is_whitespace() || c == ']')
                .unwrap_or(trimmed.len());
            let raw_target = trimmed.get(..end)?;
            if raw_target.is_empty() {
                return None;
            }
            raw_target.strip_prefix("~/").map_or_else(
                || {
                    if raw_target.starts_with('/')
                        || raw_target.starts_with('\\')
                        || !path_stays_within_root(raw_target)
                    {
                        Some(raw_target)
                    } else {
                        None
                    }
                },
                |target| (!path_stays_within_root(target)).then_some(target),
            )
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

struct DocFileCheckOutcome {
    is_page: bool,
    ask_ai_violation: Option<String>,
    token_refs: usize,
    token_violations: Vec<String>,
    inline_violations: Vec<String>,
}

fn check_one_doc_file(
    workspace_root: &Path,
    pages_dir: &Path,
    palette: &theme::Palette,
    file: &Path,
) -> Result<DocFileCheckOutcome, String> {
    let is_page = file.starts_with(pages_dir)
        && matches!(
            file.extension().and_then(|ext| ext.to_str()),
            Some("md" | "mdx")
        );
    let rel = file
        .strip_prefix(workspace_root)
        .unwrap_or(file)
        .display()
        .to_string();
    let content = fs::read_to_string(file).map_err(|e| {
        if is_page {
            format!("failed reading {}: {e}", file.display())
        } else {
            format!("failed reading {rel}: {e}")
        }
    })?;

    let ask_ai_violation = (is_page && !frontmatter_turns_off_ask_ai(&content)).then(|| {
        format!("{rel}: frontmatter must set `showAskAi: false` (Vocs has no global Ask AI switch)")
    });

    let mut token_refs = 0_usize;
    let mut token_violations = Vec::new();
    for name in theme::gl_token_refs(&content) {
        token_refs = token_refs.saturating_add(1);
        if !palette.contains(name) {
            token_violations.push(format!(
                "{rel}: var(--gl-{name}) is not a Glacier Ledger token in {}",
                theme::TOKENS_SOURCE
            ));
        }
    }

    let inline_violations = if is_page {
        inline_literal_violations(&rel, &content)
    } else {
        Vec::new()
    };

    Ok(DocFileCheckOutcome {
        is_page,
        ask_ai_violation,
        token_refs,
        token_violations,
        inline_violations,
    })
}

/// Overlaps Glacier palette loading with walking `apps/docs/` once for Steps 8–10.
fn collect_doc_check_inputs(
    workspace_root: &Path,
) -> Result<(theme::Palette, Vec<PathBuf>), String> {
    let (palette_res, paths_res) = std::thread::scope(|scope| {
        let palette_handle = std::thread::Builder::new()
            .spawn_scoped(scope, || theme::load_palette(workspace_root))
            .ok();
        let paths_res = (|| -> Result<Vec<PathBuf>, String> {
            let mut paths = Vec::new();
            collect_public_doc_files(&workspace_root.join("apps/docs"), Path::new(""), &mut paths)?;
            paths.retain(|file| {
                matches!(
                    file.extension().and_then(|ext| ext.to_str()),
                    Some("md" | "mdx" | "ts" | "tsx" | "html" | "txt" | "css")
                )
            });
            paths.sort();
            Ok(paths)
        })();
        let palette_res = palette_handle.map_or_else(
            || theme::load_palette(workspace_root),
            |handle| match handle.join() {
                Ok(res) => res,
                Err(payload) => std::panic::resume_unwind(payload),
            },
        );
        (palette_res, paths_res)
    });
    Ok((palette_res?, paths_res?))
}

/// Combined single-walk parallel execution of Steps 8 (`check_ask_ai_off`), 9
/// (`check_glacier_token_refs`), and 10 (`check_inline_literals`).
///
/// Walks `apps/docs/` once and reads each `.md`/`.mdx`/`.ts`/`.tsx`/`.html`/`.txt`/`.css` file
/// once across worker threads (instead of three serial walks & reads over all docs pages), then
/// appends violations in exact Step 8 -> Step 9 -> Step 10 sorted path order.
fn check_pages_and_token_refs(
    workspace_root: &Path,
    violations: &mut Vec<String>,
) -> Result<(usize, usize), String> {
    let pages_dir = workspace_root.join("apps/docs/docs/pages");
    let pages_meta = fs::symlink_metadata(&pages_dir)
        .map_err(|e| format!("metadata {}: {e}", pages_dir.display()))?;
    if pages_meta.file_type().is_symlink() {
        return Err(format!(
            "symlink forbidden in docs tree: {}",
            pages_dir.display()
        ));
    }

    let root_css_exists = workspace_root.join(ROOT_CSS).is_file();
    let (palette, files) = collect_doc_check_inputs(workspace_root)?;

    let workers = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(files.len())
        .min(4);

    let mut outcomes: Vec<(usize, Result<DocFileCheckOutcome, String>)> = if workers <= 1 {
        files
            .iter()
            .enumerate()
            .map(|(idx, file)| {
                (
                    idx,
                    check_one_doc_file(workspace_root, &pages_dir, &palette, file),
                )
            })
            .collect()
    } else {
        let next_idx = std::sync::atomic::AtomicUsize::new(0);
        let files_ref = files.as_slice();
        let run_worker = || {
            let mut local = Vec::new();
            loop {
                let idx = next_idx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let Some(file) = files_ref.get(idx) else {
                    break;
                };
                local.push((
                    idx,
                    check_one_doc_file(workspace_root, &pages_dir, &palette, file),
                ));
            }
            local
        };
        std::thread::scope(|scope| {
            let spawned = workers.saturating_sub(1);
            let mut handles = Vec::with_capacity(spawned);
            for _ in 0..spawned {
                if let Ok(handle) = std::thread::Builder::new().spawn_scoped(scope, run_worker) {
                    handles.push(handle);
                }
            }
            let mut merged = Vec::with_capacity(files_ref.len());
            merged.extend(run_worker());
            for handle in handles {
                match handle.join() {
                    Ok(part) => merged.extend(part),
                    Err(payload) => std::panic::resume_unwind(payload),
                }
            }
            merged
        })
    };
    outcomes.sort_unstable_by_key(|(idx, _)| *idx);

    let mut parsed = Vec::with_capacity(outcomes.len());
    for (_, res) in outcomes {
        parsed.push(res?);
    }

    if !root_css_exists {
        return Err(format!(
            "missing {ROOT_CSS}: Vocs silently renders without a theme when it is absent"
        ));
    }

    let mut ask_ai_pages = 0_usize;
    let mut token_refs = 0_usize;
    for item in &mut parsed {
        if item.is_page {
            ask_ai_pages = ask_ai_pages.saturating_add(1);
            if let Some(v) = item.ask_ai_violation.take() {
                violations.push(v);
            }
        }
    }
    for item in &mut parsed {
        token_refs = token_refs.saturating_add(item.token_refs);
        violations.extend(std::mem::take(&mut item.token_violations));
    }
    for item in parsed {
        violations.extend(item.inline_violations);
    }
    Ok((ask_ai_pages, token_refs))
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

fn check_docs_theme(workspace_root: &Path, violations: &mut Vec<String>) -> Result<(), String> {
    let root_css = fs::read_to_string(workspace_root.join(ROOT_CSS))
        .map_err(|e| format!("failed reading {ROOT_CSS}: {e}"))?;
    let root_css = theme::strip_comments(&root_css).map_err(|e| format!("{ROOT_CSS}: {e}"))?;
    let vocs_config = fs::read_to_string(workspace_root.join(VOCS_CONFIG))
        .map_err(|e| format!("failed reading {VOCS_CONFIG}: {e}"))?;
    let vocs_config_no_comments = openapi::strip_ts_comments(&vocs_config);
    violations.extend(docs_theme_violations(&root_css, &vocs_config_no_comments));
    violations.extend(shiki_config_violations(&vocs_config_no_comments));
    violations.extend(
        openapi::vocs_config_violations(&vocs_config)
            .into_iter()
            .map(|v| format!("{VOCS_CONFIG}: {v}")),
    );
    Ok(())
}

/// Finds the matching closing `}` for an object body starting immediately after `{`.
fn slice_brace_body(body: &str) -> Option<&str> {
    let mut depth = 0_usize;
    for (at, &b) in body.as_bytes().iter().enumerate() {
        match b {
            b'{' => depth = depth.saturating_add(1),
            b'}' if depth == 0 => return body.get(..at),
            b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    None
}

/// Finds the body of `colorReplacements: { … }` anchored on its rare uppercase `'R'` byte
/// (offset 5) via `str::find('R')` (`core::slice::memchr`), avoiding format allocations and
/// redundant rescans across large `vocs.config.ts` files.
fn object_body_color_replacements(text: &str) -> Option<&str> {
    const NEEDLE: &[u8] = b"colorReplacements";
    let bytes = text.as_bytes();
    let mut pos = 0_usize;
    while let Some(rel) = text.get(pos..).and_then(|tail| tail.find('R')) {
        let r_pos = pos.saturating_add(rel);
        pos = r_pos.saturating_add(1);
        let Some(start) = r_pos.checked_sub(5) else {
            continue;
        };
        let end = start.saturating_add(NEEDLE.len());
        if bytes.get(start..end) != Some(NEEDLE) {
            continue;
        }
        if let Some(body) = text
            .get(end..)?
            .trim_start()
            .strip_prefix(':')
            .and_then(|s| s.trim_start().strip_prefix('{'))
            && let Some(found) = slice_brace_body(body)
        {
            return Some(found);
        }
    }
    None
}

/// Zero-alloc equivalent of `object_body(text, &format!("'{key}'"))`.
fn object_body_single_quoted<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let mut offset = 0_usize;
    while let Some(rel) = text.get(offset..)?.find(key) {
        let start = offset.saturating_add(rel);
        let after_key = start.saturating_add(key.len());
        offset = start.saturating_add(1);
        if start > 0
            && text.as_bytes().get(start.saturating_sub(1)) == Some(&b'\'')
            && text.as_bytes().get(after_key) == Some(&b'\'')
            && let Some(body) = text
                .get(after_key.saturating_add(1)..)?
                .trim_start()
                .strip_prefix(':')?
                .trim_start()
                .strip_prefix('{')
            && let Some(found) = slice_brace_body(body)
        {
            return Some(found);
        }
    }
    None
}

/// Zero-alloc equivalent of `theme_body.contains(&format!("'{from}': '{to}'"))`.
fn contains_quoted_shiki_pair(theme_body: &str, from: &str, to: &str) -> bool {
    let bytes = theme_body.as_bytes();
    let mut offset = 0_usize;
    while let Some(tail) = theme_body.get(offset..) {
        let Some(rel) = tail.find(from) else {
            return false;
        };
        let start = offset.saturating_add(rel);
        let after_from = start.saturating_add(from.len());
        if start > 0
            && bytes.get(start.saturating_sub(1)) == Some(&b'\'')
            && let Some(rest) = theme_body.get(after_from..)
            && let Some(rest) = rest.strip_prefix("': '")
            && let Some(rest) = rest.strip_prefix(to)
            && rest.starts_with('\'')
        {
            return true;
        }
        offset = start.saturating_add(1);
    }
    false
}

/// Every Shiki colour replacement that the built-site contract expects (and proves on the pages)
/// but `vocs.config.ts` no longer configures under its theme in `colorReplacements`.
/// Zero heap allocations when clean.
fn shiki_config_violations(vocs_config: &str) -> Vec<String> {
    let replacements = object_body_color_replacements(vocs_config);
    let mut cached_theme: Option<(&str, Option<&str>)> = None;
    let mut violations = Vec::new();
    for r in &contract::SHIKI_REPLACEMENTS {
        let theme_body = match cached_theme {
            Some((name, body)) if name == r.theme => body,
            _ => {
                let body = replacements.and_then(|all| object_body_single_quoted(all, r.theme));
                cached_theme = Some((r.theme, body));
                body
            }
        };
        if !theme_body.is_some_and(|theme| contains_quoted_shiki_pair(theme, r.from, r.to)) {
            violations.push(format!(
                "{VOCS_CONFIG}: `codeHighlight.colorReplacements` must map '{}' to '{}' under '{}', as SHIKI_REPLACEMENTS in xtask/src/docs/contract.rs expects",
                r.from, r.to, r.theme
            ));
        }
    }
    violations
}

const fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

const fn is_ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '-' || c == '_'
}

fn starts_with_ignore_ascii_case(text: &str, prefix: &str) -> bool {
    text.as_bytes()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
}

fn ends_with_ignore_ascii_case(text: &str, suffix: &str) -> bool {
    text.len()
        .checked_sub(suffix.len())
        .and_then(|start| text.as_bytes().get(start..))
        .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix.as_bytes()))
}

/// Visits every declaration in `css` as `(property, value)` without allocating a `Vec`, using an
/// 8-byte SWAR string-aware tokenizer so `:` / `;` / `{` / `}` inside quoted CSS strings never
/// truncate the value or skip subsequent tokens (`#582` #10).
fn for_each_declaration<'a>(css: &'a str, mut visit: impl FnMut(&'a str, &'a str)) {
    let bytes = css.as_bytes();
    let mut stmt_start = 0_usize;
    let mut colon_idx: Option<usize> = None;
    let mut quote: u8 = 0;
    let mut escaped = false;

    let mut handle = |idx: usize, b: u8, quote: &mut u8| {
        if *quote != 0 {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == *quote {
                *quote = 0;
            }
            return;
        }
        match b {
            b'"' | b'\'' => *quote = b,
            b':' if colon_idx.is_none() => colon_idx = Some(idx),
            b'{' => {
                stmt_start = idx.saturating_add(1);
                colon_idx = None;
            }
            b';' | b'}' => {
                if let Some(c_idx) = colon_idx {
                    let property = css.get(stmt_start..c_idx).unwrap_or("").trim();
                    let value = css.get(c_idx.saturating_add(1)..idx).unwrap_or("");
                    if !property.is_empty() {
                        visit(property, value);
                    }
                }
                stmt_start = idx.saturating_add(1);
                colon_idx = None;
            }
            _ => {}
        }
    };

    let (chunks, rem) = bytes.as_chunks::<8>();
    for (chunk_idx, &arr) in chunks.iter().enumerate() {
        let w = u64::from_le_bytes(arr);
        let q_hits = swar_eq_byte(w, b'"') | swar_eq_byte(w, b'\'');
        let mut hits = if quote == 0 {
            q_hits
                | swar_eq_byte(w, b':')
                | swar_eq_byte(w, b'{')
                | swar_eq_byte(w, b';')
                | swar_eq_byte(w, b'}')
        } else {
            swar_eq_byte(w, quote) | swar_eq_byte(w, b'\\')
        };
        if hits != 0 {
            let base = chunk_idx.saturating_mul(8);
            if quote != 0 || q_hits != 0 {
                for (offset, &b) in arr.iter().enumerate() {
                    handle(base.saturating_add(offset), b, &mut quote);
                }
            } else {
                while hits != 0 {
                    let lane = usize::try_from(hits.trailing_zeros() >> 3).unwrap_or(0);
                    let idx = base.saturating_add(lane);
                    if let Some(&b) = bytes.get(idx) {
                        handle(idx, b, &mut quote);
                    }
                    hits &= hits.wrapping_sub(1);
                }
            }
        }
    }
    let rem_base = chunks.len().saturating_mul(8);
    for (offset, &b) in rem.iter().enumerate() {
        handle(rem_base.saturating_add(offset), b, &mut quote);
    }
    if let Some(c_idx) = colon_idx {
        let property = css.get(stmt_start..c_idx).unwrap_or("").trim();
        let value = css.get(c_idx.saturating_add(1)..).unwrap_or("");
        if !property.is_empty() {
            visit(property, value);
        }
    }
}

/// True for a property whose value may hold a colour (custom properties included), zero-alloc.
#[inline]
fn takes_colour(property: &str) -> bool {
    let bytes = property.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    if first == b'-' {
        return bytes.get(1) == Some(&b'-');
    }
    let first_lo = first | 0x20;
    let last_lo = bytes.last().copied().unwrap_or(0) | 0x20;
    if !matches!(first_lo, b'b' | b'c' | b'f' | b'o' | b's' | b't')
        && !matches!(last_lo, b'r' | b'w' | b'e')
    {
        return false;
    }
    match first_lo {
        b'b' if starts_with_ignore_ascii_case(property, "background")
            || starts_with_ignore_ascii_case(property, "border")
            || property.eq_ignore_ascii_case("backdrop-filter") =>
        {
            return true;
        }
        b'c' if property.eq_ignore_ascii_case("color")
            || starts_with_ignore_ascii_case(property, "column-rule") =>
        {
            return true;
        }
        b'f' if property.eq_ignore_ascii_case("fill")
            || property.eq_ignore_ascii_case("filter") =>
        {
            return true;
        }
        b'o' if starts_with_ignore_ascii_case(property, "outline") => return true,
        b's' if property.eq_ignore_ascii_case("stroke") => return true,
        b't' if starts_with_ignore_ascii_case(property, "text-decoration")
            || starts_with_ignore_ascii_case(property, "text-emphasis") =>
        {
            return true;
        }
        _ => {}
    }
    match last_lo {
        b'r' => ends_with_ignore_ascii_case(property, "-color"),
        b'w' => ends_with_ignore_ascii_case(property, "-shadow"),
        b'e' => ends_with_ignore_ascii_case(property, "text-stroke"),
        _ => false,
    }
}

/// `value` without its quoted strings (respecting `\"` / `\'` / `\\` escapes), which hold text,
/// not colours (`#582` #10). Borrows directly with zero allocation when no quote is present.
fn without_strings(value: &str) -> Cow<'_, str> {
    if !value.as_bytes().iter().any(|&b| b == b'"' || b == b'\'') {
        return Cow::Borrowed(value);
    }
    let mut out = String::with_capacity(value.len());
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for ch in value.chars() {
        match quote {
            Some(open) => {
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == open {
                    quote = None;
                }
            }
            None if matches!(ch, '"' | '\'') => quote = Some(ch),
            None => out.push(ch),
        }
    }
    Cow::Owned(out)
}

const COLOUR_TABLE_SIZE: usize = 512;
const COLOUR_TABLE_MASK: usize = COLOUR_TABLE_SIZE - 1;

const fn const_u8_to_usize(b: u8) -> usize {
    let (mut out, mut bit, mut val) = (0_usize, 1_u8, 1_usize);
    while bit != 0 {
        if (b & bit) != 0 {
            out |= val;
        }
        bit = bit.wrapping_shl(1);
        val = val.wrapping_shl(1);
    }
    out
}

const fn const_colour_hash(bytes: &[u8]) -> usize {
    let mut h = 2_166_136_261_usize;
    let mut slice = bytes;
    while let Some((&b, rest)) = slice.split_first() {
        h = (h ^ const_u8_to_usize(b | 0x20)).wrapping_mul(16_777_619);
        slice = rest;
    }
    h
}

const fn build_colour_tables() -> ([u32; 26], [u32; 26], [&'static str; COLOUR_TABLE_SIZE]) {
    let (mut first_masks, mut last_masks) = ([0_u32; 26], [0_u32; 26]);
    let mut table = [""; COLOUR_TABLE_SIZE];
    let lists: [&[&'static str]; 2] = [&NAMED_COLOURS, &SYSTEM_COLOURS];
    let mut lslice = lists.as_slice();
    while let Some((&list, lrest)) = lslice.split_first() {
        let mut slice = list;
        while let Some((&kw, rest)) = slice.split_first() {
            let b = kw.as_bytes();
            let len = b.len();
            assert!(len >= 3 && len <= 20, "CSS colour length out of 3..=20");
            let mut bs = b;
            while let Some((&ch, brest)) = bs.split_first() {
                assert!(ch.is_ascii_lowercase(), "CSS colour must be ASCII lower");
                bs = brest;
            }
            if let (Some(&first), Some(&last)) = (b.first(), b.last()) {
                let (mut bit, mut k) = (1_u32, 0_usize);
                while k < len {
                    bit = bit.wrapping_shl(1);
                    k = k.saturating_add(1);
                }
                let (_, ft) = first_masks.split_at_mut(const_u8_to_usize(first.wrapping_sub(b'a')));
                if let Some((slot, _)) = ft.split_first_mut() {
                    *slot |= bit;
                }
                let (_, lt) = last_masks.split_at_mut(const_u8_to_usize(last.wrapping_sub(b'a')));
                if let Some((slot, _)) = lt.split_first_mut() {
                    *slot |= bit;
                }
            }
            let mut slot = const_colour_hash(b) & COLOUR_TABLE_MASK;
            loop {
                let (_, tail) = table.split_at_mut(slot);
                if let Some((entry, _)) = tail.split_first_mut()
                    && entry.is_empty()
                {
                    *entry = kw;
                    break;
                }
                slot = slot.wrapping_add(1) & COLOUR_TABLE_MASK;
            }
            slice = rest;
        }
        lslice = lrest;
    }
    (first_masks, last_masks, table)
}

const COLOUR_TABLES: ([u32; 26], [u32; 26], [&str; COLOUR_TABLE_SIZE]) = build_colour_tables();

/// O(1) zero-alloc lookup against [`NAMED_COLOURS`] and [`SYSTEM_COLOURS`] using compile-time
/// first/last-letter length bitmasks and a 512-slot open-addressed ASCII case-insensitive table.
#[inline]
fn is_css_colour_keyword(word: &str) -> bool {
    let bytes = word.as_bytes();
    let len = bytes.len();
    if !(3..=20).contains(&len) {
        return false;
    }
    let (Some(&first), Some(&last)) = (bytes.first(), bytes.last()) else {
        return false;
    };
    let (f_lo, l_lo) = (first | 0x20, last | 0x20);
    if !f_lo.is_ascii_lowercase() || !l_lo.is_ascii_lowercase() {
        return false;
    }
    let bit = 1_u32.wrapping_shl(u32::try_from(len).unwrap_or(0));
    if COLOUR_TABLES
        .0
        .get(usize::from(f_lo.wrapping_sub(b'a')))
        .is_none_or(|&m| (m & bit) == 0)
        || COLOUR_TABLES
            .1
            .get(usize::from(l_lo.wrapping_sub(b'a')))
            .is_none_or(|&m| (m & bit) == 0)
    {
        return false;
    }
    let mut h = 2_166_136_261_usize;
    for &b in bytes {
        let low = b | 0x20;
        if !low.is_ascii_lowercase() {
            return false;
        }
        h = (h ^ usize::from(low)).wrapping_mul(16_777_619);
    }
    let mut slot = h & COLOUR_TABLE_MASK;
    while let Some(&entry) = COLOUR_TABLES.2.get(slot) {
        if entry.is_empty() {
            return false;
        }
        if entry.len() == len && entry.as_bytes().eq_ignore_ascii_case(bytes) {
            return true;
        }
        slot = slot.wrapping_add(1) & COLOUR_TABLE_MASK;
    }
    false
}

/// Bitmask index in [`COLOUR_FUNCTIONS`] matching the identifier immediately preceding `(` at
/// byte offset `paren_idx` in `bytes` without scanning backward for non-matching endings.
#[inline]
fn colour_function_index_before_paren(bytes: &[u8], paren_idx: usize) -> Option<usize> {
    let last = *bytes.get(paren_idx.checked_sub(1)?)? | 0x20;
    let candidates: &[(&[u8], usize)] = match last {
        b'b' => &[(b"rgb", 0), (b"hwb", 4), (b"lab", 5), (b"oklab", 7)],
        b'a' => &[(b"rgba", 1), (b"hsla", 3)],
        b'l' => &[(b"hsl", 2)],
        b'h' => &[(b"lch", 6), (b"oklch", 8)],
        b'r' => &[(b"color", 9)],
        _ => return None,
    };
    candidates.iter().find_map(|&(needle, idx)| {
        let start = paren_idx.checked_sub(needle.len())?;
        let bounded = start == 0
            || bytes
                .get(start.saturating_sub(1))
                .is_none_or(|&prev| !is_ident_byte(prev));
        (bounded
            && bytes
                .get(start..paren_idx)
                .is_some_and(|s| s.eq_ignore_ascii_case(needle)))
        .then_some(idx)
    })
}

/// Single-byte classification LUT for CSS value scanning:
/// `0` = separator, `1` = ASCII letter, `2` = non-alpha ident (`0-9`, `-`, `_`), `3` = quote, `4` = `#`.
const VALUE_BYTE_CLASS: [u8; 256] = {
    let mut t = [0_u8; 256];
    let mut slice = t.as_mut_slice();
    let mut b = 0_u8;
    while let Some((slot, rest)) = slice.split_first_mut() {
        *slot = if b.is_ascii_alphabetic() {
            1
        } else if b.is_ascii_digit() || b == b'-' || b == b'_' {
            2
        } else if b == b'"' || b == b'\'' {
            3
        } else if b == b'#' {
            4
        } else {
            0
        };
        b = b.wrapping_add(1);
        slice = rest;
    }
    t
};

/// Single-pass zero-alloc scanner for a colour-bearing declaration value: skips quoted strings
/// inline, detects `#...` hex colours only when `#` occurs outside quotes, and checks pure-alpha
/// identifiers against [`is_css_colour_keyword`].
fn scan_colour_declaration_value(value: &str, keywords: &mut BTreeSet<String>) {
    let bytes = value.as_bytes();
    let mut i = 0_usize;
    let mut has_hash = false;
    while let Some(&b) = bytes.get(i) {
        let cls = VALUE_BYTE_CLASS.get(usize::from(b)).copied().unwrap_or(0);
        match cls {
            1 | 2 => {
                let start = i;
                let mut all_alpha = cls == 1;
                i = i.saturating_add(1);
                while let Some(&nb) = bytes.get(i) {
                    match VALUE_BYTE_CLASS.get(usize::from(nb)).copied().unwrap_or(0) {
                        1 => i = i.saturating_add(1),
                        2 => {
                            all_alpha = false;
                            i = i.saturating_add(1);
                        }
                        3 => {
                            // Quote glued directly onto an identifier: defer to stripped single pass.
                            let stripped = without_strings(value);
                            scan_colour_declaration_value(&stripped, keywords);
                            return;
                        }
                        _ => break,
                    }
                }
                if all_alpha
                    && let Some(word) = value.get(start..i)
                    && is_css_colour_keyword(word)
                {
                    keywords.insert(word.to_owned());
                }
            }
            3 => {
                let open = b;
                i = i.saturating_add(1);
                let mut escaped = false;
                while let Some(&qb) = bytes.get(i) {
                    i = i.saturating_add(1);
                    if escaped {
                        escaped = false;
                    } else if qb == b'\\' {
                        escaped = true;
                    } else if qb == open {
                        break;
                    }
                }
            }
            4 => {
                has_hash = true;
                i = i.saturating_add(1);
            }
            _ => i = i.saturating_add(1),
        }
    }
    if has_hash {
        let stripped = without_strings(value);
        keywords.extend(theme::hex_colours(&stripped).into_iter().map(String::from));
    }
}

/// Colour functions anywhere, in any case, and hex colours and named or system colours (whole
/// identifiers) in the value of a property that takes a colour, so selectors such as `mark`,
/// properties such as `background`, ids and `transition-property: background` pass.
#[cfg(test)]
fn colour_words(css: &str) -> Vec<String> {
    let scan = scan_root_css_tokens(css);
    colour_words_with_mask(css, scan.colour_func_mask)
}

fn colour_words_with_mask(css: &str, func_mask: u16) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    if func_mask != 0 {
        for (idx, func) in COLOUR_FUNCTIONS.iter().enumerate() {
            if (func_mask & (1u16.wrapping_shl(u32::try_from(idx).unwrap_or(0)))) != 0 {
                found.push(format!("{func}…)"));
            }
        }
    }
    let mut keywords: BTreeSet<String> = BTreeSet::new();
    for_each_declaration(css, |property, value| {
        if takes_colour(property) {
            scan_colour_declaration_value(value, &mut keywords);
        }
    });
    found.extend(keywords);
    found
}

#[cfg(test)]
mod pipeline_parity_tests {
    use super::{
        NAMED_COLOURS, SYSTEM_COLOURS, check_public_docs_hygiene,
        check_public_docs_hygiene_parallel, colour_words, is_css_colour_keyword,
        lib_has_readme_doc_attr, parsed_has_readme_doc_attr,
    };
    use crate::scratch::Scratch;

    fn reference_lib_has_readme_doc_attr(src: &str) -> Result<bool, String> {
        let parsed = syn::parse_file(src).map_err(|e| format!("failed parsing lib.rs: {e}"))?;
        Ok(parsed_has_readme_doc_attr(&parsed))
    }

    #[test]
    fn leading_header_readme_check_matches_full_syn_parse_across_edge_cases() {
        let cases = [
            // Inner line & block doc comments and nested block comments before include_str!
            "//! Crate line doc\n/*! Inner block /* nested */ doc */\n#![doc = include_str!(\"../README.md\")]\npub fn ok() {}\n",
            // UTF-8 BOM + regular comments + multiple inner attrs with strings containing `]`
            "\u{feff}// lead\n/* regular /* nested */ */\n#![forbid(unsafe_code)]\n#![expect(clippy::all, reason = \"contains ] and \\\"quote\\\"\")]\n#![doc = include_str!(\"../README.md\")]\nmod a;\n",
            // Raw string and char literal containing `]` / `"` inside preceding `#![...]`
            "#![cfg_attr(all(), doc = r#\"has ] inside\"#)]\n#![doc = include_str!(\"../README.md\")]\npub struct S;\n",
            "#![allow(dead_code)] // ] in line comment\n#![expect(\n    // comment with ] inside\n    unused_imports,\n)]\n#![doc = include_str!(\"../README.md\")]\n",
            // Block comment inside inner attr
            "#![/* ] */ doc = include_str!(\"../README.md\")]\n",
            // Char literal `']'` inside macro-like inner attr
            "#![custom_attr(']')]\n#![doc = include_str!(\"../README.md\")]\n",
            // Commented-out attribute must return Ok(false)
            "//! docs\n// #![doc = include_str!(\"../README.md\")]\n/* #![doc = include_str!(\"../README.md\")] */\npub fn nope() {}\n",
            // Outer attribute (not inner) must return Ok(false)
            "#[doc = include_str!(\"../README.md\")]\npub mod m {}\n",
            // Outer doc comments (`///` and `/**`) followed by item (no readme attr)
            "/// outer doc\npub fn a() {}\n",
            "/** outer block doc */\npub fn b() {}\n",
            // Inner attribute illegally placed AFTER outer doc comment -> Err like full syn
            "/// outer doc\n#![doc = include_str!(\"../README.md\")]\npub fn bad() {}\n",
            // Inner attribute illegally placed AFTER item -> Err like full syn
            "pub fn before() {}\n#![doc = include_str!(\"../README.md\")]\n",
            // Missing README attr in clean crate
            "#![forbid(unsafe_code)]\npub mod core;\n",
            // Shebang at start of file
            "#!/usr/bin/env rust-script\n#![doc = include_str!(\"../README.md\")]\nfn main() {}\n",
            // Unclosed block comment -> Err like full syn
            "/* unclosed comment\n#![doc = include_str!(\"../README.md\")]\n",
            // Syntax error inside header attr -> Err like full syn
            "#![doc = include_str!(]\n",
        ];

        for src in cases {
            let got = lib_has_readme_doc_attr(src);
            let expected = reference_lib_has_readme_doc_attr(src);
            assert_eq!(
                got.is_ok(),
                expected.is_ok(),
                "Ok/Err mismatch on {src:?}: got={got:?} expected={expected:?}"
            );
            if let (Ok(g), Ok(e)) = (got, expected) {
                assert_eq!(g, e, "bool mismatch on {src:?}");
            }
        }
    }

    #[test]
    fn parallel_hygiene_preserves_exact_deterministic_violation_order() {
        let scratch = Scratch::new("docs-check-hygiene-par");
        scratch.write("README.md", b"root ok\n");
        scratch.write("AGENTS.md", b"agents ok\n");
        // Different sizes (large file sorted late alphabetically) to exercise LPT reordering
        let mut big = vec![b'a'; 128 * 1024];
        big.extend_from_slice(b"\ndocs/reviews/z.md\n");
        scratch.write("apps/docs/docs/pages/z-big.mdx", &big);
        scratch.write(
            "apps/docs/docs/pages/a-small.mdx",
            b"bad .reference/ and legacy-audit\n",
        );
        scratch.write(
            "apps/docs/docs/pages/m-mid.mdx",
            b"examples/desired-state/04 leak\n",
        );
        scratch.write("apps/docs/docs/pages/b-clean.mdx", b"clean page\n");

        let mut serial_violations = Vec::new();
        check_public_docs_hygiene(scratch.root(), &mut serial_violations).expect("serial scan ok");
        let mut parallel_violations = Vec::new();
        check_public_docs_hygiene_parallel(scratch.root(), &mut parallel_violations)
            .expect("parallel scan ok");

        assert_eq!(parallel_violations, serial_violations);
        assert_eq!(parallel_violations.len(), 4);
    }

    #[test]
    fn colour_keyword_binary_search_matches_full_tables_and_colour_words() {
        assert!(NAMED_COLOURS.windows(2).all(|w| w.first() < w.get(1)));
        assert!(
            SYSTEM_COLOURS
                .get(..19)
                .is_some_and(|s| s.windows(2).all(|w| w.first() < w.get(1)))
        );
        assert!(
            SYSTEM_COLOURS
                .get(19..)
                .is_some_and(|s| s.windows(2).all(|w| w.first() < w.get(1)))
        );

        for &kw in NAMED_COLOURS.iter().chain(SYSTEM_COLOURS.iter()) {
            assert!(is_css_colour_keyword(kw), "missing lowercase {kw}");
            assert!(
                is_css_colour_keyword(&kw.to_ascii_uppercase()),
                "missing uppercase {kw}"
            );
        }
        for non in [
            "",
            "a",
            "re",
            "transparent",
            "currentColor",
            "lightgoldenrodyellowx",
            "r\u{00e9}d",
        ] {
            assert!(!is_css_colour_keyword(non), "false positive on {non}");
        }

        let css = "a { color: LightGoldenRodYellow; background: WindowText; border-color: transparent; outline-color: #abc; }";
        assert_eq!(
            colour_words(css),
            vec!["#abc", "LightGoldenRodYellow", "WindowText"]
        );
    }
}

/// Visits the prelude of every style rule in `css` (the text before a `{`, back to the previous
/// `;`, `{` or `}`), nested rules included and at-rules (`@media …`) skipped, using 8-byte SWAR.
fn for_each_rule_prelude<'a>(css: &'a str, mut visit: impl FnMut(&'a str)) {
    let bytes = css.as_bytes();
    let mut start = 0_usize;
    let (chunks, rem) = bytes.as_chunks::<8>();
    for (chunk_idx, &arr) in chunks.iter().enumerate() {
        let w = u64::from_le_bytes(arr);
        let mut hits = swar_eq_byte(w, b';') | swar_eq_byte(w, b'}') | swar_eq_byte(w, b'{');
        if hits != 0 {
            let base = chunk_idx.saturating_mul(8);
            while hits != 0 {
                let lane = usize::try_from(hits.trailing_zeros() >> 3).unwrap_or(0);
                let idx = base.saturating_add(lane);
                match bytes.get(idx) {
                    Some(b';' | b'}') => start = idx.saturating_add(1),
                    Some(b'{') => {
                        if let Some(raw) = css.get(start..idx) {
                            let prelude = raw.trim();
                            if !prelude.starts_with('@') {
                                visit(prelude);
                            }
                        }
                        start = idx.saturating_add(1);
                    }
                    _ => {}
                }
                hits &= hits.wrapping_sub(1);
            }
        }
    }
    let rem_base = chunks.len().saturating_mul(8);
    for (offset, &b) in rem.iter().enumerate() {
        let idx = rem_base.saturating_add(offset);
        match b {
            b';' | b'}' => start = idx.saturating_add(1),
            b'{' => {
                if let Some(raw) = css.get(start..idx) {
                    let prelude = raw.trim();
                    if !prelude.starts_with('@') {
                        visit(prelude);
                    }
                }
                start = idx.saturating_add(1);
            }
            _ => {}
        }
    }
}

/// `selector` without attribute selectors and quoted strings, whose values may hold `.` or `#`.
/// Single-pass and zero-alloc when no quote or `[` is present.
fn without_attribute_values(selector: &str) -> Cow<'_, str> {
    if !selector
        .as_bytes()
        .iter()
        .any(|&b| matches!(b, b'"' | b'\'' | b'['))
    {
        return Cow::Borrowed(selector);
    }
    let mut out = String::with_capacity(selector.len());
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut depth = 0_usize;
    for ch in selector.chars() {
        if let Some(open) = quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == open {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            '[' => depth = depth.saturating_add(1),
            ']' => depth = depth.saturating_sub(1),
            _ if depth == 0 => out.push(ch),
            _ => {}
        }
    }
    Cow::Owned(out)
}

/// Why the theme names no class but `.hpm-*` and no id.
const SELECTOR_ALLOWLIST_WHY: &str = "the theme selects Vocs through `data-v-*` hooks and elements, and our own markup through `.hpm-*` classes";
/// Why `.dark` in particular never matches.
const DARK_CLASS_WHY: &str = "Vocs never sets `.dark`; use light-dark() tokens";

fn record_selector_violation(prefix: u8, name: &str, found: &mut BTreeSet<(String, &'static str)>) {
    if prefix == b'#' {
        found.insert((format!("id selector `#{name}`"), SELECTOR_ALLOWLIST_WHY));
    } else if name.eq_ignore_ascii_case("dark") {
        found.insert((String::from("`.dark`"), DARK_CLASS_WHY));
    } else if !name.starts_with("hpm-") {
        found.insert((format!("class selector `.{name}`"), SELECTOR_ALLOWLIST_WHY));
    }
}

fn selector_name_end(rest: &str) -> usize {
    let mut esc = false;
    rest.find(|c: char| {
        let stop = !(esc || is_ident_char(c) || c == '\\');
        esc = !esc && c == '\\';
        stop
    })
    .unwrap_or(rest.len())
}

/// Records disallowed class selectors (anything other than `.hpm-*`) and id selectors in one
/// style-rule `prelude` into `found`, zero-alloc when clean by skipping `[...]` and quoted strings
/// inline (falling back to [`without_attribute_values`] only when a `[` or quote directly abuts a
/// class/id name).
fn collect_selector_violations(prelude: &str, found: &mut BTreeSet<(String, &'static str)>) {
    let bytes = prelude.as_bytes();
    if !bytes.contains(&b'.') && !bytes.contains(&b'#') {
        return;
    }
    let (mut quote, mut escaped, mut depth, mut idx) = (0_u8, false, 0_usize, 0_usize);
    while let Some(&b) = bytes.get(idx) {
        if quote != 0 {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == quote {
                quote = 0;
            }
            idx = idx.saturating_add(1);
            continue;
        }
        match b {
            b'"' | b'\'' => quote = b,
            b'[' => depth = depth.saturating_add(1),
            b']' => depth = depth.saturating_sub(1),
            b'.' | b'#' if depth == 0 => {
                let next_idx = idx.saturating_add(1);
                let Some(&next) = bytes.get(next_idx) else {
                    break;
                };
                if matches!(next, b'"' | b'\'' | b'[') {
                    collect_selector_violations_bare(&without_attribute_values(prelude), found);
                    return;
                }
                if next.is_ascii_alphabetic() || matches!(next, b'_' | b'-' | b'\\') {
                    let rest = prelude.get(next_idx..).unwrap_or("");
                    let end = selector_name_end(rest);
                    if matches!(rest.as_bytes().get(end), Some(b'"' | b'\'' | b'[')) {
                        collect_selector_violations_bare(&without_attribute_values(prelude), found);
                        return;
                    }
                    record_selector_violation(b, rest.get(..end).unwrap_or(""), found);
                    idx = next_idx.saturating_add(end);
                    continue;
                }
            }
            _ => {}
        }
        idx = idx.saturating_add(1);
    }
}

fn collect_selector_violations_bare(bare: &str, found: &mut BTreeSet<(String, &'static str)>) {
    let bytes = bare.as_bytes();
    let mut idx = 0_usize;
    while let Some(&b) = bytes.get(idx) {
        let next_idx = idx.saturating_add(1);
        if (b == b'.' || b == b'#')
            && bytes
                .get(next_idx)
                .is_some_and(|&n| n.is_ascii_alphabetic() || matches!(n, b'_' | b'-' | b'\\'))
        {
            let rest = bare.get(next_idx..).unwrap_or("");
            let end = selector_name_end(rest);
            record_selector_violation(b, rest.get(..end).unwrap_or(""), found);
        }
        idx = next_idx;
    }
}

/// The text of the parenthesised argument that starts right after `open_at` (a `(`) in `text`.
fn paren_argument(text: &str, open_at: usize) -> Option<&str> {
    let body = text.get(open_at.saturating_add(1)..)?;
    let mut depth = 0_usize;
    for (idx, ch) in body.char_indices() {
        match ch {
            '(' => depth = depth.saturating_add(1),
            ')' if depth == 0 => return body.get(..idx),
            ')' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    None
}

/// Zero-alloc visitor equivalent to `contract::split_selector_list(list)`.
fn for_each_selector_in_list<'a>(list: &'a str, mut visit: impl FnMut(&'a str)) {
    let bytes = list.as_bytes();
    let mut depth = 0_usize;
    let mut start = 0_usize;
    for (idx, &b) in bytes.iter().enumerate() {
        match b {
            b'(' | b'[' => depth = depth.saturating_add(1),
            b')' | b']' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                let part = list.get(start..idx).unwrap_or("").trim();
                if !part.is_empty() {
                    visit(part);
                }
                start = idx.saturating_add(1);
            }
            _ => {}
        }
    }
    let tail = list.get(start..).unwrap_or("").trim();
    if !tail.is_empty() {
        visit(tail);
    }
}

/// Zero-alloc visitor over every compound in one complex selector, matching
/// `contract::compounds(selector)`.
fn for_each_compound_in_selector<'a>(selector: &'a str, mut visit: impl FnMut(&'a str)) {
    let bytes = selector.as_bytes();
    let mut depth = 0_usize;
    let mut start = 0_usize;
    let mut idx = 0_usize;
    while let Some(&b) = bytes.get(idx) {
        let (step, separates) = if b < 0x80 {
            (
                1_usize,
                depth == 0
                    && matches!(
                        b,
                        b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c | b'>' | b'+' | b'~'
                    ),
            )
        } else if let Some(ch) = selector.get(idx..).and_then(|s| s.chars().next()) {
            (ch.len_utf8(), depth == 0 && ch.is_whitespace())
        } else {
            (1_usize, false)
        };
        match b {
            b'(' | b'[' => depth = depth.saturating_add(1),
            b')' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
        if separates {
            let text = selector.get(start..idx).unwrap_or("");
            if !text.is_empty() {
                visit(text);
            }
            start = idx.saturating_add(step);
        }
        idx = idx.saturating_add(step);
    }
    let text = selector.get(start..).unwrap_or("");
    if !text.is_empty() {
        visit(text);
    }
}

/// Returns the final (subject) compound of `selector` with zero allocations.
fn last_compound_in_selector(selector: &str) -> Option<&str> {
    let mut last = None;
    for_each_compound_in_selector(selector, |compound| last = Some(compound));
    last
}

/// Small stack-backed attribute list avoiding heap allocation for up to 24 attributes per
/// nested compound selector.
struct SmallAttrBuf<'a> {
    stack: [&'a str; 24],
    len: usize,
    overflow: Vec<&'a str>,
}

impl<'a> SmallAttrBuf<'a> {
    const fn new() -> Self {
        Self {
            stack: [""; 24],
            len: 0,
            overflow: Vec::new(),
        }
    }

    const fn len(&self) -> usize {
        self.len
    }

    fn push(&mut self, name: &'a str) {
        if let Some(slot) = self.stack.get_mut(self.len) {
            *slot = name;
        } else {
            self.overflow.push(name);
        }
        self.len = self.len.saturating_add(1);
    }

    fn get(&self, idx: usize) -> Option<&'a str> {
        if idx < self.stack.len() {
            (idx < self.len)
                .then(|| self.stack.get(idx).copied())
                .flatten()
        } else {
            self.overflow
                .get(idx.saturating_sub(self.stack.len()))
                .copied()
        }
    }

    fn contains_ci(&self, range: Range<usize>, target: &str) -> bool {
        let end = range.end.min(self.len);
        let mut idx = range.start;
        while idx < end {
            if self
                .get(idx)
                .is_some_and(|prev| prev.eq_ignore_ascii_case(target))
            {
                return true;
            }
            idx = idx.saturating_add(1);
        }
        false
    }
}

/// Zero-alloc recursive attribute repetition collector matching the exact semantics of
/// `compound_attributes`: checks duplicates within `compound`'s own `[...]` selectors and
/// between `own` and any subject inside `:is()` / `:not()` / `:where()` / `:matches()`
/// alternatives, allocating only when a repeated-attribute violation is actually found.
fn collect_nested_repeated_attributes<'a>(
    compound: &'a str,
    buf: &mut SmallAttrBuf<'a>,
    found: &mut BTreeSet<String>,
) {
    let own_start = buf.len();
    let bytes = compound.as_bytes();
    let mut idx = 0_usize;
    let mut nested_parens: [usize; 8] = [0; 8];
    let mut nested_count = 0_usize;
    let mut nested_overflow: Vec<usize> = Vec::new();

    while let Some(&b) = bytes.get(idx) {
        match b {
            b'[' => {
                let rest = compound.get(idx.saturating_add(1)..).unwrap_or("");
                let name_end = rest.find(|c: char| !is_ident_char(c)).unwrap_or(rest.len());
                let name = rest.get(..name_end).unwrap_or("");
                if buf.contains_ci(own_start..buf.len(), name) {
                    found.insert(format!(
                        "repeated attribute selector `[{}]`",
                        name.to_ascii_lowercase()
                    ));
                }
                buf.push(name);
                idx = idx.saturating_add(
                    rest.find(']')
                        .map_or(rest.len(), |close| close.saturating_add(2)),
                );
            }
            b'(' => {
                let pseudo = compound
                    .get(..idx)
                    .and_then(|before| before.rsplit(':').next())
                    .unwrap_or("");
                let argument = paren_argument(compound, idx).unwrap_or("");
                if SAME_ELEMENT_PSEUDOS
                    .iter()
                    .any(|p| pseudo.eq_ignore_ascii_case(p))
                {
                    if let Some(slot) = nested_parens.get_mut(nested_count) {
                        *slot = idx;
                        nested_count = nested_count.saturating_add(1);
                    } else {
                        nested_overflow.push(idx);
                    }
                }
                idx = idx.saturating_add(argument.len()).saturating_add(1);
            }
            _ => idx = idx.saturating_add(1),
        }
    }

    let own_end = buf.len();
    for &open_at in nested_parens
        .get(..nested_count)
        .unwrap_or(&[])
        .iter()
        .chain(nested_overflow.iter())
    {
        let argument = paren_argument(compound, open_at).unwrap_or("");
        for_each_selector_in_list(argument, |alternative| {
            if let Some(subject) = last_compound_in_selector(alternative) {
                collect_nested_repeated_attributes(subject, buf, found);
            }
        });
    }
    let nested_end = buf.len();
    let mut k = own_end;
    while k < nested_end {
        if let Some(name) = buf.get(k)
            && buf.contains_ci(own_start..own_end, name)
        {
            found.insert(format!(
                "repeated attribute selector `[{}]`",
                name.to_ascii_lowercase()
            ));
        }
        k = k.saturating_add(1);
    }
}

/// True when `bytes` contains at least two occurrences of `needle`.
#[inline]
fn has_two_bytes(bytes: &[u8], needle: u8) -> bool {
    bytes
        .iter()
        .position(|&b| b == needle)
        .is_some_and(|first| {
            bytes
                .get(first.saturating_add(1)..)
                .is_some_and(|rest| rest.contains(&needle))
        })
}

/// Zero-alloc fast check for repeated attributes in a flat compound selector (no `(` pseudo).
fn collect_flat_repeated_attributes(compound: &str, found: &mut BTreeSet<String>) {
    let bytes = compound.as_bytes();
    let mut seen_stack = [""; 8];
    let mut seen_count = 0usize;
    let mut seen_overflow: Vec<&str> = Vec::new();
    let mut pos = 0usize;

    while let Some(rel) = bytes
        .get(pos..)
        .and_then(|tail| tail.iter().position(|&b| b == b'['))
    {
        let open = pos.saturating_add(rel);
        let rest = compound.get(open.saturating_add(1)..).unwrap_or("");
        let name_end = rest.find(|c: char| !is_ident_char(c)).unwrap_or(rest.len());
        let name = rest.get(..name_end).unwrap_or("");
        let is_dup = seen_stack
            .get(..seen_count)
            .is_some_and(|s| s.iter().any(|prev| prev.eq_ignore_ascii_case(name)))
            || seen_overflow
                .iter()
                .any(|prev| prev.eq_ignore_ascii_case(name));
        if is_dup {
            found.insert(format!(
                "repeated attribute selector `[{}]`",
                name.to_ascii_lowercase()
            ));
        } else if let Some(slot) = seen_stack.get_mut(seen_count) {
            *slot = name;
            seen_count = seen_count.saturating_add(1);
        } else {
            seen_overflow.push(name);
        }
        pos = open.saturating_add(
            rest.find(']')
                .map_or(rest.len(), |close| close.saturating_add(2)),
        );
    }
}

/// Counts non-overlapping case-insensitive occurrences of `:root` with zero allocations.
fn count_root_pseudos(compound: &str) -> usize {
    let bytes = compound.as_bytes();
    let mut count = 0usize;
    let mut i = 0usize;
    while let Some(rel) = bytes
        .get(i..)
        .and_then(|tail| tail.iter().position(|&b| b == b':'))
    {
        let at = i.saturating_add(rel);
        if bytes
            .get(at..at.saturating_add(5))
            .is_some_and(|slice| slice.eq_ignore_ascii_case(b":root"))
        {
            count = count.saturating_add(1);
            i = at.saturating_add(5);
        } else {
            i = at.saturating_add(1);
        }
    }
    count
}

/// True when any quoted string in `prelude` contains a selector delimiter that could affect
/// selector splitting unless stripped.
fn prelude_quotes_contain_selector_syntax(prelude: &str) -> bool {
    let bytes = prelude.as_bytes();
    let mut i = 0_usize;
    while let Some(&b) = bytes.get(i) {
        if b == b'"' || b == b'\'' {
            let open = b;
            i = i.saturating_add(1);
            let mut escaped = false;
            while let Some(&qb) = bytes.get(i) {
                i = i.saturating_add(1);
                if escaped {
                    escaped = false;
                } else if qb == b'\\' {
                    escaped = true;
                } else if qb == open {
                    break;
                } else if matches!(
                    qb,
                    b'[' | b']'
                        | b'('
                        | b')'
                        | b':'
                        | b','
                        | b'>'
                        | b'+'
                        | b'~'
                        | b' '
                        | b'\t'
                        | b'\n'
                        | b'\r'
                ) {
                    return true;
                }
            }
        } else {
            i = i.saturating_add(1);
        }
    }
    false
}

/// Records specificity tricks in one style-rule `prelude` into `found`, zero-alloc when clean.
fn collect_specificity_tricks(prelude: &str, found: &mut BTreeSet<String>) {
    let raw_bytes = prelude.as_bytes();
    if !raw_bytes.contains(&b'[') && !raw_bytes.contains(&b':') {
        return;
    }
    let stripped = if (raw_bytes.contains(&b'"') || raw_bytes.contains(&b'\''))
        && prelude_quotes_contain_selector_syntax(prelude)
    {
        without_strings(prelude)
    } else {
        Cow::Borrowed(prelude)
    };
    let pbytes = stripped.as_bytes();
    let has_repeated_bracket_candidate = has_two_bytes(pbytes, b'[');
    let has_root_candidate = pbytes.contains(&b':') && count_root_pseudos(&stripped) > 0;
    if !has_repeated_bracket_candidate && !has_root_candidate {
        return;
    }
    for_each_selector_in_list(&stripped, |selector| {
        for_each_compound_in_selector(selector, |compound| {
            let cbytes = compound.as_bytes();
            if has_repeated_bracket_candidate && has_two_bytes(cbytes, b'[') {
                if cbytes.contains(&b'(') {
                    let mut buf = SmallAttrBuf::new();
                    collect_nested_repeated_attributes(compound, &mut buf, found);
                } else {
                    collect_flat_repeated_attributes(compound, found);
                }
            }
            if has_root_candidate && cbytes.contains(&b':') {
                let roots = count_root_pseudos(compound);
                if roots > 1
                    || (roots == 1 && compound.starts_with(|c: char| c.is_ascii_alphabetic()))
                {
                    found.insert(format!("`:root` repeated or qualified in `{compound}`"));
                }
            }
        });
    });
}

const CSS_FLAG_IMPORTANT: u8 = 1 << 0;
const CSS_FLAG_LAYER: u8 = 1 << 1;
const CSS_FLAG_GRADIENT: u8 = 1 << 2;

/// Single-pass zero-alloc scan of `root_css` collecting `!important`, banned tokens, `@import`
/// statements, and colour-function calls without allocating a lowercased copy of `_root.css`.
struct CssTokenScan<'a> {
    flags: u8,
    selector_hack_mask: u8,
    colour_func_mask: u16,
    first_import: Option<&'a str>,
    extra_imports: Vec<&'a str>,
}

#[inline]
fn handle_root_css_anchor<'a>(
    root_css: &'a str,
    bytes: &[u8],
    idx: usize,
    b: u8,
    scan: &mut CssTokenScan<'a>,
) {
    match b {
        b'!' if (scan.flags & CSS_FLAG_IMPORTANT) == 0 => {
            if let Some(rest) = root_css.get(idx.saturating_add(1)..)
                && starts_with_ignore_ascii_case(rest.trim_start(), "important")
            {
                scan.flags |= CSS_FLAG_IMPORTANT;
            }
        }
        b'@' => {
            if let Some(rest) = root_css.get(idx..) {
                if (scan.flags & CSS_FLAG_LAYER) == 0
                    && starts_with_ignore_ascii_case(rest, "@layer")
                {
                    scan.flags |= CSS_FLAG_LAYER;
                } else if starts_with_ignore_ascii_case(rest, "@import") {
                    let stmt = rest
                        .get(
                            ..rest
                                .find(';')
                                .map_or(rest.len(), |end| end.saturating_add(1)),
                        )
                        .unwrap_or(rest);
                    if scan.first_import.is_none() {
                        scan.first_import = Some(stmt);
                    } else {
                        scan.extra_imports.push(stmt);
                    }
                }
            }
        }
        b'[' => {
            if bytes
                .get(idx..idx.saturating_add(6))
                .is_some_and(|s| s.eq_ignore_ascii_case(b"[class"))
            {
                scan.selector_hack_mask |= 1 << 0;
            } else if bytes
                .get(idx..idx.saturating_add(6))
                .is_some_and(|s| s.eq_ignore_ascii_case(b"[style"))
            {
                scan.selector_hack_mask |= 1 << 1;
            }
        }
        b'(' => {
            if (scan.flags & CSS_FLAG_GRADIENT) == 0
                && let Some(start) = idx.checked_sub(9)
                && bytes
                    .get(start..idx)
                    .is_some_and(|s| s.eq_ignore_ascii_case(b"-gradient"))
            {
                scan.flags |= CSS_FLAG_GRADIENT;
            }
            if (scan.selector_hack_mask & (1 << 2)) == 0
                && let Some(start) = idx.checked_sub(6)
                && bytes
                    .get(start..idx)
                    .is_some_and(|s| s.eq_ignore_ascii_case(b":where"))
            {
                scan.selector_hack_mask |= 1 << 2;
            }
            if let Some(bit_idx) = colour_function_index_before_paren(bytes, idx) {
                scan.colour_func_mask |= 1u16.wrapping_shl(u32::try_from(bit_idx).unwrap_or(0));
            }
        }
        _ => {}
    }
}

/// Single-pass 8-byte SWAR scan of `root_css` anchored on only the 4 rare delimiter bytes
/// `{!, @, [, (}` (`-gradient(` and `:where(` are checked backward at `(`, skipping thousands of
/// `--gl-*` hyphens and declaration colons).
fn scan_root_css_tokens(root_css: &str) -> CssTokenScan<'_> {
    let bytes = root_css.as_bytes();
    let mut scan = CssTokenScan {
        flags: 0,
        selector_hack_mask: 0,
        colour_func_mask: 0,
        first_import: None,
        extra_imports: Vec::new(),
    };
    let (chunks, rem) = bytes.as_chunks::<8>();
    for (chunk_idx, &arr) in chunks.iter().enumerate() {
        let w = u64::from_le_bytes(arr);
        let mut hits = swar_eq_byte(w, b'!')
            | swar_eq_byte(w, b'@')
            | swar_eq_byte(w, b'[')
            | swar_eq_byte(w, b'(');
        if hits != 0 {
            let base = chunk_idx.saturating_mul(8);
            while hits != 0 {
                let lane = usize::try_from(hits.trailing_zeros() >> 3).unwrap_or(0);
                let idx = base.saturating_add(lane);
                if let Some(&b) = bytes.get(idx) {
                    handle_root_css_anchor(root_css, bytes, idx, b, &mut scan);
                }
                hits &= hits.wrapping_sub(1);
            }
        }
    }
    let rem_base = chunks.len().saturating_mul(8);
    for (offset, &b) in rem.iter().enumerate() {
        let idx = rem_base.saturating_add(offset);
        handle_root_css_anchor(root_css, bytes, idx, b, &mut scan);
    }
    scan
}

/// Lints the comment-stripped `_root.css` and `vocs.config.ts` so the theme stays native. CSS
/// keywords, functions and at-rules are matched in any case.
fn docs_theme_violations(root_css: &str, vocs_config: &str) -> Vec<String> {
    let mut found: Vec<(&str, String, &str)> = Vec::new();
    let scan = scan_root_css_tokens(root_css);
    if (scan.flags & CSS_FLAG_IMPORTANT) != 0 {
        found.push((
            ROOT_CSS,
            String::from("`!important`"),
            "Vocs rules are layered, so a plain rule already wins",
        ));
    }
    if (scan.flags & CSS_FLAG_LAYER) != 0 {
        found.push((
            ROOT_CSS,
            String::from("`@layer`"),
            "the theme must stay unlayered to beat Vocs' layers",
        ));
    }
    if (scan.flags & CSS_FLAG_GRADIENT) != 0 {
        found.push((
            ROOT_CSS,
            String::from("`-gradient(`"),
            "the docs use no gradients",
        ));
    }
    for (idx, &(needle, why)) in SELECTOR_HACKS.iter().enumerate() {
        if (scan.selector_hack_mask & (1u8.wrapping_shl(u32::try_from(idx).unwrap_or(0)))) != 0 {
            found.push((ROOT_CSS, format!("`{needle}`"), why));
        }
    }

    let mut sel_violations = BTreeSet::new();
    let mut spec_violations = BTreeSet::new();
    for_each_rule_prelude(root_css, |prelude| {
        collect_selector_violations(prelude, &mut sel_violations);
        collect_specificity_tricks(prelude, &mut spec_violations);
    });
    for (what, why) in sel_violations {
        found.push((ROOT_CSS, what, why));
    }
    for what in spec_violations {
        found.push((ROOT_CSS, what, SPECIFICITY_WHY));
    }
    if scan.first_import != Some(PALETTE_IMPORT) || !scan.extra_imports.is_empty() {
        let mut all_imports = Vec::with_capacity(
            usize::from(scan.first_import.is_some()).saturating_add(scan.extra_imports.len()),
        );
        if let Some(first) = scan.first_import {
            all_imports.push(first);
        }
        all_imports.extend(scan.extra_imports);
        found.push((
            ROOT_CSS,
            format!("`@import` statements {all_imports:?}"),
            "the only import is the generated Glacier Ledger palette",
        ));
    }
    for literal in colour_words_with_mask(root_css, scan.colour_func_mask) {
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
    let hashes = trimmed
        .as_bytes()
        .iter()
        .take_while(|&&b| b == b'#')
        .count();
    (1..=6).contains(&hashes) && trimmed.as_bytes().get(hashes).is_none_or(|&b| b == b' ')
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
                let separator = trimmed
                    .as_bytes()
                    .iter()
                    .all(|&b| matches!(b, b'|' | b':' | b'-' | b' '));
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
/// list packed into one literal. Zero heap allocations when no violations are present.
fn inline_literal_violations(rel: &str, source: &str) -> Vec<String> {
    let mut violations = Vec::new();
    let mut state = MdxScan::Start;
    for (idx, line) in source.lines().enumerate() {
        let bytes = line.as_bytes();
        // Fast path for plain ASCII body lines that cannot transition state or classify as
        // heading/table/import/comment: skip straight to backtick check.
        if state == MdxScan::Body
            && let Some(&first) = bytes.first()
            && first < 0x80
            && !matches!(
                first,
                b' ' | b'\t' | b'\r' | 0x0b | 0x0c | b'`' | b'#' | b'|' | b'i' | b'{'
            )
        {
            if bytes.contains(&b'`') {
                check_prose_violations(rel, idx.saturating_add(1), line, &mut violations);
            }
            continue;
        }
        let (kind, next) = classify_line(line, state);
        state = next;
        if kind == LineKind::Skip || !bytes.contains(&b'`') {
            continue;
        }
        let line_no = idx.saturating_add(1);
        match kind {
            LineKind::Table => check_table_row_violations(rel, line_no, line, &mut violations),
            LineKind::Heading => check_heading_violations(rel, line_no, line, &mut violations),
            LineKind::Prose => check_prose_violations(rel, line_no, line, &mut violations),
            LineKind::Skip => {}
        }
    }
    violations
}

fn push_literal_too_long(
    rel: &str,
    line_no: usize,
    span: &str,
    max: usize,
    violations: &mut Vec<String>,
) {
    let chars = literal_chars(span);
    if chars > max {
        violations.push(format!(
            "{rel}:{line_no}: inline literal `{span}` is {chars} characters; literals never wrap, \
             so keep this one ≤ {max} (prose {MAX_PROSE_LITERAL_CHARS}, \
             {NESTING_PENALTY_CHARS} less per list or quote level; tables \
             {MAX_TABLE_LITERAL_CHARS}), or use a code block"
        ));
    }
}

fn check_table_row_violations(rel: &str, line_no: usize, line: &str, violations: &mut Vec<String>) {
    let mut raw_idx = 0_usize;
    for_each_unescaped_pipe(line, |cell| {
        // The piece before the leading `|` is not a cell; cell 0 is the key column.
        if raw_idx > 0 {
            let cell_idx = raw_idx.saturating_sub(1);
            if cell.as_bytes().contains(&b'`') {
                if cell_idx == 0 && key_mixes_text_and_one_literal(cell) {
                    violations.push(format!(
                        "{rel}:{line_no}: key cell `{}` mixes text with one literal; the docs theme reads \
                         a lone literal in a key cell (`td > code:only-child`) as a literal key and turns \
                         the table into phone records, so make the key exactly one literal or plain text",
                        cell.trim()
                    ));
                }
                for_each_code_span(cell, |_, span| {
                    push_literal_too_long(rel, line_no, span, MAX_TABLE_LITERAL_CHARS, violations);
                    if cell_idx > 0 && lists_values(span) {
                        violations.push(format!(
                            "{rel}:{line_no}: inline literal `{span}` lists several values; \
                             use one code span per value"
                        ));
                    }
                });
            }
        }
        raw_idx = raw_idx.saturating_add(1);
    });
}

/// True when a literal reads as a list of values (`a, b`), not as one value that contains a
/// comma, such as a call `f(a, b)`, a JSON example or a quoted string.
fn lists_values(span: &str) -> bool {
    span.contains(", ") && !span.contains(['(', '{', '[', '"', '\''])
}

/// Zero-alloc equivalent of `format!("{before}{after}").split_whitespace().any(|w| w.starts_with('_') || w.ends_with('_'))`.
fn outside_has_underscore_emphasis(before: &str, after: &str) -> bool {
    let joined = !before.is_empty()
        && !after.is_empty()
        && !before.ends_with(char::is_whitespace)
        && !after.starts_with(char::is_whitespace);
    if !joined {
        return before
            .split_whitespace()
            .chain(after.split_whitespace())
            .any(|w| w.starts_with('_') || w.ends_with('_'));
    }
    let (before_prefix, before_last) = before
        .rsplit_once(char::is_whitespace)
        .unwrap_or(("", before));
    let (after_first, after_suffix) = after.split_once(char::is_whitespace).unwrap_or((after, ""));
    before_prefix
        .split_whitespace()
        .chain(after_suffix.split_whitespace())
        .any(|w| w.starts_with('_') || w.ends_with('_'))
        || before_last.starts_with('_')
        || after_first.ends_with('_')
}

/// True when a table cell holds one inline literal next to plain text and no other inline
/// element, which CSS cannot tell from a cell holding only that literal: `:only-child` ignores
/// text nodes.
fn key_mixes_text_and_one_literal(cell: &str) -> bool {
    let cell = cell.trim();
    let mut span_count = 0_usize;
    let mut only_range: Range<usize> = 0..0;
    for_each_code_span(cell, |range, _| {
        span_count = span_count.saturating_add(1);
        if span_count == 1 {
            only_range = range;
        }
    });
    if span_count != 1 {
        return false;
    }
    let before = cell.get(..only_range.start).unwrap_or("");
    let after = cell.get(only_range.end..).unwrap_or("");
    if before.trim().is_empty() && after.trim().is_empty() {
        return false;
    }
    // A link, component or emphasis is a sibling element, so the literal is not an only child.
    // Underscore emphasis needs a word boundary, so `snake_case` text does not count.
    if before.contains(['[', '<', '*']) || after.contains(['[', '<', '*']) {
        return false;
    }
    !outside_has_underscore_emphasis(before, after)
}

fn check_heading_violations(rel: &str, line_no: usize, line: &str, violations: &mut Vec<String>) {
    for_each_code_span(line, |_, span| {
        violations.push(format!(
            "{rel}:{line_no}: heading holds inline literal `{span}`; headings stay plain text \
             (a literal never wraps, and heading type leaves too few characters per phone line)"
        ));
    });
}

fn check_prose_violations(rel: &str, line_no: usize, line: &str, violations: &mut Vec<String>) {
    let max = MAX_PROSE_LITERAL_CHARS
        .saturating_sub(nesting_level(line).saturating_mul(NESTING_PENALTY_CHARS));
    for_each_code_span(line, |_, span| {
        push_literal_too_long(rel, line_no, span, max, violations);
    });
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
    let digits = body
        .as_bytes()
        .iter()
        .take_while(|&&b| b.is_ascii_digit())
        .count();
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

/// Rendered length of a literal: `\|` inside a table code span renders as `|`, zero-alloc.
fn literal_chars(span: &str) -> usize {
    let bytes = span.as_bytes();
    if !bytes.contains(&b'\\') {
        return if span.is_ascii() {
            span.len()
        } else {
            span.chars().count()
        };
    }
    let mut esc_pipes = 0_usize;
    let mut i = 0_usize;
    while i.saturating_add(1) < bytes.len() {
        if bytes.get(i) == Some(&b'\\') && bytes.get(i.saturating_add(1)) == Some(&b'|') {
            esc_pipes = esc_pipes.saturating_add(1);
            i = i.saturating_add(2);
        } else {
            i = i.saturating_add(1);
        }
    }
    let total_chars = if span.is_ascii() {
        span.len()
    } else {
        span.chars().count()
    };
    total_chars.saturating_sub(esc_pipes)
}

/// Visits every cell of a table row split on unescaped `|`, zero-alloc.
fn for_each_unescaped_pipe<'a>(line: &'a str, mut visit: impl FnMut(&'a str)) {
    let bytes = line.as_bytes();
    let mut start = 0_usize;
    let mut escaped = false;
    for (idx, &b) in bytes.iter().enumerate() {
        match b {
            b'\\' => escaped = !escaped,
            b'|' if !escaped => {
                visit(line.get(start..idx).unwrap_or(""));
                start = idx.saturating_add(1);
            }
            _ => escaped = false,
        }
        if b == b'|' {
            escaped = false;
        }
    }
    visit(line.get(start..).unwrap_or(""));
}

/// Splits a table row on every `|` that is not escaped as `\|`.
#[cfg(test)]
fn split_unescaped_pipes(line: &str) -> Vec<&str> {
    let mut cells = Vec::new();
    for_each_unescaped_pipe(line, |cell| cells.push(cell));
    cells
}

/// Length of the backtick run that starts at byte `at`.
fn backtick_run_bytes(bytes: &[u8], at: usize) -> usize {
    bytes
        .get(at..)
        .unwrap_or(&[])
        .iter()
        .take_while(|&&b| b == b'`')
        .count()
}

/// Every inline code span on `line`: a run of n backticks up to the next run of exactly n, with
/// one padding space stripped from each side as `CommonMark` does.
#[cfg(test)]
fn inline_code_spans(line: &str) -> Vec<&str> {
    let mut out = Vec::new();
    for_each_code_span(line, |_, content| out.push(content));
    out
}

/// Visits every inline code span on `line` as `(whole_span_range, stripped_content)` with zero
/// heap allocations.
fn for_each_code_span<'a>(line: &'a str, mut visit: impl FnMut(Range<usize>, &'a str)) {
    let bytes = line.as_bytes();
    let mut pos = 0_usize;
    while let Some(found) = bytes
        .get(pos..)
        .and_then(|rest| rest.iter().position(|&b| b == b'`'))
    {
        let open = pos.saturating_add(found);
        let run = backtick_run_bytes(bytes, open);
        let content_start = open.saturating_add(run);
        let mut search = content_start;
        let mut close = None;
        while let Some(next) = bytes
            .get(search..)
            .and_then(|rest| rest.iter().position(|&b| b == b'`'))
        {
            let at = search.saturating_add(next);
            let len = backtick_run_bytes(bytes, at);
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
        let stripped = if padded {
            content
                .get(1..content.len().saturating_sub(1))
                .unwrap_or(content)
        } else {
            content
        };
        visit(open..end, stripped);
        pos = end;
    }
}

fn collect_files_by_ext(dir: &Path, exts: &[&str], out: &mut Vec<PathBuf>) -> Result<(), String> {
    let dir_meta =
        fs::symlink_metadata(dir).map_err(|e| format!("metadata {}: {e}", dir.display()))?;
    if dir_meta.file_type().is_symlink() {
        return Err(format!("symlink forbidden in docs tree: {}", dir.display()));
    }
    let entries = fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("dir entry error: {e}"))?;
        let path = entry.path();
        let meta =
            fs::symlink_metadata(&path).map_err(|e| format!("metadata {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "symlink forbidden in docs tree: {}",
                path.display()
            ));
        }
        if meta.is_dir() {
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
    let dir_meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("metadata {}: {e}", dir.display())),
    };
    if dir_meta.file_type().is_symlink() {
        return Err(format!("symlink forbidden in app tree: {}", dir.display()));
    }
    if !dir_meta.is_dir() {
        return Ok(());
    }
    let entries = fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("dir entry error: {e}"))?;
        let path = entry.path();
        let meta =
            fs::symlink_metadata(&path).map_err(|e| format!("metadata {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!("symlink forbidden in app tree: {}", path.display()));
        }
        if meta.is_dir() {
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
            "a { color: var(--gl-ink) ! important; }",
            "a { color: var(--gl-ink) !IMPORTANT; }",
            "@LAYER docs { a { color: var(--gl-ink); } }",
            "a { background: LINEAR-GRADIENT(var(--gl-ink), transparent); }",
            "a { color: RGB(0 0 0); }",
            "a { color: OKLCH(0.5 0.1 260); }",
            "a { box-shadow: 0 0 2px Navy; }",
            "a { --x: #1542ba; }",
            ".vocs\\:px-4 { padding: 0; }",
            "#vocs-content a { color: var(--gl-ink); }",
            "a:not(#x) { color: var(--gl-ink); }",
            ".heading-anchor { color: var(--gl-ink); }",
            ".hpm-hero .twoslash-popup-code { color: var(--gl-ink); }",
            "[class*='vocs'] { padding: 0; }",
            ":where(a) { color: var(--gl-ink); }",
            ":root:root { --vocs-text-color-primary: var(--gl-ink); }",
            "a[data-v][data-v] { color: var(--gl-ink); }",
            "code[data-v]:is([data-v]) { color: var(--gl-ink); }",
            "code[data-v]:not(:not([data-v])) { color: var(--gl-ink); }",
            "html:root { --vocs-text-color-primary: var(--gl-ink); }",
            ":root:is(:root) { --vocs-text-color-primary: var(--gl-ink); }",
            "[style*='dark'] h2[data-v] { color: var(--gl-ink); }",
            "a[DATA-V][data-v] { color: var(--gl-ink); }",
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
             @media (min-width: 40rem) {{ a[data-v-active][target='_blank'] {{ color: currentColor; }} }}\n\
             .hpm-btn {{ transition-property: background, color; will-change: background; }}\n\
             .hpm-note::before {{ content: 'mark red'; padding: 0.5rem 1.25em; }}\n\
             a[href$='.md'], a[data-x=\"#add\"] {{ & .hpm-x {{ line-height: 1.5; }} }}\n\
             article[data-v-content] :not(pre) > code[data-v]:not(div[data-v-content] *) {{ white-space: nowrap; }}\n\
             table[data-v]:has(td[data-v] > code):not(:has(th:nth-child(4))) {{ display: block; }}\n\
             :is(th, td):first-child, a:is([data-x], [data-x][data-y]) {{ padding: 0; }}\n"
        );
        assert_eq!(
            docs_theme_violations(&plain, ""),
            Vec::<String>::new(),
            "colour words in selectors, non-colour properties, strings and media queries pass, \
             and so do our own classes, attribute values, an attribute on another element \
             (an ancestor in `:not()`, a descendant in `:has()`) and alternatives that share one"
        );
        let shiki = format!("{NATIVE_CSS}.shiki .line {{ color: var(--gl-ink); }}\n");
        assert_eq!(
            docs_theme_violations(&shiki, "").len(),
            2,
            "each Vocs class is reported"
        );
        let id = docs_theme_violations(&format!("{NATIVE_CSS}#add {{ padding: 0; }}\n"), "");
        assert!(
            id.len() == 1 && id.first().is_some_and(|v| v.contains("id selector `#add`")),
            "an id is an id, not a hex colour: {id:?}"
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
        let moved = "themes: { light: 'github-light', dark: 'github-dark-dimmed' },\n\
            colorReplacements: {\n\
            'github-light': { '#d73a49': '#b31d28', '#6a737d': 'var(--gl-ink-3)', '#768390': 'var(--gl-ink-3)' },\n\
            'github-dark-dimmed': {},\n}";
        let violations = shiki_config_violations(moved);
        assert!(
            violations.len() == 1
                && violations
                    .first()
                    .is_some_and(|v| v.contains("'#768390'") && v.contains("'github-dark-dimmed'")),
            "a mapping under the wrong theme does not count: {violations:?}"
        );
        let outside = "'github-dark-dimmed': { '#768390': 'var(--gl-ink-3)' },\n\
            colorReplacements: { 'github-light': { '#d73a49': '#b31d28', '#6a737d': 'var(--gl-ink-3)' } }";
        assert_eq!(
            shiki_config_violations(outside).len(),
            1,
            "a mapping outside colorReplacements does not count"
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
        for one_value in [
            "| `mul_div` | Call it as `mul_div(a, b, c)` |\n",
            "| `--json` | Prints `{\"a\": 1, \"b\": 2}` |\n",
            "| `x` | Sorted by `[a, b]` |\n",
            "| `y` | Separator `', '` |\n",
        ] {
            assert!(
                inline_literal_violations(REL, one_value).is_empty(),
                "a call, JSON, array or string is one value: `{one_value}`"
            );
        }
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
        assert_eq!(
            inline_literal_violations(REL, "| max_items `n` | 1 |\n").len(),
            1,
            "an underscore inside a word is not emphasis"
        );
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
            "| _note_ `x` | Underscore emphasis is one too |\n",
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

    #[test]
    fn zero_alloc_inline_literal_and_theme_helpers_match_reference_edge_cases() {
        // 1. `outside_has_underscore_emphasis` vs allocating `format!("{before}{after}")`
        for (before, after) in [
            ("foo", "_bar"),
            ("_foo", "bar"),
            ("a _b", "c"),
            ("a", "b_ c"),
            ("a_", "b"),
            ("a_ ", "b"),
            ("a", " _b"),
            ("", "_x"),
            ("_x", ""),
            ("snake_case", "_tail"),
            ("prefix ", " _em_ suffix"),
            ("word_", "_end"),
        ] {
            let expected = format!("{before}{after}")
                .split_whitespace()
                .any(|w| w.starts_with('_') || w.ends_with('_'));
            assert_eq!(
                outside_has_underscore_emphasis(before, after),
                expected,
                "underscore emphasis mismatch for before={before:?} after={after:?}"
            );
        }

        // 2. `literal_chars` vs `span.replace("\\|", "|").chars().count()`
        for span in [
            "",
            "plain_ascii",
            "a\\|b",
            "\\\\|",
            "\\|\\|",
            "\\\\\\||",
            "café\\|π",
            "trailing\\",
        ] {
            assert_eq!(
                literal_chars(span),
                span.replace("\\|", "|").chars().count(),
                "literal_chars mismatch on {span:?}"
            );
        }

        // 3. Flat attribute repetition overflow past 8-entry stack fast path + case-insensitive :root
        let overflow_css = format!(
            "{NATIVE_CSS}a[d0][d1][d2][d3][d4][d5][d6][d7][d8][D0] {{ color: var(--gl-ink); }}\n"
        );
        assert_eq!(
            docs_theme_violations(&overflow_css, "").len(),
            1,
            "stack overflow fallback must still catch 10th repeated attribute"
        );
        let root_css = format!(
            "{NATIVE_CSS}HTML:ROOT {{ color: var(--gl-ink); }}\n\
             a[href=\"x[y].foo#bar\"] {{ color: var(--gl-ink); }}\n\
             b {{ background: foo_rgb(1 2 3); color: var(--gl-ink); }}\n"
        );
        let root_violations = docs_theme_violations(&root_css, "");
        assert_eq!(
            root_violations.len(),
            1,
            "only HTML:ROOT should trigger; quoted brackets and foo_rgb must pass: {root_violations:?}"
        );
    }

    #[test]
    fn merged_steps_8_to_10_preserve_exact_violation_order() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let repo_root = manifest_dir.parent().unwrap_or(&manifest_dir);
        let real_tokens = fs::read(repo_root.join("apps/web/src/styles/tokens.css"))
            .expect("read workspace tokens.css");
        let scratch = crate::scratch::Scratch::new("docs-check-merged-steps-8-10");
        scratch.write("apps/web/src/styles/tokens.css", &real_tokens);
        scratch.write(ROOT_CSS, NATIVE_CSS);
        scratch.write(
            "apps/docs/docs/pages/a.mdx",
            "---\ntitle: A\n---\n\n# Bad `heading`\n\nUse `var(--gl-missing-a)`.\n",
        );
        scratch.write(
            "apps/docs/docs/pages/b.mdx",
            "---\ntitle: B\nshowAskAi: false\n---\n\n## Also `bad`\n\nUse `var(--gl-missing-b)`.\n",
        );
        let mut violations = Vec::new();
        let (pages, refs) =
            check_pages_and_token_refs(scratch.root(), &mut violations).expect("merged steps ok");
        assert_eq!(pages, 2);
        assert_eq!(refs, 4);
        assert_eq!(violations.len(), 5, "{violations:?}");
        assert!(
            violations.first().is_some_and(|v| v.contains("showAskAi")),
            "Step 8 first: {violations:?}"
        );
        assert!(
            violations
                .get(1)
                .is_some_and(|v| v.contains("--gl-missing-a"))
                && violations
                    .get(2)
                    .is_some_and(|v| v.contains("--gl-missing-b")),
            "Step 9 second in sorted order: {violations:?}"
        );
        assert!(
            violations
                .get(3)
                .is_some_and(|v| v.contains("a.mdx:5: heading"))
                && violations
                    .get(4)
                    .is_some_and(|v| v.contains("b.mdx:6: heading")),
            "Step 10 third in sorted order: {violations:?}"
        );
    }
}

#[cfg(test)]
mod hygiene_tests {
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

    #[test]
    fn collapsed_paths_linear_normalizer_parity_and_fast_path() {
        use std::borrow::Cow;

        // Clean text takes the zero-alloc Borrowed fast path.
        let clean = "docs/guides/getting-started.mdx and https:example.com/a/b";
        assert!(matches!(super::collapsed_paths(clean), Cow::Borrowed(_)));
        assert_eq!(super::collapsed_paths(clean).as_ref(), clean);

        let cases: &[(&str, &str)] = &[
            ("", ""),
            ("a\\b\\c", "a/b/c"),
            ("a//b///c////d", "a/b/c/d"),
            ("a/./b/././c", "a/b/c"),
            ("a/b/../c", "a/c"),
            ("a/b/../../c", "c"),
            ("a/b/../../../c", "../c"),
            ("/a/b/../../../c", "/../c"),
            ("a/b/./../c", "a/c"),
            ("a/b/..//c", "a/c"),
            ("a/b/.././c", "a/c"),
            ("a/..//b", "b"),
            ("a/.././b", "b"),
            ("a/../..//b", "../b"),
            ("a/../.", "."),
            ("a/../..", ".."),
            ("a/b/..", "a/b/.."),
            ("a/b/.", "a/b/."),
            ("../a/b/../c", "../a/c"),
            ("../../a/b", "../../a/b"),
            ("/../a", "/../a"),
            ("./../a", "./../a"),
            ("./a/../b", "./b"),
            ("./a/../../b", "./../b"),
            ("/./../a", "/../a"),
            ("foo//./../bar", "bar"),
            (
                "\"a/b/../c\" 'd/e/../f' `g/h/../i` (j/k/../l) [m/n/../o]",
                "\"a/c\" 'd/f' `g/i` (j/l) [m/o]",
            ),
            ("café/naïve/../résumé/./file", "café/résumé/file"),
            ("a\u{00a0}b/c/../d", "a\u{00a0}b/d"),
            ("a\u{3000}b/c/../d", "a\u{3000}b/d"),
            (
                "examples\\desired-state\\x\\..\\04-saero.hcl",
                "examples/desired-state/04-saero.hcl",
            ),
            ("docs/specs/../reviews/audit.md", "docs/reviews/audit.md"),
            ("a/b/../", "a/"),
            ("a/../", ""),
            ("a/b/../..//", ""),
        ];
        for &(input, expected) in cases {
            assert_eq!(
                super::collapsed_paths(input).as_ref(),
                expected,
                "collapsed_paths({input:?})"
            );
        }

        // Quadratic-DoS stress input: 2,000+ `/../` collapses in linear time.
        let stress = "a/b/c/../d/e/../f/g/../h/i ".repeat(667);
        let expected = "a/b/d/f/h/i ".repeat(667);
        assert_eq!(super::collapsed_paths(&stress).as_ref(), expected);
    }

    #[test]
    fn strip_nul_bytes_and_swar_hygiene_triggers_match_reference_on_adversarial_inputs() {
        use std::borrow::Cow;

        fn reference_public_doc_violations(
            rel: &str,
            bytes: &[u8],
            held_out: &[HeldOut],
        ) -> Vec<String> {
            let text = crate::heldout::readable(bytes);
            let content = String::from_utf8_lossy(&text);
            let mut found = Vec::new();
            for forbidden in super::FORBIDDEN_EVERYWHERE {
                if content.contains(forbidden) {
                    found.push(format!(
                        "public-docs hygiene violation in {rel}: contains forbidden internal token `{forbidden}`"
                    ));
                }
            }
            if rel.starts_with("apps/docs/") {
                let paths = super::collapsed_paths(&content);
                let collapsed_differs = matches!(paths, Cow::Owned(_));
                for (forbidden, what) in super::FORBIDDEN_ON_SITE {
                    if content.contains(forbidden)
                        || (collapsed_differs && paths.contains(forbidden))
                    {
                        found.push(format!(
                            "public-docs hygiene violation in {rel}: public site must not reference {what}"
                        ));
                    }
                }
                for target in super::escaping_includes(&content) {
                    found.push(format!(
                        "public-docs hygiene violation in {rel}: `[!include ~/{target}]` leaves apps/docs/docs \
                         (the build refuses it too)"
                    ));
                }
            }
            for sighting in crate::heldout::sightings(&text, held_out) {
                found.push(format!(
                    "public-docs hygiene violation in {rel}:{}: held-out benchmark address {} (ADR-010)",
                    sighting.line, sighting.id
                ));
            }
            found
        }

        // 1. NUL stripping exact parity (empty, no NUL, leading/trailing/adjacent/UTF-16/binary)
        for sample in [
            b"".as_slice(),
            b"no nuls here",
            b"\0",
            b"\0\0\0",
            b"\0lead",
            b"trail\0",
            b"a\0\0b\0c",
            b"\xff\x00\xfe\x00\x80\x00",
        ] {
            let got = super::strip_nul_bytes(sample);
            let expected = crate::heldout::readable(sample);
            assert_eq!(got.as_ref(), expected.as_ref());
            assert_eq!(matches!(got, Cow::Borrowed(_)), !sample.contains(&0));
        }

        // 2. Every trigger at every 8-byte SWAR alignment offset (0..16), wrapped in invalid UTF-8
        //    and NUL bytes, across both published site and root docs scopes.
        let needles: &[&[u8]] = &[
            b".reference/",
            b"legacy-audit",
            b"private_key = \"0xdeadbeef\"",
            b"docs/reviews/phase1.md",
            b"docs/specs/../reviews/audit.md",
            b"docs\\reviews\\secret.md",
            b"examples/desired-state/04-saero.hcl",
            b"examples/desired-state/x/../04-saero.hcl",
            b"examples\\desired-state\\04",
            b"[!include ~/../../STATE.md]",
            b"[!include ../../../secret.txt]",
            b"https://example.com/a//b/c\\d/../e/./f",
            b"\xff\xfe\x80\xc0https://clean.example/no-triggers\xff",
        ];
        let held = injected();
        for &needle in needles {
            for pad in 0..16usize {
                let mut payload = vec![b'x'; pad];
                payload.extend_from_slice(b"\xff\x00");
                payload.extend_from_slice(needle);
                payload.extend_from_slice(b"\x00\xfe");
                for rel in ["apps/docs/docs/pages/test.mdx", "README.md"] {
                    let got = public_doc_violations(rel, &payload, &held);
                    let expected = reference_public_doc_violations(rel, &payload, &held);
                    assert_eq!(
                        got, expected,
                        "hygiene parity mismatch rel={rel} pad={pad} needle={needle:?}"
                    );
                }
            }
        }

        // 3. Remainder-only short inputs (< 8 bytes) and multi-violation ordering parity.
        let multi = b"\xfflegacy-audit\n.reference/\nprivate_key = \"0x1\"\ndocs/x/../reviews/a\n\
                      examples\\desired-state\\04\n[!include ~/../../x]\n";
        assert_eq!(
            public_doc_violations("apps/docs/docs/pages/m.mdx", multi, &held),
            reference_public_doc_violations("apps/docs/docs/pages/m.mdx", multi, &held),
        );
    }

    #[test]
    fn hcl_fence_extractor_matches_window_and_nested_fence_edges() {
        // Nested ```hcl inside ````markdown must be ignored; uppercase roadmap banner at exactly
        // 14 lines before passes, at 15 lines before fails, and unclosed fence reports start_line.
        let mut src = String::from("````markdown\n```hcl\nnot real hcl\n```\n````\n");
        src.push_str("> Planned feature\n");
        for _ in 0..13 {
            src.push_str("filler line\n");
        }
        src.push_str("```HCL ROADMAP\nfuture {}\n```\n");
        src.push_str("> Planned too far\n");
        for _ in 0..14 {
            src.push_str("filler line\n");
        }
        src.push_str("```hcl roadmap\nfuture2 {}\n```\n");
        src.push_str("```hcl\nunclosed {\n");

        let blocks = super::extract_fenced_hcl_blocks_in_source(&src);
        assert_eq!(blocks.len(), 3);
        assert!(matches!(
            blocks.first().map(|b| &b.kind),
            Some(super::ExtractedHclKind::Roadmap { has_banner: true })
        ));
        assert!(matches!(
            blocks.get(1).map(|b| &b.kind),
            Some(super::ExtractedHclKind::Roadmap { has_banner: false })
        ));
        assert!(matches!(
            blocks.get(2).map(|b| &b.kind),
            Some(super::ExtractedHclKind::Unclosed)
        ));
    }

    #[test]
    fn parallel_remaining_docs_checks_preserve_exact_step_order_and_error_priority() {
        let manifest_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let repo_root = manifest_dir.parent().unwrap_or(&manifest_dir);
        let real_tokens = std::fs::read(repo_root.join("apps/web/src/styles/tokens.css"))
            .expect("read workspace tokens.css");
        let scratch = Scratch::new("docs-check-parallel-order");

        // Error priority: missing fixtures/ui/openapi.json (Step 2) must win over missing crates/ (Step 5)
        // and missing apps/docs/docs/pages (Step 8).
        let err = super::run_remaining_docs_checks(scratch.root())
            .err()
            .expect("must fail on Step 2");
        assert!(
            err.contains("fixtures/ui/openapi.json"),
            "Step 2 error must take priority: {err}"
        );

        // Violation order across Steps 2, 3, 4, 5, 6, 7, 8, 9, 10, 11.
        scratch.write("fixtures/ui/openapi.json", b"{}");
        scratch.write("apps/docs/docs/public/data/openapi.json", b"{\"drift\":1}");
        scratch.write(
            "apps/web/src/app/page.tsx",
            b"export default function P() {}",
        );
        scratch.write("apps/web/src/styles/tokens.css", &real_tokens);
        scratch.write("crates/demo/src/lib.rs", b"pub fn x() {}\n");
        scratch.write("AGENTS.md", b"See `crates/does-not-exist/src/lib.rs`\n");
        scratch.write(
            "apps/docs/docs/pages/a.mdx",
            b"---\ntitle: A\n---\n\n# Bad `heading`\n\nUse `var(--gl-missing-tok)` and .reference/x\n\n```hcl roadmap\nfuture {}\n```\n",
        );
        scratch.write(
            "apps/docs/docs/pages/_root.css",
            b"a { color: red !important; }\n",
        );
        scratch.write("apps/docs/vocs.config.ts", b"export default {}\n");
        scratch.write(
            "contracts/manifest.toml",
            b"schema_version = \"1.0.0\"\nhash_algorithm = \"sha256\"\ncodehash_algorithm = \"keccak256\"\nverification_policy = \"rpc-only-codehash-plus-sourcify-abi\"\nstandards = []\ncontracts = []\n\n[verified_blocks]\n",
        );
        scratch.write(
            "protocols/manifest.toml",
            b"schema_version = \"1.0.0\"\nhash_algorithm = \"sha256\"\nmodules = []\n",
        );

        let res = super::run_remaining_docs_checks(scratch.root()).expect("checks complete");
        let joined = res.violations.join("\n");
        let step2_pos = joined.find("byte-identical").expect("Step 2 violation");
        let step3_pos = joined.find("`hcl roadmap`").expect("Step 3 violation");
        let step4_pos = joined.find("web-ui.mdx").expect("Step 4 violation");
        let step5_pos = joined
            .find("crates/demo/README.md")
            .expect("Step 5 violation");
        let step6_pos = joined
            .find("AGENTS.md references")
            .expect("Step 6 violation");
        let step7_pos = joined
            .find("public-docs hygiene")
            .expect("Step 7 violation");
        let step8_pos = joined.find("showAskAi").expect("Step 8 violation");
        let step9_pos = joined.find("--gl-missing-tok").expect("Step 9 violation");
        let step10_pos = joined
            .find("heading holds inline")
            .expect("Step 10 violation");
        let step11_pos = joined.find("!important").expect("Step 11 violation");
        assert!(
            step2_pos < step3_pos
                && step3_pos < step4_pos
                && step4_pos < step5_pos
                && step5_pos < step6_pos
                && step6_pos < step7_pos
                && step7_pos < step8_pos
                && step8_pos < step9_pos
                && step9_pos < step10_pos
                && step10_pos < step11_pos,
            "violations out of Step 2..11 order:\n{joined}"
        );
    }

    #[test]
    fn swar_theme_and_shiki_scanners_preserve_all_edge_case_semantics() {
        // 1. Shiki zero-alloc matcher: clean vs missing pair vs nested braces
        let valid_cfg = "export default { markdown: { codeHighlight: { colorReplacements: { 'github-light': { '#d73a49': '#b31d28', '#6a737d': 'var(--gl-ink-3)' }, 'github-dark-dimmed': { '#768390': 'var(--gl-ink-3)' } } } } };";
        assert_eq!(
            super::shiki_config_violations(valid_cfg),
            Vec::<String>::new()
        );
        let missing_cfg = "export default { markdown: { codeHighlight: { colorReplacements: { 'github-light': { '#d73a49': '#b31d28' } } } } };";
        assert_eq!(super::shiki_config_violations(missing_cfg).len(), 2);

        // 2. Repeated attribute semantics across :is() alternatives vs own attributes
        let mut alt_only = std::collections::BTreeSet::new();
        super::collect_specificity_tricks("a:is([data-a], [data-a])", &mut alt_only);
        assert!(
            alt_only.is_empty(),
            "same attr in disjoint :is() branches is not repeated on own element: {alt_only:?}"
        );
        let mut own_vs_nested = std::collections::BTreeSet::new();
        super::collect_specificity_tricks("a[data-a]:is(b, c[DATA-A])", &mut own_vs_nested);
        assert!(own_vs_nested.contains("repeated attribute selector `[data-a]`"));

        // 3. All 10 colour functions (mixed case), -gradient(, :where(, [class, [style, !important, @layer
        let bad_css = "@import '../glacier-tokens.generated.css';\n@layer x { [class='a'] [style] :where(a) { color: OkLch(0.5 0.1 200) !important; background: linear-gradient(red, blue); border-color: RGB(1,2,3); outline-color: Color(srgb 1 0 0); fill: HSLA(0,0%,0%,1); stroke: HWB(0 0% 0%); filter: lab(50 0 0); backdrop-filter: lch(50 0 0); --c: oklab(0.5 0 0); --d: rgba(0,0,0,0); --e: hsl(0,0%,0%); } }";
        let violations = super::docs_theme_violations(bad_css, "export default {}");
        let joined = violations.join("\n");
        for expected in [
            "`!important`",
            "`@layer`",
            "`-gradient(`",
            "`[class`",
            "`[style`",
            "`:where(`",
            "`rgb(…)`",
            "`rgba(…)`",
            "`hsl(…)`",
            "`hsla(…)`",
            "`hwb(…)`",
            "`lab(…)`",
            "`lch(…)`",
            "`oklab(…)`",
            "`oklch(…)`",
            "`color(…)`",
        ] {
            assert!(
                joined.contains(expected),
                "missing {expected} in:\n{joined}"
            );
        }
    }
}
