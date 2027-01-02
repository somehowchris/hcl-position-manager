//! Stage 3 assembler (`cargo xtask docs assemble --base-path <path> --site-origin <origin>`):
//! 0. Asserts the built-site docs theme contract (`contract.rs`) before anything is copied or
//!    built, so a failure leaves the Vocs output untouched, then syncs the static public assets
//!    (`docs/public/{data,schemas,images}`) into `dist/public/`.
//! 1. Builds clean staged stable `rustdoc` (`0` warnings, `0` broken/private intra-doc links) with
//!    `--html-in-header apps/docs/rustdoc/head.html` and copies it into `dist/public/rustdoc/` +
//!    generates static `/rustdoc/index.html`.
//! 2. Copies `dist/public/assets/md/**/*.md` -> root `dist/public/**/*.md` mirrors (asserting 0
//!    collisions and 0 literal `[!include` directives in rendered Markdown).
//! 3. Emits curated `/llms.txt` (`<= 4,000` tokens asserted), topic shards
//!    `/llms-{cli,hcl,protocols,crates}.txt` built from Vocs's rendered `assets/md/`,
//!    `/docs-manifest.json`, and `.nojekyll`.
//! 4. Fails if any published file, rustdoc included, names a held-out benchmark address (ADR-010),
//!    read as `check-heldout` reads a file: the build can turn a source that holds no address
//!    (character references, escapes, pieces in a JSX expression, a rustdoc `include_str!`) into
//!    one in plain text. Each HTML or SVG page is also read as a browser shows it
//!    ([`crate::html_text`]: tags of any length removed, every named and numeric reference
//!    decoded, attribute values and unrendered elements read apart), and every published path is
//!    read too, since a file name is published as well.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{IoSlice, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;

use hpm_domain::DiagCode;

use super::sha256_hex;
use crate::heldout::{self, HeldOut};
use crate::verify_contracts::{ManifestCounts, manifest_counts};

mod cache;

const DEFAULT_BASE_PATH: &str = "/hcl-position-manager";
const DEFAULT_SITE_ORIGIN: &str = "https://somehowchris.github.io";
const MAX_LLMS_TXT_TOKENS: usize = 4_000;
const MAX_WORKERS: usize = 16;

pub(super) fn run(
    workspace_root: &Path,
    args: &[String],
    held_out: &[HeldOut],
) -> Result<String, String> {
    let mut base_path = String::from(DEFAULT_BASE_PATH);
    let mut site_origin = String::from(DEFAULT_SITE_ORIGIN);
    let mut skip_rustdoc = false;
    let mut cache_deps = cache::Mode::Clean;

    let mut i = 0usize;
    while let Some(arg) = args.get(i) {
        match arg.as_str() {
            "--base-path" => {
                let val = args
                    .get(i.saturating_add(1))
                    .ok_or_else(|| String::from("--base-path requires a value"))?;
                base_path = normalize_base_path(val);
                i = i.saturating_add(2);
            }
            "--site-origin" => {
                let val = args
                    .get(i.saturating_add(1))
                    .ok_or_else(|| String::from("--site-origin requires a value"))?;
                val.trim_end_matches('/').clone_into(&mut site_origin);
                i = i.saturating_add(2);
            }
            "--cache-rustdoc-deps" => {
                cache_deps = cache::Mode::Reuse;
                i = i.saturating_add(1);
            }
            "--skip-rustdoc" => {
                skip_rustdoc = true;
                i = i.saturating_add(1);
            }
            other => {
                return Err(format!(
                    "unknown `xtask docs assemble` flag '{other}'; expected --base-path, --site-origin, --cache-rustdoc-deps, or --skip-rustdoc"
                ));
            }
        }
    }

    let dist_public = workspace_root.join("apps/docs/docs/dist/public");
    if !dist_public.is_dir() {
        return Err(format!(
            "Vocs output directory {} does not exist — run `npm --prefix apps/docs run build` first",
            dist_public.display()
        ));
    }

    // Keep the shared stage and Vocs output exclusive through the final audit.
    #[cfg(target_os = "linux")]
    let _assembly = cache::lock_output(&dist_public)?;

    let canonical_prefix = format!("{site_origin}{base_path}");

    // Theme diagnostics include published paths. Screen Vocs output before those paths can be logged.
    // Retain cryptographic digests of clean files so Step 6 skips redundant re-scans of unchanged
    // bytes while still failing closed on any added, modified, symlinked, or unreadable file.
    let pre_verified = heldout_free_site_verified(&dist_public, held_out, None)?;

    // 0a. Built-site theme contract: one `_root` stylesheet, no inline styles, no Ask AI, and every
    //     hook, element, token and slot the theme relies on still rendered by Vocs. It reads only
    //     the Vocs output and the installed Vocs package, so it runs before this command changes
    //     anything.
    let contract = super::contract::assert_built_site(
        &dist_public,
        &workspace_root.join("apps/docs/node_modules/vocs"),
    )?;

    // 0b. Sync static public assets (`docs/public/{data,schemas,images}`) into `dist/public/`.
    let static_public = workspace_root.join("apps/docs/docs/public");
    if static_public.is_dir() {
        copy_dir_recursive(&static_public, &dist_public)?;
    }

    // 1. Clean staged stable rustdoc + /rustdoc/index.html
    let rustdoc_crates = if skip_rustdoc {
        Vec::new()
    } else {
        build_and_mount_rustdoc(workspace_root, &dist_public, &base_path, cache_deps)?
    };

    // 2. Mirror assets/md/**/*.md -> root *.md (0 collisions & 0 unexpanded [!include)
    let md_mirrors = mirror_markdown_files(&dist_public)?;

    // 3. Verify llms-full.txt AND every built HTML page have zero unexpanded `[!include` directives
    let llms_full_tok = verify_llms_full_and_count_tokens(&dist_public)?;
    assert_no_unexpanded_includes_in_html(&dist_public)?;

    // 4. Emit curated /llms.txt (strict cap <= 4,000 tokens) + 4 topic shards
    let (crate_count, first_party_pub_traits) = read_crates_index_counts(&dist_public);
    let counts = CorpusCounts {
        diagnostics: DiagCode::ALL.len(),
        manifest: manifest_counts(workspace_root)?,
        crate_count,
        first_party_pub_traits,
    };
    let llms_tokens = emit_llms_files_inner(
        &dist_public,
        &canonical_prefix,
        &md_mirrors,
        counts,
        Some(llms_full_tok),
    )?;

    // 5. Emit /docs-manifest.json and .nojekyll
    let manifest_entries = emit_docs_manifest(workspace_root, &dist_public, &canonical_prefix)?;
    fs::write(dist_public.join(".nojekyll"), b"")
        .map_err(|e| format!("failed writing .nojekyll: {e}"))?;

    // 6. No held-out benchmark address anywhere in what is published (ADR-010).
    //    `DigestCollection::Skip` avoids redundant `blake3` hashing and `BTreeMap` storage for
    //    newly mounted files (rustdoc, mirrors, manifests) while still verifying `blake3` digests
    //    of every `pre_verified` file and running full path/byte/HTML held-out scans on all others.
    let (_, published) = heldout_free_site_scan(
        &dist_public,
        held_out,
        Some(&pre_verified),
        DigestCollection::Skip,
    )?;

    Ok(format!(
        "xtask docs assemble PASS: {} rustdoc crates mounted, {} root .md mirrors (0 collisions), {contract}, /llms.txt = ~{} tok (<= {}), 4 topic shards + /docs-manifest.json ({} entries) + .nojekyll written, 0 held-out addresses in {} published files",
        rustdoc_crates.len(),
        md_mirrors.len(),
        llms_tokens,
        MAX_LLMS_TXT_TOKENS,
        manifest_entries,
        published,
    ))
}

/// Partitions weighted items into `workers` buckets using Longest-Processing-Time (LPT)
/// scheduling so large files do not create straggler tails.
fn lpt_buckets<T>(mut items: Vec<(u64, T)>, workers: usize) -> Vec<Vec<T>> {
    items.sort_by_key(|item| Reverse(item.0));
    let mut buckets: Vec<Vec<T>> = (0..workers).map(|_| Vec::new()).collect();
    let mut loads = vec![0u64; workers];
    for (weight, item) in items {
        let target = loads
            .iter()
            .enumerate()
            .min_by_key(|&(_, &load)| load)
            .map_or(0, |(idx, _)| idx);
        if let Some(load) = loads.get_mut(target) {
            *load = load.saturating_add(weight.max(1));
        }
        if let Some(bucket) = buckets.get_mut(target) {
            bucket.push(item);
        }
    }
    buckets
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DigestCollection {
    Collect,
    Skip,
}

type VerifiedDigests = BTreeMap<PathBuf, blake3::Hash>;
type ScannedEntry = (usize, PathBuf, Option<blake3::Hash>, Vec<String>);
type WorkerScanResult = Result<Vec<ScannedEntry>, (usize, String)>;

/// Scans one published file for held-out addresses in its path, its bytes, and (for HTML/SVG) its
/// rendered text. When `pre_verified` already holds the exact `blake3` digest for `path`, the pure
/// deterministic `heldout` byte/HTML scans are skipped while symlink/read integrity is still checked.
/// Under [`DigestCollection::Skip`], newly encountered files skip the unused `blake3` digest while
/// still running the complete path, byte, and rendered-HTML held-out scans.
fn scan_published_file(
    dist_public: &Path,
    path: &Path,
    held_out: &[HeldOut],
    pre_verified: Option<&VerifiedDigests>,
    digests: DigestCollection,
) -> Result<(Option<blake3::Hash>, Vec<String>), String> {
    let keep_digest = digests == DigestCollection::Collect;
    let expected_digest = pre_verified.and_then(|map| map.get(path)).copied();
    if let Some(expected) = expected_digest {
        let bytes = fs::read(path).map_err(|e| {
            let rel = path
                .strip_prefix(dist_public)
                .unwrap_or(path)
                .to_string_lossy()
                .replace('\\', "/");
            format!("failed reading {rel}: {e}")
        })?;
        let digest = blake3::hash(&bytes);
        if digest == expected {
            return Ok((keep_digest.then_some(digest), Vec::new()));
        }
        let hits = scan_published_bytes(dist_public, path, &bytes, held_out);
        return Ok((keep_digest.then_some(digest), hits));
    }
    let rel = path
        .strip_prefix(dist_public)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/");
    let in_path = heldout::sightings(rel.as_bytes(), held_out);
    let display_path = if in_path.is_empty() {
        rel.as_str()
    } else {
        "[redacted published path]"
    };
    let bytes = fs::read(path).map_err(|e| format!("failed reading {display_path}: {e}"))?;
    let digest = keep_digest.then(|| blake3::hash(&bytes));
    let hits = scan_published_with_path_hits(path, display_path, in_path, &bytes, held_out);
    Ok((digest, hits))
}

fn scan_published_bytes(
    dist_public: &Path,
    path: &Path,
    bytes: &[u8],
    held_out: &[HeldOut],
) -> Vec<String> {
    let rel = path
        .strip_prefix(dist_public)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/");
    let in_path = heldout::sightings(rel.as_bytes(), held_out);
    let display_path = if in_path.is_empty() {
        rel.as_str()
    } else {
        "[redacted published path]"
    };
    scan_published_with_path_hits(path, display_path, in_path, bytes, held_out)
}

fn scan_published_with_path_hits(
    path: &Path,
    display_path: &str,
    in_path: Vec<heldout::Sighting>,
    bytes: &[u8],
    held_out: &[HeldOut],
) -> Vec<String> {
    let mut found = Vec::new();
    for sighting in in_path {
        found.push(format!(
            "{display_path}: held-out benchmark address {} in the published path",
            sighting.id
        ));
    }
    let text = heldout::readable(bytes);
    let in_bytes = heldout::sightings(&text, held_out);
    for sighting in &in_bytes {
        found.push(format!(
            "{display_path}:{}: held-out benchmark address {}",
            sighting.line, sighting.id
        ));
    }
    if is_page(path) {
        for sighting in heldout::page_sightings(&text, held_out) {
            if !in_bytes.contains(&sighting) {
                found.push(format!(
                    "{display_path}:{}: held-out benchmark address {} as the page renders",
                    sighting.line, sighting.id
                ));
            }
        }
    }
    found
}

/// Scans every file under `dist_public` for `held_out` as `check-heldout` reads a file (NULs
/// removed, pieces joined, references and escapes decoded), every HTML or SVG page also as a
/// browser shows it ([`heldout::page_sightings`]), and every published path; returns the number
/// of files.
#[cfg(test)]
fn heldout_free_site(dist_public: &Path, held_out: &[HeldOut]) -> Result<usize, String> {
    heldout_free_site_scan(dist_public, held_out, None, DigestCollection::Skip)
        .map(|(_, count)| count)
}

/// Parallel LPT implementation of `heldout_free_site`, returning the `blake3` digest map of all
/// clean files so a second pass over the same tree can skip unchanged files without weakening the
/// ADR-010 guarantee.
fn heldout_free_site_verified(
    dist_public: &Path,
    held_out: &[HeldOut],
    pre_verified: Option<&VerifiedDigests>,
) -> Result<VerifiedDigests, String> {
    heldout_free_site_scan(
        dist_public,
        held_out,
        pre_verified,
        DigestCollection::Collect,
    )
    .map(|(verified, _)| verified)
}

fn run_parallel_heldout_scan(
    dist_public: &Path,
    files: Vec<(PathBuf, u64)>,
    held_out: &[HeldOut],
    pre_verified: Option<&VerifiedDigests>,
    digests: DigestCollection,
    workers: usize,
) -> Result<(VerifiedDigests, Vec<String>), String> {
    let weighted: Vec<(u64, (usize, PathBuf))> = files
        .into_iter()
        .enumerate()
        .map(|(order_idx, (path, size))| {
            let already_known = pre_verified.is_some_and(|map| map.contains_key(&path));
            let weight = if already_known {
                (size / 8).max(1)
            } else if is_page(&path) {
                size.saturating_mul(4).max(1)
            } else {
                size.max(1)
            };
            (weight, (order_idx, path))
        })
        .collect();
    let buckets = lpt_buckets(weighted, workers);
    let results: Vec<WorkerScanResult> = thread::scope(|scope| {
        let mut handles = Vec::with_capacity(buckets.len());
        for bucket in buckets {
            handles.push(scope.spawn(move || {
                let mut local = Vec::with_capacity(bucket.len());
                for (order_idx, path) in bucket {
                    match scan_published_file(dist_public, &path, held_out, pre_verified, digests) {
                        Ok((digest, hits)) => local.push((order_idx, path, digest, hits)),
                        Err(err) => return Err((order_idx, err)),
                    }
                }
                Ok(local)
            }));
        }
        let mut out = Vec::with_capacity(handles.len());
        for handle in handles {
            out.push(handle.join().unwrap_or_else(|_| {
                Err((usize::MAX, String::from("heldout scan worker panicked")))
            }));
        }
        out
    });

    let mut verified = VerifiedDigests::new();
    let mut first_error: Option<(usize, String)> = None;
    let mut ordered_hits: Vec<(usize, Vec<String>)> = Vec::new();
    for res in results {
        match res {
            Ok(entries) => {
                for (order_idx, path, digest, hits) in entries {
                    if let Some(d) = digest {
                        verified.insert(path, d);
                    }
                    if !hits.is_empty() {
                        ordered_hits.push((order_idx, hits));
                    }
                }
            }
            Err(err) => {
                if first_error.as_ref().is_none_or(|cur| err.0 < cur.0) {
                    first_error = Some(err);
                }
            }
        }
    }
    if let Some((_, err)) = first_error {
        return Err(err);
    }
    ordered_hits.sort_by_key(|(order_idx, _)| *order_idx);
    let mut found = Vec::new();
    for (_, hits) in ordered_hits {
        found.extend(hits);
    }
    Ok((verified, found))
}

fn heldout_free_site_scan(
    dist_public: &Path,
    held_out: &[HeldOut],
    pre_verified: Option<&VerifiedDigests>,
    digests: DigestCollection,
) -> Result<(VerifiedDigests, usize), String> {
    let mut files = Vec::new();
    collect_all_files_with_sizes(dist_public, &mut files).map_err(|error| {
        if heldout::sightings(error.as_bytes(), held_out).is_empty() {
            error
        } else {
            String::from("failed inspecting a redacted published path")
        }
    })?;
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let total_files = files.len();
    let workers = thread::available_parallelism()
        .map_or(1, usize::from)
        .min(MAX_WORKERS)
        .min(total_files.max(1));

    let (verified, found) = if workers <= 1 {
        let mut verified = VerifiedDigests::new();
        let mut found = Vec::new();
        for (path, _) in files {
            let (digest, hits) =
                scan_published_file(dist_public, &path, held_out, pre_verified, digests)?;
            found.extend(hits);
            if let Some(d) = digest {
                verified.insert(path, d);
            }
        }
        (verified, found)
    } else {
        run_parallel_heldout_scan(dist_public, files, held_out, pre_verified, digests, workers)?
    };

    if found.is_empty() {
        Ok((verified, total_files))
    } else {
        Err(format!(
            "{} held-out benchmark address(es) in the built site (ADR-010; the source may spell \
             one in character references, escapes, pieces or markup that the build or the \
             browser turns back into text):\n  - {}",
            found.len(),
            found.join("\n  - ")
        ))
    }
}

/// Whether a browser renders `path` as a page: HTML, XHTML or SVG.
fn is_page(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| {
            ["html", "htm", "xhtml", "svg"]
                .iter()
                .any(|page| ext.eq_ignore_ascii_case(page))
        })
}

fn normalize_base_path(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "/" {
        String::new()
    } else if trimmed.starts_with('/') {
        trimmed.to_owned()
    } else {
        format!("/{trimmed}")
    }
}

fn encode_rustdocflags(temp_head: &Path, temp_before: &Path) -> Result<String, String> {
    // Use CARGO_ENCODED_RUSTDOCFLAGS with ASCII Unit Separator (`\x1f`) so workspace paths
    // containing spaces never split `--html-in-header` / `--html-before-content` (`#582` #17).
    Ok([
        "-D",
        "warnings",
        "-D",
        "rustdoc::broken_intra_doc_links",
        "-D",
        "rustdoc::private_intra_doc_links",
        "--html-in-header",
        temp_head
            .to_str()
            .ok_or_else(|| format!("non-UTF-8 path: {}", temp_head.display()))?,
        "--html-before-content",
        temp_before
            .to_str()
            .ok_or_else(|| format!("non-UTF-8 path: {}", temp_before.display()))?,
    ]
    .join("\x1f"))
}

fn stage_rustdoc(
    workspace_root: &Path,
    base_path: &str,
    build_dir: Option<&Path>,
) -> Result<PathBuf, String> {
    let staging_target = workspace_root.join("target/docs-rustdoc-stage");
    if staging_target.exists() {
        fs::remove_dir_all(&staging_target)
            .map_err(|e| format!("failed cleaning {}: {e}", staging_target.display()))?;
    }

    let head_path = workspace_root.join("apps/docs/rustdoc/head.html");
    let before_path = workspace_root.join("apps/docs/rustdoc/before-content.html");
    if !head_path.is_file() || !before_path.is_file() {
        return Err(format!(
            "missing rustdoc templates {} or {}",
            head_path.display(),
            before_path.display()
        ));
    }

    fs::create_dir_all(&staging_target)
        .map_err(|e| format!("failed creating {}: {e}", staging_target.display()))?;
    let temp_head = staging_target.join("head-rendered.html");
    let temp_before = staging_target.join("before-content-rendered.html");
    fs::write(
        &temp_head,
        fs::read_to_string(&head_path)
            .map_err(|e| format!("failed reading {}: {e}", head_path.display()))?
            .replace("__DOCS_BASE_PATH__", base_path)
            .as_bytes(),
    )
    .map_err(|e| format!("failed writing {}: {e}", temp_head.display()))?;
    fs::write(
        &temp_before,
        fs::read_to_string(&before_path)
            .map_err(|e| format!("failed reading {}: {e}", before_path.display()))?
            .replace("__DOCS_BASE_PATH__", base_path)
            .as_bytes(),
    )
    .map_err(|e| format!("failed writing {}: {e}", temp_before.display()))?;

    let encoded_rustdocflags = encode_rustdocflags(&temp_head, &temp_before)?;

    let mut cargo = Command::new("cargo");
    if let Some(dir) = build_dir {
        cargo.env("CARGO_BUILD_BUILD_DIR", dir);
    }
    let status = cargo
        .args([
            "doc",
            "--workspace",
            "--lib",
            "--exclude",
            "xtask",
            "--exclude",
            "hpm-fork-proofs",
            "--exclude",
            "hpm-examples",
            "--no-deps",
            "--locked",
            "--target-dir",
        ])
        .arg(&staging_target)
        .env_remove("RUSTDOCFLAGS")
        .env("CARGO_ENCODED_RUSTDOCFLAGS", encoded_rustdocflags)
        .current_dir(workspace_root)
        .status()
        .map_err(|e| format!("failed spawning cargo doc: {e}"))?;
    if !status.success() {
        return Err(format!("cargo doc failed with status {status}"));
    }

    let doc = staging_target.join("doc");
    if build_dir.is_some() && !doc.join("hpm_kernel/index.html").is_file() {
        return Err(String::from("cargo doc did not produce the kernel index"));
    }
    Ok(doc)
}

fn build_and_mount_rustdoc(
    workspace_root: &Path,
    dist_public: &Path,
    base_path: &str,
    cache_deps: cache::Mode,
) -> Result<Vec<String>, String> {
    let staged_doc = cache::build(workspace_root, cache_deps, |dir| {
        stage_rustdoc(workspace_root, base_path, dir)
    })?;
    let dest_rustdoc = dist_public.join("rustdoc");
    if dest_rustdoc.exists() {
        fs::remove_dir_all(&dest_rustdoc)
            .map_err(|e| format!("failed clearing {}: {e}", dest_rustdoc.display()))?;
    }
    mount_staged_dir(&staged_doc, &dest_rustdoc)?;

    // Discover documented crate directories in staged rustdoc.
    let mut crate_idents = Vec::new();
    let entries = fs::read_dir(&dest_rustdoc)
        .map_err(|e| format!("failed reading {}: {e}", dest_rustdoc.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("dir entry error: {e}"))?;
        let path = entry.path();
        if path.is_dir() && path.join("index.html").is_file() {
            let ident = entry.file_name().to_string_lossy().into_owned();
            if ident.starts_with("hpm_") {
                crate_idents.push(ident);
            }
        }
    }
    crate_idents.sort();

    let palette = super::theme::load_palette(workspace_root)?;
    let bar_css = super::theme::rustdoc_bar_css(&palette)?;
    let index_html = render_rustdoc_index_html(&crate_idents, base_path, &bar_css);
    fs::write(dest_rustdoc.join("index.html"), index_html.as_bytes())
        .map_err(|e| format!("failed writing /rustdoc/index.html: {e}"))?;

    Ok(crate_idents)
}

/// The static `/rustdoc/index.html`. `bar_css` declares the rustdoc bar colours (generated from
/// the Glacier Ledger palette), and every colour on the page uses them.
fn render_rustdoc_index_html(crate_idents: &[String], base_path: &str, bar_css: &str) -> String {
    let mut items = String::new();
    for ident in crate_idents {
        let crate_name = ident.replace('_', "-");
        let _ = writeln!(
            items,
            "      <li><a href=\"./{ident}/index.html\"><code>{crate_name}</code></a></li>"
        );
    }
    format!(
        "<!doctype html>\n\
         <html lang=\"en\">\n\
         <head>\n\
           <meta charset=\"utf-8\">\n\
           <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n\
           <title>HPM Rustdoc — Workspace Crate API Reference</title>\n\
           <style>\n\
         {bar_css}\
             body {{ font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; margin: 0; background: var(--hpm-bar-bg); color: var(--hpm-bar-fg); line-height: 1.6; }}\n\
             header {{ border-bottom: 1px solid var(--hpm-bar-border); padding: 14px 24px; display: flex; gap: 18px; align-items: center; flex-wrap: wrap; }}\n\
             header a {{ text-decoration: none; font-weight: 600; color: inherit; }}\n\
             main {{ max-width: 920px; margin: 36px auto; padding: 0 24px; }}\n\
             ul {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(220px, 1fr)); gap: 12px; list-style: none; padding: 0; }}\n\
             li {{ border: 1px solid var(--hpm-bar-border); border-radius: 6px; padding: 12px 14px; }}\n\
             li a {{ text-decoration: none; color: var(--hpm-bar-accent); font-weight: 600; }}\n\
             li a:hover {{ text-decoration: underline; }}\n\
           </style>\n\
         </head>\n\
         <body>\n\
           <header>\n\
             <a href=\"{base_path}/\">← HPM Docs</a>\n\
             <a href=\"{base_path}/reference/crates\">Crate DAG &amp; Guide</a>\n\
             <a href=\"{base_path}/llms.txt\">llms.txt</a>\n\
           </header>\n\
           <main>\n\
             <h1>HCL Position Manager — Rustdoc API Reference</h1>\n\
             <p>Built on stable <code>rustc 1.100.0</code> with <code>-D warnings -D rustdoc::broken_intra_doc_links -D rustdoc::private_intra_doc_links</code>. Covers 18 library crates plus <code>hpm-cli</code> (excluding test-only <code>hpm-fork-proofs</code>, <code>hpm-examples</code>, and <code>xtask</code>). Zero first-party <code>dyn</code> traits.</p>\n\
             <ul>\n\
         {items}\
             </ul>\n\
           </main>\n\
         </body>\n\
         </html>\n"
    )
}

struct MirrorJob {
    order_idx: usize,
    src_path: PathBuf,
    rel_str: String,
}

fn fill_dest_path(
    buf: &mut PathBuf,
    dist_public: &Path,
    assets_md: &Path,
    src_path: &Path,
) -> Result<(), String> {
    let rel = src_path
        .strip_prefix(assets_md)
        .map_err(|e| format!("strip_prefix error: {e}"))?;
    buf.clear();
    buf.push(dist_public);
    buf.push(rel);
    Ok(())
}

fn validate_mirror_job(
    job: &MirrorJob,
    dist_public: &Path,
    assets_md: &Path,
    dest_buf: &mut PathBuf,
) -> Result<String, (usize, String)> {
    let content = fs::read_to_string(&job.src_path).map_err(|e| {
        (
            job.order_idx,
            format!("failed reading {}: {e}", job.src_path.display()),
        )
    })?;
    if content.contains("[!include") {
        return Err((
            job.order_idx,
            format!(
                "unexpanded `[!include` directive remained in assets/md/{}",
                job.rel_str
            ),
        ));
    }
    fill_dest_path(dest_buf, dist_public, assets_md, &job.src_path)
        .map_err(|e| (job.order_idx, e))?;
    if dest_buf.exists() {
        return Err((
            job.order_idx,
            format!(
                "root .md mirror collision detected at {}",
                dest_buf.display()
            ),
        ));
    }
    Ok(content)
}

type MirrorWorkerOutcome = Result<Vec<(usize, String)>, (usize, String)>;

/// One-shot lock-free rendezvous gate that tolerates partial thread-spawn failure without
/// deadlocking (the main thread completes all spawns and cancellations before arriving itself).
struct SyncGate {
    arrived: AtomicUsize,
    expected: AtomicUsize,
}

impl SyncGate {
    const fn new(expected: usize) -> Self {
        Self {
            arrived: AtomicUsize::new(0),
            expected: AtomicUsize::new(expected),
        }
    }

    fn cancel_unspawned(&self) {
        self.expected.fetch_sub(1, Ordering::AcqRel);
    }

    /// Waits until all active participants arrive; returns `true` for the single leader (`prev == 0`).
    fn arrive_and_wait(&self) -> bool {
        let prev = self.arrived.fetch_add(1, Ordering::AcqRel);
        while self.arrived.load(Ordering::Acquire) < self.expected.load(Ordering::Acquire) {
            thread::yield_now();
        }
        prev == 0
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "single-scope gate-synchronized parallel markdown mirror preserving sorted error priority and zero partial writes"
)]
fn mirror_markdown_files(dist_public: &Path) -> Result<BTreeMap<String, String>, String> {
    let assets_md = dist_public.join("assets/md");
    if !assets_md.is_dir() {
        return Err(format!(
            "Vocs did not emit {} — ensure `markdown.output` is enabled in vocs.config.ts",
            assets_md.display()
        ));
    }

    let mut md_paths = Vec::new();
    collect_all_files(&assets_md, &mut md_paths)?;
    md_paths.retain(|p| p.extension().and_then(|e| e.to_str()) == Some("md"));
    md_paths.sort();

    let mut jobs = Vec::with_capacity(md_paths.len());
    let mut unique_rel_parents: BTreeSet<PathBuf> = BTreeSet::new();
    for (order_idx, src_path) in md_paths.into_iter().enumerate() {
        let rel = src_path
            .strip_prefix(&assets_md)
            .map_err(|e| format!("strip_prefix error: {e}"))?;
        if let Some(parent) = rel.parent()
            && !parent.as_os_str().is_empty()
            && !unique_rel_parents.contains(parent)
        {
            unique_rel_parents.insert(parent.to_path_buf());
        }
        let rel_lossy = rel.to_string_lossy();
        let rel_str = if rel_lossy.contains('\\') {
            rel_lossy.replace('\\', "/")
        } else {
            rel_lossy.into_owned()
        };
        jobs.push(MirrorJob {
            order_idx,
            src_path,
            rel_str,
        });
    }

    let dest_cap = dist_public.as_os_str().len().saturating_add(128);
    let workers = thread::available_parallelism()
        .map_or(1, usize::from)
        .min(8)
        .min(jobs.len().div_ceil(12).max(1));

    if workers <= 1 {
        let mut dest_buf = PathBuf::with_capacity(dest_cap);
        let mut contents = Vec::with_capacity(jobs.len());
        for job in &jobs {
            contents.push(
                validate_mirror_job(job, dist_public, &assets_md, &mut dest_buf)
                    .map_err(|(_, e)| e)?,
            );
        }
        for rel_parent in &unique_rel_parents {
            dest_buf.clear();
            dest_buf.push(dist_public);
            dest_buf.push(rel_parent);
            fs::create_dir_all(&dest_buf)
                .map_err(|e| format!("failed creating {}: {e}", dest_buf.display()))?;
        }
        let mut mirrored = BTreeMap::new();
        for (job, content) in jobs.into_iter().zip(contents) {
            fill_dest_path(&mut dest_buf, dist_public, &assets_md, &job.src_path)?;
            fs::write(&dest_buf, content.as_bytes())
                .map_err(|e| format!("failed writing {}: {e}", dest_buf.display()))?;
            mirrored.insert(job.rel_str, content);
        }
        return Ok(mirrored);
    }

    // Single thread pool synchronized between Phase 1 (read + validate + collision check) and
    // Phase 2 (deduplicated mkdir + parallel write from the same L1/L2-hot thread).
    let jobs_ref = jobs.as_slice();
    let assets_md_ref = assets_md.as_path();
    let parents_ref = &unique_rel_parents;
    let chunk_size = jobs_ref.len().div_ceil(workers);
    let planned_workers = jobs_ref.len().div_ceil(chunk_size);
    let gate_after_read = SyncGate::new(planned_workers);
    let gate_after_mkdir = SyncGate::new(planned_workers);
    let phase1_failed = AtomicBool::new(false);
    let mkdir_failed = AtomicBool::new(false);

    let mkdir_err_slot: OnceLock<String> = OnceLock::new();
    let mkdir_err_ref = &mkdir_err_slot;
    let outcomes: Vec<MirrorWorkerOutcome> = thread::scope(|scope| {
        let run_ranges = |ranges: &[(usize, usize)]| -> MirrorWorkerOutcome {
            let total: usize = ranges.iter().map(|&(s, e)| e.saturating_sub(s)).sum();
            let mut local: Vec<(usize, String)> = Vec::with_capacity(total);
            let mut dest_buf = PathBuf::with_capacity(dest_cap);
            let mut first_err: Option<(usize, String)> = None;
            'outer: for &(start, end) in ranges {
                for job in jobs_ref.get(start..end).unwrap_or(&[]) {
                    match validate_mirror_job(job, dist_public, assets_md_ref, &mut dest_buf) {
                        Ok(content) => local.push((job.order_idx, content)),
                        Err(err) => {
                            phase1_failed.store(true, Ordering::Release);
                            first_err = Some(err);
                            break 'outer;
                        }
                    }
                }
            }
            let is_leader = gate_after_read.arrive_and_wait();
            if phase1_failed.load(Ordering::Acquire) {
                return first_err.map_or(Ok(Vec::new()), Err);
            }
            if is_leader {
                for rel_parent in parents_ref {
                    dest_buf.clear();
                    dest_buf.push(dist_public);
                    dest_buf.push(rel_parent);
                    if let Err(e) = fs::create_dir_all(&dest_buf) {
                        mkdir_failed.store(true, Ordering::Release);
                        let _ = mkdir_err_ref
                            .set(format!("failed creating {}: {e}", dest_buf.display()));
                        break;
                    }
                }
            }
            let _ = gate_after_mkdir.arrive_and_wait();
            if mkdir_failed.load(Ordering::Acquire) {
                return Ok(Vec::new());
            }
            for (idx, content) in &local {
                if let Some(job) = jobs_ref.get(*idx) {
                    fill_dest_path(&mut dest_buf, dist_public, assets_md_ref, &job.src_path)
                        .map_err(|e| (*idx, e))?;
                    if let Err(e) = fs::write(&dest_buf, content.as_bytes()) {
                        return Err((*idx, format!("failed writing {}: {e}", dest_buf.display())));
                    }
                }
            }
            Ok(local)
        };

        let mut handles = Vec::with_capacity(planned_workers.saturating_sub(1));
        let mut main_ranges = vec![(0, chunk_size.min(jobs_ref.len()))];
        for w in 1..planned_workers {
            let start = w.saturating_mul(chunk_size);
            let end = start.saturating_add(chunk_size).min(jobs_ref.len());
            if let Ok(h) =
                thread::Builder::new().spawn_scoped(scope, move || run_ranges(&[(start, end)]))
            {
                handles.push(h);
            } else {
                gate_after_read.cancel_unspawned();
                gate_after_mkdir.cancel_unspawned();
                main_ranges.push((start, end));
            }
        }

        let mut all = Vec::with_capacity(handles.len().saturating_add(1));
        all.push(run_ranges(&main_ranges));
        for h in handles {
            all.push(
                h.join()
                    .unwrap_or_else(|_| Err((usize::MAX, String::from("mirror worker panicked")))),
            );
        }
        all
    });
    let mkdir_err = mkdir_err_slot.into_inner();

    let mut outcomes = outcomes;
    let mut first_err_slot: Option<(usize, usize)> = None;
    for (slot_idx, res) in outcomes.iter().enumerate() {
        if let Err((order_idx, _)) = res
            && first_err_slot.is_none_or(|(_, cur_order)| *order_idx < cur_order)
        {
            first_err_slot = Some((slot_idx, *order_idx));
        }
    }
    if let Some((slot_idx, _)) = first_err_slot
        && let Err((_, msg)) = outcomes.swap_remove(slot_idx)
    {
        return Err(msg);
    }
    if let Some(msg) = mkdir_err {
        return Err(msg);
    }

    let mut mirrored = BTreeMap::new();
    for part in outcomes.into_iter().flatten() {
        for (idx, content) in part {
            if let Some(job) = jobs.get_mut(idx) {
                mirrored.insert(std::mem::take(&mut job.rel_str), content);
            }
        }
    }
    Ok(mirrored)
}

/// Counts `/llms.txt` quotes, computed from their sources so they cannot go stale.
#[derive(Clone, Copy, Debug)]
struct CorpusCounts {
    /// `DiagCode::ALL.len()`.
    diagnostics: usize,
    /// What `contracts/manifest.toml` pins.
    manifest: ManifestCounts,
    /// Live workspace crate count read from `crates-index.json`.
    crate_count: usize,
    /// Live first-party `pub trait` count read from `crates-index.json`.
    first_party_pub_traits: usize,
}

const HEX_LOWER: [u8; 16] = *b"0123456789abcdef";
const DEC_DIGITS_LUT: &[u8; 200] = b"00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";

#[inline]
const fn swar_has_json_special(w: u64) -> bool {
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    const CTRL_SUB: u64 = 0x2020_2020_2020_2020;
    const QUOTE_MASK: u64 = 0x2222_2222_2222_2222;
    const BS_MASK: u64 = 0x5C5C_5C5C_5C5C_5C5C;

    let has_ctrl = w.wrapping_sub(CTRL_SUB) & !w & HI;
    let xq = w ^ QUOTE_MASK;
    let has_quote = xq.wrapping_sub(LO) & !xq & HI;
    let xb = w ^ BS_MASK;
    let has_bs = xb.wrapping_sub(LO) & !xb & HI;
    (has_ctrl | has_quote | has_bs) != 0
}

fn push_usize_dec(out: &mut Vec<u8>, mut n: usize) {
    if n < 10 {
        out.push(b'0'.wrapping_add(u8::try_from(n).unwrap_or(0)));
        return;
    }
    let mut buf = [0u8; 20];
    let mut pos = buf.len();
    while n >= 100 {
        let pair = (n % 100).saturating_mul(2);
        n /= 100;
        if let (Some(&hi), Some(&lo)) = (DEC_DIGITS_LUT.get(pair), DEC_DIGITS_LUT.get(pair + 1)) {
            pos = pos.saturating_sub(2);
            if let Some(dst) = buf.get_mut(pos..pos.saturating_add(2)) {
                dst.copy_from_slice(&[hi, lo]);
            }
        }
    }
    if n >= 10 {
        let pair = n.saturating_mul(2);
        if let (Some(&hi), Some(&lo)) = (DEC_DIGITS_LUT.get(pair), DEC_DIGITS_LUT.get(pair + 1)) {
            pos = pos.saturating_sub(2);
            if let Some(dst) = buf.get_mut(pos..pos.saturating_add(2)) {
                dst.copy_from_slice(&[hi, lo]);
            }
        }
    } else {
        pos = pos.saturating_sub(1);
        if let Some(dst) = buf.get_mut(pos) {
            *dst = b'0'.wrapping_add(u8::try_from(n).unwrap_or(0));
        }
    }
    if let Some(slice) = buf.get(pos..) {
        out.extend_from_slice(slice);
    }
}

fn push_json_escaped_bytes(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        while let Some(chunk) = bytes.get(i..i.saturating_add(8)) {
            let Ok(arr) = <[u8; 8]>::try_from(chunk) else {
                break;
            };
            if swar_has_json_special(u64::from_ne_bytes(arr)) {
                break;
            }
            i = i.saturating_add(8);
        }
        let Some(&b) = bytes.get(i) else {
            break;
        };
        if b >= 0x20 && b != b'"' && b != b'\\' {
            i = i.saturating_add(1);
            continue;
        }
        if start < i
            && let Some(clean) = bytes.get(start..i)
        {
            out.extend_from_slice(clean);
        }
        match b {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            0x08 => out.extend_from_slice(b"\\b"),
            0x0C => out.extend_from_slice(b"\\f"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            ctrl => {
                let hi = HEX_LOWER
                    .get(usize::from(ctrl >> 4))
                    .copied()
                    .unwrap_or(b'0');
                let lo = HEX_LOWER
                    .get(usize::from(ctrl & 0x0F))
                    .copied()
                    .unwrap_or(b'0');
                out.extend_from_slice(&[b'\\', b'u', b'0', b'0', hi, lo]);
            }
        }
        i = i.saturating_add(1);
        start = i;
    }
    if start < bytes.len()
        && let Some(tail) = bytes.get(start..)
    {
        out.extend_from_slice(tail);
    }
}

fn skip_json_ws(bytes: &[u8], pos: &mut usize) {
    while let Some(&b) = bytes.get(*pos) {
        if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
            *pos = pos.saturating_add(1);
        } else {
            break;
        }
    }
}

fn scan_plain_json_str<'a>(raw: &'a str, pos: &mut usize) -> Option<&'a str> {
    let bytes = raw.as_bytes();
    if *bytes.get(*pos)? != b'"' {
        return None;
    }
    let start = pos.saturating_add(1);
    let mut i = start;
    while i < bytes.len() {
        while let Some(chunk) = bytes.get(i..i.saturating_add(8)) {
            let Ok(arr) = <[u8; 8]>::try_from(chunk) else {
                break;
            };
            if swar_has_json_special(u64::from_ne_bytes(arr)) {
                break;
            }
            i = i.saturating_add(8);
        }
        let &b = bytes.get(i)?;
        if b == b'"' {
            *pos = i.saturating_add(1);
            return raw.get(start..i);
        }
        if b < 0x20 || b == b'\\' {
            return None;
        }
        i = i.saturating_add(1);
    }
    None
}

fn skip_json_str_strict(bytes: &[u8], pos: &mut usize) -> Option<()> {
    if *bytes.get(*pos)? != b'"' {
        return None;
    }
    let mut i = pos.saturating_add(1);
    while i < bytes.len() {
        while let Some(chunk) = bytes.get(i..i.saturating_add(8)) {
            let Ok(arr) = <[u8; 8]>::try_from(chunk) else {
                break;
            };
            if swar_has_json_special(u64::from_ne_bytes(arr)) {
                break;
            }
            i = i.saturating_add(8);
        }
        let &b = bytes.get(i)?;
        if b == b'"' {
            *pos = i.saturating_add(1);
            return Some(());
        }
        if b == b'\\' {
            let &esc = bytes.get(i.saturating_add(1))?;
            if matches!(esc, b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') {
                i = i.saturating_add(2);
                continue;
            }
            return None;
        }
        if b < 0x20 {
            return None;
        }
        i = i.saturating_add(1);
    }
    None
}

fn parse_json_usize_strict(bytes: &[u8], pos: &mut usize) -> Option<usize> {
    let &first = bytes.get(*pos)?;
    if first == b'0' {
        let next_pos = pos.saturating_add(1);
        if bytes
            .get(next_pos)
            .is_some_and(|&b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E'))
        {
            return None;
        }
        *pos = next_pos;
        return Some(0);
    }
    if !matches!(first, b'1'..=b'9') {
        return None;
    }
    let mut val: u64 = u64::from(first.saturating_sub(b'0'));
    let mut i = pos.saturating_add(1);
    while let Some(&b) = bytes.get(i) {
        if b.is_ascii_digit() {
            val = val.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
            i = i.saturating_add(1);
        } else if matches!(b, b'.' | b'e' | b'E') {
            return None;
        } else {
            break;
        }
    }
    *pos = i;
    usize::try_from(val).ok()
}

fn skip_json_int_strict(bytes: &[u8], pos: &mut usize) -> Option<()> {
    let mut i = *pos;
    if bytes.get(i) == Some(&b'-') {
        i = i.saturating_add(1);
    }
    let &first = bytes.get(i)?;
    if first == b'0' {
        i = i.saturating_add(1);
        if bytes.get(i).is_some_and(u8::is_ascii_digit) {
            return None;
        }
    } else if matches!(first, b'1'..=b'9') {
        let mut digits = 1usize;
        i = i.saturating_add(1);
        while let Some(&b) = bytes.get(i) {
            if b.is_ascii_digit() {
                digits = digits.saturating_add(1);
                if digits > 18 {
                    return None;
                }
                i = i.saturating_add(1);
            } else {
                break;
            }
        }
    } else {
        return None;
    }
    if bytes
        .get(i)
        .is_some_and(|&b| matches!(b, b'.' | b'e' | b'E'))
    {
        return None;
    }
    *pos = i;
    Some(())
}

#[derive(Clone, Copy)]
enum JsonSkipState {
    Value,
    AfterValue,
    ObjKey,
}

fn skip_json_literal(bytes: &[u8], pos: &mut usize, lit: &[u8]) -> Option<()> {
    if bytes.get(*pos..pos.saturating_add(lit.len())) != Some(lit) {
        return None;
    }
    *pos = pos.saturating_add(lit.len());
    Some(())
}

fn skip_json_value_strict(bytes: &[u8], pos: &mut usize) -> Option<()> {
    let mut stack = [0u8; 64];
    let mut depth = 0usize;
    let mut state = JsonSkipState::Value;

    loop {
        match state {
            JsonSkipState::Value => {
                skip_json_ws(bytes, pos);
                match *bytes.get(*pos)? {
                    b'"' => {
                        skip_json_str_strict(bytes, pos)?;
                        state = JsonSkipState::AfterValue;
                    }
                    b'{' | b'[' => {
                        let is_obj = *bytes.get(*pos)? == b'{';
                        let close = if is_obj { b'}' } else { b']' };
                        *pos = pos.saturating_add(1);
                        skip_json_ws(bytes, pos);
                        if bytes.get(*pos) == Some(&close) {
                            *pos = pos.saturating_add(1);
                            state = JsonSkipState::AfterValue;
                        } else {
                            *stack.get_mut(depth)? = close;
                            depth = depth.saturating_add(1);
                            state = if is_obj {
                                JsonSkipState::ObjKey
                            } else {
                                JsonSkipState::Value
                            };
                        }
                    }
                    b't' => {
                        skip_json_literal(bytes, pos, b"true")?;
                        state = JsonSkipState::AfterValue;
                    }
                    b'f' => {
                        skip_json_literal(bytes, pos, b"false")?;
                        state = JsonSkipState::AfterValue;
                    }
                    b'n' => {
                        skip_json_literal(bytes, pos, b"null")?;
                        state = JsonSkipState::AfterValue;
                    }
                    b'-' | b'0'..=b'9' => {
                        skip_json_int_strict(bytes, pos)?;
                        state = JsonSkipState::AfterValue;
                    }
                    _ => return None,
                }
            }
            JsonSkipState::ObjKey => {
                skip_json_str_strict(bytes, pos)?;
                skip_json_ws(bytes, pos);
                if *bytes.get(*pos)? != b':' {
                    return None;
                }
                *pos = pos.saturating_add(1);
                state = JsonSkipState::Value;
            }
            JsonSkipState::AfterValue => {
                if depth == 0 {
                    return Some(());
                }
                skip_json_ws(bytes, pos);
                let close = *stack.get(depth.saturating_sub(1))?;
                let next = *bytes.get(*pos)?;
                if next == close {
                    *pos = pos.saturating_add(1);
                    depth = depth.saturating_sub(1);
                } else if next == b',' {
                    *pos = pos.saturating_add(1);
                    skip_json_ws(bytes, pos);
                    state = if close == b'}' {
                        JsonSkipState::ObjKey
                    } else {
                        JsonSkipState::Value
                    };
                } else {
                    return None;
                }
            }
        }
    }
}

/// Zero-DOM single-pass extractor for top-level `crate_count` and `first_party_pub_traits` in
/// `crates-index.json`, strictly validating the full document and returning `None` on any
/// non-canonical syntax, escape in a top-level key, duplicate target key, float/huge int, or
/// deep nesting so `parse_crates_index_counts_str` transparently falls back to `serde_json`.
fn try_scan_crates_index_counts(raw: &str) -> Option<(usize, usize)> {
    let bytes = raw.as_bytes();
    let mut pos = 0usize;
    skip_json_ws(bytes, &mut pos);
    if *bytes.get(pos)? != b'{' {
        return None;
    }
    pos = pos.saturating_add(1);
    skip_json_ws(bytes, &mut pos);

    let mut crate_count: Option<usize> = None;
    let mut pub_traits: Option<usize> = None;

    if bytes.get(pos) == Some(&b'}') {
        pos = pos.saturating_add(1);
    } else {
        loop {
            let key = scan_plain_json_str(raw, &mut pos)?;
            skip_json_ws(bytes, &mut pos);
            if *bytes.get(pos)? != b':' {
                return None;
            }
            pos = pos.saturating_add(1);
            skip_json_ws(bytes, &mut pos);
            match key {
                "crate_count" => {
                    if crate_count.is_some() {
                        return None;
                    }
                    crate_count = Some(parse_json_usize_strict(bytes, &mut pos)?);
                }
                "first_party_pub_traits" => {
                    if pub_traits.is_some() {
                        return None;
                    }
                    pub_traits = Some(parse_json_usize_strict(bytes, &mut pos)?);
                }
                _ => skip_json_value_strict(bytes, &mut pos)?,
            }
            skip_json_ws(bytes, &mut pos);
            match *bytes.get(pos)? {
                b',' => {
                    pos = pos.saturating_add(1);
                    skip_json_ws(bytes, &mut pos);
                }
                b'}' => {
                    pos = pos.saturating_add(1);
                    break;
                }
                _ => return None,
            }
        }
    }
    skip_json_ws(bytes, &mut pos);
    (pos == bytes.len()).then_some((crate_count.unwrap_or(0), pub_traits.unwrap_or(0)))
}

fn parse_crates_index_counts_str(raw: &str) -> (usize, usize) {
    if let Some(counts) = try_scan_crates_index_counts(raw) {
        return counts;
    }
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) else {
        return (0, 0);
    };
    let crates = val
        .get("crate_count")
        .and_then(serde_json::Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or(0);
    let traits = val
        .get("first_party_pub_traits")
        .and_then(serde_json::Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or(0);
    (crates, traits)
}

fn read_crates_index_counts(dist_public: &Path) -> (usize, usize) {
    let path = dist_public.join("data/crates-index.json");
    let Ok(raw) = fs::read_to_string(&path) else {
        return (0, 0);
    };
    parse_crates_index_counts_str(&raw)
}

/// Verifies `dist_public/llms-full.txt` contains no unexpanded `[!include` directive and
/// returns its approximate token count so Step 4 skips re-reading the file.
fn verify_llms_full_and_count_tokens(dist_public: &Path) -> Result<usize, String> {
    let llms_full_path = dist_public.join("llms-full.txt");
    if !llms_full_path.is_file() {
        return Ok(0);
    }
    let llms_full = fs::read_to_string(&llms_full_path)
        .map_err(|e| format!("failed reading llms-full.txt: {e}"))?;
    if llms_full.contains("[!include") {
        return Err(String::from(
            "unexpanded `[!include` directive detected inside dist/public/llms-full.txt",
        ));
    }
    Ok(approx_tokens(&llms_full))
}

/// Streams `path` through a fixed stack buffer to verify valid UTF-8 and compute
/// `approx_tokens` (`len.div_ceil(4)`), returning `0` on missing/unreadable/non-UTF-8 files
/// identically to `fs::read_to_string` without any heap buffer allocation.
fn stream_llms_full_tokens(path: &Path) -> usize {
    const STREAM_CHUNK_BYTES: usize = 16_000;
    if !path.is_file() {
        return 0;
    }
    let Ok(mut file) = File::open(path) else {
        return 0;
    };
    let mut buf = [0_u8; STREAM_CHUNK_BYTES];
    let mut carry = 0_usize;
    let mut total_bytes = 0_usize;
    loop {
        let Some(dst) = buf.get_mut(carry..) else {
            return 0;
        };
        let n = match file.read(dst) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return 0,
        };
        total_bytes = total_bytes.saturating_add(n);
        let filled = carry.saturating_add(n);
        let Some(chunk) = buf.get(..filled) else {
            return 0;
        };
        match std::str::from_utf8(chunk) {
            Ok(_) => carry = 0,
            Err(err) => {
                if err.error_len().is_some() {
                    return 0;
                }
                let valid = err.valid_up_to();
                let rem = filled.saturating_sub(valid);
                if rem > 3 {
                    return 0;
                }
                buf.copy_within(valid..filled, 0);
                carry = rem;
            }
        }
    }
    if carry != 0 {
        return 0;
    }
    total_bytes.div_ceil(4)
}

/// Writes all slices in `slices` via `write_vectored` until completely drained.
fn write_all_vectored(file: &mut File, mut slices: &mut [IoSlice<'_>]) -> std::io::Result<()> {
    IoSlice::advance_slices(&mut slices, 0);
    while !slices.is_empty() {
        match file.write_vectored(slices) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "write_vectored wrote 0 bytes",
                ));
            }
            Ok(n) => IoSlice::advance_slices(&mut slices, n),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Writes one topic shard directly from borrowed Markdown slices via `write_vectored` (`writev`)
/// with zero intermediate multi-MB heap concatenation, returning its exact token count.
fn write_llms_shard(
    dist_public: &Path,
    canonical_prefix: &str,
    filename: &str,
    title: &str,
    items: &[(&str, &str)],
    exact_bytes: usize,
) -> Result<usize, String> {
    const HEADER_MID: &[u8] =
        b"> Topic-sharded agent bundle assembled from canonical rendered Markdown at `";
    const HEADER_END: &[u8] = b"`.\n\n";
    const SRC_OPEN: &[u8] = b"\n---\n<!-- source: ";
    const SRC_CLOSE: &[u8] = b" -->\n\n";

    let mut file = File::create(dist_public.join(filename))
        .map_err(|e| format!("failed writing {filename}: {e}"))?;
    let mut batch: [IoSlice<'_>; 64] = [IoSlice::new(b""); 64];
    let mut count = 0_usize;
    let flush =
        |file: &mut File, batch: &mut [IoSlice<'_>; 64], count: &mut usize| -> Result<(), String> {
            if *count > 0 {
                if let Some(active) = batch.get_mut(..*count) {
                    write_all_vectored(file, active)
                        .map_err(|e| format!("failed writing {filename}: {e}"))?;
                }
                *count = 0;
            }
            Ok(())
        };

    let prefix_bytes = canonical_prefix.as_bytes();
    let header_slices: [&[u8]; 6] = [
        b"# ",
        title.as_bytes(),
        b"\n\n",
        HEADER_MID,
        prefix_bytes,
        HEADER_END,
    ];
    for s in header_slices {
        if count == batch.len() {
            flush(&mut file, &mut batch, &mut count)?;
        }
        if let Some(slot) = batch.get_mut(count) {
            *slot = IoSlice::new(s);
            count = count.saturating_add(1);
        }
    }
    for &(rel_path, content) in items {
        if count.saturating_add(7) > batch.len() {
            flush(&mut file, &mut batch, &mut count)?;
        }
        let parts: [&[u8]; 7] = [
            SRC_OPEN,
            prefix_bytes,
            b"/",
            rel_path.as_bytes(),
            SRC_CLOSE,
            content.as_bytes(),
            b"\n",
        ];
        for p in parts {
            if let Some(slot) = batch.get_mut(count) {
                *slot = IoSlice::new(p);
                count = count.saturating_add(1);
            }
        }
    }
    flush(&mut file, &mut batch, &mut count)?;
    Ok(exact_bytes.div_ceil(4))
}

#[cfg(test)]
fn emit_llms_files(
    dist_public: &Path,
    canonical_prefix: &str,
    md_mirrors: &BTreeMap<String, String>,
    counts: CorpusCounts,
) -> Result<usize, String> {
    emit_llms_files_inner(dist_public, canonical_prefix, md_mirrors, counts, None)
}

#[expect(
    clippy::too_many_lines,
    reason = "emits curated llms.txt task router plus 4 topic shards from Vocs assets/md"
)]
fn emit_llms_files_inner(
    dist_public: &Path,
    canonical_prefix: &str,
    md_mirrors: &BTreeMap<String, String>,
    counts: CorpusCounts,
    precomputed_llms_full_tok: Option<usize>,
) -> Result<usize, String> {
    // 1. Build topic-sharded bundles directly from Vocs's rendered assets/md/
    const SHARDS: [(&str, &str, &[&str]); 4] = [
        (
            "llms-cli.txt",
            "HPM CLI, Glacier Ledger Web UI & Deployment Bundle",
            &[
                "guides/getting-started",
                "guides/cli",
                "guides/web-ui",
                "guides/deployment",
                "reference/cli",
            ],
        ),
        (
            "llms-hcl.txt",
            "HPM HCL2 Language, Compiler, Builtins & Diagnostics Bundle",
            &["guides/hcl", "reference/hcl"],
        ),
        (
            "llms-protocols.txt",
            "HPM ADR-025 Protocols, Custom Authoring & Remote Git HCL Bundle",
            &[
                "guides/protocols",
                "guides/custom-protocol",
                "guides/remote-hcl",
                "reference/protocols",
            ],
        ),
        (
            "llms-crates.txt",
            "HPM Rust Crates SDK & Zero-Dyn Extensibility Bundle",
            &["guides/rust-sdk", "reference/crates"],
        ),
    ];

    // Single pass over `md_mirrors` computes exact byte capacities and borrows entries per shard.
    let prefix_len = canonical_prefix.len();
    let header_base = 2_usize
        .saturating_add(2)
        .saturating_add(76)
        .saturating_add(prefix_len)
        .saturating_add(4);
    let entry_overhead = 18_usize
        .saturating_add(prefix_len)
        .saturating_add(1)
        .saturating_add(6)
        .saturating_add(1);
    let [s0, s1, s2, s3] = SHARDS;
    let mut shard_caps: [usize; 4] = [
        header_base.saturating_add(s0.1.len()),
        header_base.saturating_add(s1.1.len()),
        header_base.saturating_add(s2.1.len()),
        header_base.saturating_add(s3.1.len()),
    ];
    let shard_hint = md_mirrors.len().div_ceil(4);
    let mut shard_items: [Vec<(&str, &str)>; 4] = [
        Vec::with_capacity(shard_hint),
        Vec::with_capacity(shard_hint),
        Vec::with_capacity(shard_hint),
        Vec::with_capacity(shard_hint),
    ];
    for (rel_path, content) in md_mirrors {
        let rel_str = rel_path.as_str();
        let entry_bytes = entry_overhead
            .saturating_add(rel_str.len())
            .saturating_add(content.len());
        for (idx, (_, _, prefixes)) in SHARDS.iter().enumerate() {
            if prefixes.iter().any(|p| rel_str.starts_with(p)) {
                if let Some(items) = shard_items.get_mut(idx) {
                    items.push((rel_str, content.as_str()));
                }
                if let Some(cap) = shard_caps.get_mut(idx) {
                    *cap = cap.saturating_add(entry_bytes);
                }
            }
        }
    }

    let llms_full_path = dist_public.join("llms-full.txt");
    let [items0, items1, items2, items3] = shard_items;
    let [cap0, cap1, cap2, cap3] = shard_caps;

    // Assemble & write all 4 shards concurrently alongside streaming `llms-full.txt` token count.
    let (tok0, tok1, tok2, tok3, llms_full_tok) = thread::scope(|scope| {
        let h1 = thread::Builder::new()
            .spawn_scoped(scope, || {
                write_llms_shard(dist_public, canonical_prefix, s1.0, s1.1, &items1, cap1)
            })
            .ok();
        let h2 = thread::Builder::new()
            .spawn_scoped(scope, || {
                write_llms_shard(dist_public, canonical_prefix, s2.0, s2.1, &items2, cap2)
            })
            .ok();
        let h3 = thread::Builder::new()
            .spawn_scoped(scope, || {
                write_llms_shard(dist_public, canonical_prefix, s3.0, s3.1, &items3, cap3)
            })
            .ok();
        let h_full = if precomputed_llms_full_tok.is_none() {
            thread::Builder::new()
                .spawn_scoped(scope, || stream_llms_full_tokens(&llms_full_path))
                .ok()
        } else {
            None
        };

        let r0 = write_llms_shard(dist_public, canonical_prefix, s0.0, s0.1, &items0, cap0);
        let r1 = h1.map_or_else(
            || write_llms_shard(dist_public, canonical_prefix, s1.0, s1.1, &items1, cap1),
            |h| {
                h.join()
                    .unwrap_or_else(|_| Err(String::from("llms shard 1 worker panicked")))
            },
        );
        let r2 = h2.map_or_else(
            || write_llms_shard(dist_public, canonical_prefix, s2.0, s2.1, &items2, cap2),
            |h| {
                h.join()
                    .unwrap_or_else(|_| Err(String::from("llms shard 2 worker panicked")))
            },
        );
        let r3 = h3.map_or_else(
            || write_llms_shard(dist_public, canonical_prefix, s3.0, s3.1, &items3, cap3),
            |h| {
                h.join()
                    .unwrap_or_else(|_| Err(String::from("llms shard 3 worker panicked")))
            },
        );
        let full_tok = precomputed_llms_full_tok.unwrap_or_else(|| {
            h_full.map_or_else(
                || stream_llms_full_tokens(&llms_full_path),
                |h| h.join().unwrap_or(0),
            )
        });
        (r0, r1, r2, r3, full_tok)
    });

    let cli_t = tok0?;
    let hcl_t = tok1?;
    let proto_t = tok2?;
    let crate_t = tok3?;

    // 2. Curated llmstxt.org-compliant /llms.txt (strict cap <= 4,000 tokens)
    let mut llms = String::with_capacity(6144);
    let _ = writeln!(
        llms,
        "# HCL Position Manager (`hpm`)\n\n\
         > Local-first, zero-custody, zero-`dyn` Rust DeFi strategy compiler, 5-pass Flow DAG optimizer, 5-stage convex router, local REVM 43 simulator, and Glacier Ledger web workbench.\n\n\
         ## Core Non-Negotiable Invariants\n\
         - **Zero key custody (`INV-CLI-06`):** `hpm serve` and `apps/web` never accept private keys, mnemonics, or passphrases; `/v1/execute` exports unsigned EIP-1559 payloads verified against `ExecutionId` + `approval_digest`.\n\
         - **Strictly RPC-only (`ADR-001` / `INV-CLI-04`):** Zero third-party indexer, analytics, or external simulation HTTP APIs; all state reads go through eRPC / JSON-RPC pinned to EIP-1898 `block_hash`.\n\
         - **Zero-`dyn` static dispatch:** {pub_traits} first-party `pub trait`s across {crate_count} crates (zero `dyn Trait`); zero floats in financial/HCL math; zero `unsafe`.\n\
         - **Honest surface boundaries:** Production UIs are `hpm` CLI (11 subcommands) and Glacier Ledger Web UI (6 routes) — no TUI exists today. Native remote Git HCL fetching is planned roadmap (`E8001` today); use Git submodules/vendoring + `protocols/manifest.toml` SHA-256 pins today.\n\n\
         ## Task Routing Table (Fetch Minimal Context First)\n\n\
         | Agent Task | Best Entrypoint(s) |\n\
         | :--- | :--- |\n\
         | Run CLI / simulate / export unsigned EIP-1559 | {canonical_prefix}/guides/cli.md · {canonical_prefix}/data/commands.json · {canonical_prefix}/llms-cli.txt (~{cli_t} tok) |\n\
         | Author or debug `.hcl` strategy / diagnostics | {canonical_prefix}/guides/hcl.md · {canonical_prefix}/schemas/hcl.schema.json · {canonical_prefix}/schemas/diagnostics.json · {canonical_prefix}/llms-hcl.txt (~{hcl_t} tok) |\n\
         | Author custom protocol / inspect ADR-025 catalog | {canonical_prefix}/guides/custom-protocol.md · {canonical_prefix}/guides/remote-hcl.md · {canonical_prefix}/schemas/protocols-catalog.json · {canonical_prefix}/llms-protocols.txt (~{proto_t} tok) |\n\
         | Integrate Rust crates / extend static-dispatch SDK | {canonical_prefix}/guides/rust-sdk.md · {canonical_prefix}/data/crates-index.json · {canonical_prefix}/rustdoc/index.html · {canonical_prefix}/llms-crates.txt (~{crate_t} tok) |\n\
         | Call `hpm serve` HTTP / SSE / WebSocket API | {canonical_prefix}/data/openapi.json · {canonical_prefix}/api.md |\n\
         | Enumerate all docs & SHA-256 inventory | {canonical_prefix}/docs-manifest.json |\n\n\
         ## Guides (Raw Markdown Mirrors)\n\
         - [Getting Started & Safety Model]({canonical_prefix}/guides/getting-started.md): Offline quickstart, dual valuation, and approval tiers.\n\
         - [CLI Operator Guide]({canonical_prefix}/guides/cli.md): 11 subcommands, 6-Zone Safety Screen, signing custody, and recipes.\n\
         - [Glacier Ledger Web UI]({canonical_prefix}/guides/web-ui.md): All 6 Next.js routes, `X-HPM-Session` auth, and EIP-1559 receipt verification.\n\
         - [HCL Language & Compiler]({canonical_prefix}/guides/hcl.md): 3-stage compilation, 19 pure Stage-0 builtins, Modes A/B/C, and {diagnostics} diagnostics.\n\
         - [Built-in Protocols (ADR-025)]({canonical_prefix}/guides/protocols.md): 35 modules, 58 protocols, 130 verified bindings, and receipt composition.\n\
         - [Authoring a Custom Protocol]({canonical_prefix}/guides/custom-protocol.md): Zero-Rust ERC-4626 walkthrough, `RegistryOnly`, and Rust math boundary.\n\
         - [Remote Git HCL Modules]({canonical_prefix}/guides/remote-hcl.md): Supported Today (submodules/vendoring + SHA-256) vs Planned Roadmap (`hpm.lock.toml`).\n\
         - [Rust Crates SDK & Extensibility]({canonical_prefix}/guides/rust-sdk.md): 6 real static-dispatch extension points + 6 compiled examples.\n\
         - [Agent Quickstart]({canonical_prefix}/guides/agents.md): Machine-readable endpoints, schemas, and token-budgeted consumption.\n\
         - [Deployment & eRPC Quorum]({canonical_prefix}/guides/deployment.md): Rootless Docker, Helm, K8s PodSecurity restricted, and 2-of-2/2-of-3 eRPC consensus.\n\n\
         ## Machine-Readable Data & Schemas\n\
         - [OpenAPI 3.1.0 Spec]({canonical_prefix}/data/openapi.json): Canonical byte-identical HTTP API spec (18 routes).\n\
         - [CLI Command Tree JSON]({canonical_prefix}/data/commands.json): Complete `clap` flags, env vars, exit codes, and defaults.\n\
         - [Workspace Crates API Index]({canonical_prefix}/data/crates-index.json): Compact `cargo metadata` + `syn` index for all {crate_count} crates.\n\
         - [HCL JSON Schema]({canonical_prefix}/schemas/hcl.schema.json): Blocks, actions, attributes, 19 builtins, and limits.\n\
         - [Diagnostics Catalog JSON]({canonical_prefix}/schemas/diagnostics.json): All {diagnostics} `DiagCode` entries.\n\
         - [Protocols Catalog JSON]({canonical_prefix}/schemas/protocols-catalog.json): All 35 ADR-025 modules and SHA-256 pins.\n\
         - [Contracts Manifest JSON]({canonical_prefix}/schemas/contracts-manifest.json): All {contracts} pinned contracts ({predicted} predicted, not yet deployed) and {abis} ABIs.\n\
         - [Docs Inventory Manifest]({canonical_prefix}/docs-manifest.json): SHA-256, bytes, and approximate token counts for every asset.\n\n\
         ## Optional\n\
         - [Full Concatenated Corpus]({canonical_prefix}/llms-full.txt): Complete site Markdown (~{llms_full_tok} tokens; prefer topic shards above to preserve context window).\n\
         - [Rustdoc API Reference]({canonical_prefix}/rustdoc/index.html): Full stable `rustc 1.100.0` HTML crate documentation.",
        diagnostics = counts.diagnostics,
        contracts = counts.manifest.contracts,
        predicted = counts.manifest.predicted,
        abis = counts.manifest.abis,
        crate_count = counts.crate_count,
        pub_traits = counts.first_party_pub_traits,
    );

    let tokens = approx_tokens(&llms);
    if tokens > MAX_LLMS_TXT_TOKENS {
        return Err(format!(
            "/llms.txt exceeded strict {MAX_LLMS_TXT_TOKENS}-token budget: ~{tokens} tokens"
        ));
    }

    fs::write(dist_public.join("llms.txt"), llms.as_bytes())
        .map_err(|e| format!("failed writing dist/public/llms.txt: {e}"))?;

    Ok(tokens)
}

struct ManifestTarget {
    order_idx: usize,
    path: PathBuf,
    rel: String,
    kind: &'static str,
}

struct HashedManifestEntry {
    order_idx: usize,
    rel: String,
    kind: &'static str,
    bytes: usize,
    sha256: String,
}

type WorkerManifestResult = Result<Vec<HashedManifestEntry>, (usize, String)>;

fn collect_manifest_targets(dist_public: &Path) -> Result<Vec<(u64, ManifestTarget)>, String> {
    let mut all_files = Vec::new();
    let mut skipped_rustdoc_dir = false;
    collect_files_pruning_top_dirs(
        dist_public,
        &["rustdoc", "assets", "RSC"],
        &mut all_files,
        &mut |name| {
            if name == "rustdoc" {
                skipped_rustdoc_dir = true;
            }
        },
    )?;
    if skipped_rustdoc_dir {
        let rustdoc_index = dist_public.join("rustdoc/index.html");
        match fs::symlink_metadata(&rustdoc_index) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "symlink forbidden in built docs output: {}",
                        rustdoc_index.display()
                    ));
                }
                if meta.file_type().is_file() {
                    all_files.push((rustdoc_index, meta.len()));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!("metadata {}: {e}", rustdoc_index.display()));
            }
        }
    }
    all_files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut eligible = Vec::new();
    for (path, size) in all_files {
        let rel = path
            .strip_prefix(dist_public)
            .map_err(|e| format!("strip_prefix failed: {e}"))?;
        let rel_str = rel.to_string_lossy().replace('\\', "/");

        // Index key public endpoints (skip noisy static chunk/font/RSC/404 internals except rustdoc/index.html).
        if rel_str.starts_with("assets/")
            || rel_str.starts_with("RSC/")
            || (rel_str.starts_with("rustdoc/") && rel_str != "rustdoc/index.html")
        {
            continue;
        }
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        let kind = match ext {
            "html" => "html",
            "md" => "markdown",
            "json" => "json",
            "txt" => "llms_bundle",
            _ => continue,
        };
        if rel_str == "docs-manifest.json"
            || rel_str == "404.html"
            || rel_str.starts_with("404.")
            || rel_str.starts_with("404/")
            || rel_str.starts_with("_root.")
            || rel_str.contains("/404.")
        {
            continue;
        }
        let order_idx = eligible.len();
        eligible.push((
            size.max(1),
            ManifestTarget {
                order_idx,
                path,
                rel: rel_str,
                kind,
            },
        ));
    }
    Ok(eligible)
}

fn hash_manifest_targets(
    eligible: Vec<(u64, ManifestTarget)>,
) -> Result<Vec<HashedManifestEntry>, String> {
    let workers = thread::available_parallelism()
        .map_or(1, usize::from)
        .min(MAX_WORKERS)
        .min(eligible.len().max(1));

    let mut hashed = Vec::with_capacity(eligible.len());
    if workers <= 1 {
        for (_, target) in eligible {
            let bytes = fs::read(&target.path)
                .map_err(|e| format!("failed reading {}: {e}", target.path.display()))?;
            hashed.push(HashedManifestEntry {
                order_idx: target.order_idx,
                rel: target.rel,
                kind: target.kind,
                bytes: bytes.len(),
                sha256: sha256_hex(&bytes),
            });
        }
        return Ok(hashed);
    }

    let buckets = lpt_buckets(eligible, workers);
    let results: Vec<WorkerManifestResult> = thread::scope(|scope| {
        let mut handles = Vec::with_capacity(buckets.len());
        for bucket in buckets {
            handles.push(scope.spawn(move || {
                let mut local = Vec::with_capacity(bucket.len());
                for target in bucket {
                    let bytes = fs::read(&target.path).map_err(|e| {
                        (
                            target.order_idx,
                            format!("failed reading {}: {e}", target.path.display()),
                        )
                    })?;
                    local.push(HashedManifestEntry {
                        order_idx: target.order_idx,
                        rel: target.rel,
                        kind: target.kind,
                        bytes: bytes.len(),
                        sha256: sha256_hex(&bytes),
                    });
                }
                Ok(local)
            }));
        }
        let mut out = Vec::with_capacity(handles.len());
        for handle in handles {
            out.push(handle.join().unwrap_or_else(|_| {
                Err((usize::MAX, String::from("manifest hash worker panicked")))
            }));
        }
        out
    });

    let mut first_error: Option<(usize, String)> = None;
    for res in results {
        match res {
            Ok(local) => hashed.extend(local),
            Err(err) => {
                if first_error.as_ref().is_none_or(|cur| err.0 < cur.0) {
                    first_error = Some(err);
                }
            }
        }
    }
    if let Some((_, err)) = first_error {
        return Err(err);
    }
    hashed.sort_by_key(|entry| entry.order_idx);
    Ok(hashed)
}

fn format_docs_manifest_json(
    canonical_prefix: &str,
    git_sha: &str,
    entries: &[HashedManifestEntry],
) -> Vec<u8> {
    let prefix_len = canonical_prefix.len();
    let entries_cap: usize = entries
        .iter()
        .map(|entry| {
            entry
                .rel
                .len()
                .saturating_mul(2)
                .saturating_add(entry.kind.len())
                .saturating_add(entry.sha256.len())
                .saturating_add(prefix_len)
                .saturating_add(168)
        })
        .sum();
    let cap = entries_cap
        .saturating_add(prefix_len)
        .saturating_add(git_sha.len())
        .saturating_add(hpm_domain::SCHEMA_VERSION.len())
        .saturating_add(160);
    let mut out = Vec::with_capacity(cap);

    if entries.is_empty() {
        out.extend_from_slice(b"{\n  \"entries\": [],\n");
    } else {
        out.extend_from_slice(b"{\n  \"entries\": [\n");
        for (idx, entry) in entries.iter().enumerate() {
            if idx > 0 {
                out.extend_from_slice(b",\n");
            }
            out.extend_from_slice(b"    {\n      \"approx_tokens\": ");
            push_usize_dec(&mut out, entry.bytes.div_ceil(4));
            out.extend_from_slice(b",\n      \"bytes\": ");
            push_usize_dec(&mut out, entry.bytes);
            out.extend_from_slice(b",\n      \"kind\": \"");
            push_json_escaped_bytes(&mut out, entry.kind);
            out.extend_from_slice(b"\",\n      \"path\": \"/");
            push_json_escaped_bytes(&mut out, &entry.rel);
            out.extend_from_slice(b"\",\n      \"sha256\": \"");
            push_json_escaped_bytes(&mut out, &entry.sha256);
            out.extend_from_slice(b"\",\n      \"url\": \"");
            push_json_escaped_bytes(&mut out, canonical_prefix);
            out.push(b'/');
            push_json_escaped_bytes(&mut out, &entry.rel);
            out.extend_from_slice(b"\"\n    }");
        }
        out.extend_from_slice(b"\n  ],\n");
    }

    out.extend_from_slice(b"  \"entry_count\": ");
    push_usize_dec(&mut out, entries.len());
    out.extend_from_slice(b",\n  \"git_sha\": \"");
    push_json_escaped_bytes(&mut out, git_sha);
    out.extend_from_slice(b"\",\n  \"schema_version\": \"");
    push_json_escaped_bytes(&mut out, hpm_domain::SCHEMA_VERSION);
    out.extend_from_slice(b"\",\n  \"site_url\": \"");
    push_json_escaped_bytes(&mut out, canonical_prefix);
    out.extend_from_slice(b"\"\n}\n");
    out
}

fn emit_docs_manifest(
    workspace_root: &Path,
    dist_public: &Path,
    canonical_prefix: &str,
) -> Result<usize, String> {
    let git_output = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(workspace_root)
        .output()
        .map_err(|e| format!("failed spawning `git rev-parse HEAD`: {e}"))?;
    let git_sha = if git_output.status.success() {
        let sha = String::from_utf8_lossy(&git_output.stdout)
            .trim()
            .to_owned();
        if sha.is_empty() {
            return Err(String::from("`git rev-parse HEAD` returned empty SHA"));
        }
        sha
    } else {
        return Err(format!(
            "`git rev-parse HEAD` failed ({}): {}",
            git_output.status,
            String::from_utf8_lossy(&git_output.stderr).trim()
        ));
    };

    let eligible = collect_manifest_targets(dist_public)?;
    let hashed = hash_manifest_targets(eligible)?;
    let entry_count = hashed.len();
    let raw = format_docs_manifest_json(canonical_prefix, &git_sha, &hashed);
    fs::write(dist_public.join("docs-manifest.json"), &raw)
        .map_err(|e| format!("failed writing docs-manifest.json: {e}"))?;

    Ok(entry_count)
}

const fn approx_tokens(text: &str) -> usize {
    text.len().div_ceil(4)
}

fn assert_no_unexpanded_includes_in_html(dist_public: &Path) -> Result<(), String> {
    let mut files = Vec::new();
    collect_files_pruning_top_dirs(dist_public, &["rustdoc", "RSC"], &mut files, &mut |_| {})?;
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut targets: Vec<(u64, (usize, PathBuf, String))> = Vec::new();
    for (path, size) in files {
        let rel = path
            .strip_prefix(dist_public)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        if rel.starts_with("rustdoc/") {
            continue;
        }
        let is_html = path.extension().and_then(|e| e.to_str()) == Some("html");
        let is_search_index = rel.starts_with("assets/search-index-")
            && path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("json"));
        if !is_html && !is_search_index {
            continue;
        }
        let order_idx = targets.len();
        targets.push((size.max(1), (order_idx, path, rel)));
    }

    let workers = thread::available_parallelism()
        .map_or(1, usize::from)
        .min(MAX_WORKERS)
        .min(targets.len().max(1));

    if workers <= 1 {
        let mut buf = String::with_capacity(64 * 1024);
        for (_, (_, path, rel)) in targets {
            buf.clear();
            let mut file =
                File::open(&path).map_err(|e| format!("failed reading {}: {e}", path.display()))?;
            file.read_to_string(&mut buf)
                .map_err(|e| format!("failed reading {}: {e}", path.display()))?;
            if buf.contains("[!include") {
                return Err(format!(
                    "unexpanded `[!include` directive rendered literally in built output: {rel}"
                ));
            }
        }
        return Ok(());
    }

    let buckets = lpt_buckets(targets, workers);
    let results: Vec<Result<(), (usize, String)>> = thread::scope(|scope| {
        let mut handles = Vec::with_capacity(buckets.len());
        for bucket in buckets {
            handles.push(scope.spawn(move || {
                let mut buf = String::with_capacity(64 * 1024);
                for (order_idx, path, rel) in bucket {
                    buf.clear();
                    let mut file = File::open(&path).map_err(|e| {
                        (order_idx, format!("failed reading {}: {e}", path.display()))
                    })?;
                    file.read_to_string(&mut buf).map_err(|e| {
                        (order_idx, format!("failed reading {}: {e}", path.display()))
                    })?;
                    if buf.contains("[!include") {
                        return Err((
                            order_idx,
                            format!(
                                "unexpanded `[!include` directive rendered literally in built output: {rel}"
                            ),
                        ));
                    }
                }
                Ok(())
            }));
        }
        let mut out = Vec::with_capacity(handles.len());
        for handle in handles {
            out.push(handle.join().unwrap_or_else(|_| {
                Err((usize::MAX, String::from("include check worker panicked")))
            }));
        }
        out
    });

    let mut first_error: Option<(usize, String)> = None;
    for res in results {
        if let Err(err) = res
            && first_error.as_ref().is_none_or(|cur| err.0 < cur.0)
        {
            first_error = Some(err);
        }
    }
    if let Some((_, err)) = first_error {
        return Err(err);
    }
    Ok(())
}

/// Verifies that no symlink exists anywhere under `dir` (recursively).
fn verify_subdir_no_symlinks(dir: &Path) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("dir entry error: {e}"))?;
        let path = entry.path();
        let meta =
            fs::symlink_metadata(&path).map_err(|e| format!("metadata {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "symlink forbidden while copying docs output: {}",
                path.display()
            ));
        }
        if meta.is_dir() {
            verify_subdir_no_symlinks(&path)?;
        }
    }
    Ok(())
}

/// Verifies that `src` and every entry beneath it contain zero symlinks, fanning out across
/// top-level subdirectories in parallel when multiple subdirectories exist.
fn verify_tree_no_symlinks(src: &Path) -> Result<(), String> {
    let src_meta =
        fs::symlink_metadata(src).map_err(|e| format!("metadata {}: {e}", src.display()))?;
    if src_meta.file_type().is_symlink() {
        return Err(format!(
            "symlink forbidden while copying docs directory: {}",
            src.display()
        ));
    }
    let entries = fs::read_dir(src).map_err(|e| format!("read_dir {}: {e}", src.display()))?;
    let mut subdirs = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| format!("dir entry error: {e}"))?;
        let path = entry.path();
        let meta =
            fs::symlink_metadata(&path).map_err(|e| format!("metadata {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "symlink forbidden while copying docs output: {}",
                path.display()
            ));
        }
        if meta.is_dir() {
            subdirs.push(path);
        }
    }

    let workers = thread::available_parallelism()
        .map_or(1, usize::from)
        .min(MAX_WORKERS)
        .min(subdirs.len());
    if workers <= 1 {
        for dir in subdirs {
            verify_subdir_no_symlinks(&dir)?;
        }
        return Ok(());
    }

    let weighted: Vec<(u64, PathBuf)> = subdirs.into_iter().map(|d| (1, d)).collect();
    let buckets = lpt_buckets(weighted, workers);
    let results: Vec<Result<(), String>> = thread::scope(|scope| {
        let mut handles = Vec::with_capacity(buckets.len());
        for bucket in buckets {
            handles.push(scope.spawn(move || {
                for dir in bucket {
                    verify_subdir_no_symlinks(&dir)?;
                }
                Ok(())
            }));
        }
        let mut out = Vec::with_capacity(handles.len());
        for handle in handles {
            out.push(
                handle
                    .join()
                    .unwrap_or_else(|_| Err(String::from("symlink check worker panicked"))),
            );
        }
        out
    });
    for res in results {
        res?;
    }
    Ok(())
}

/// Mounts a freshly staged throwaway directory (`target/docs-rustdoc-stage/doc`) into `dst`
/// (`dist/public/rustdoc`) via `O(1)` same-filesystem `fs::rename` after fail-closed symlink
/// verification, falling back to parallel [`copy_dir_recursive`] on cross-device mounts (`EXDEV`).
fn mount_staged_dir(src: &Path, dst: &Path) -> Result<(), String> {
    verify_tree_no_symlinks(src)?;
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("create_dir_all {}: {e}", parent.display()))?;
    }
    if fs::rename(src, dst).is_ok() {
        return Ok(());
    }
    copy_dir_recursive(src, dst)
}

fn collect_copy_plan(
    src: &Path,
    dst: &Path,
    dirs: &mut Vec<PathBuf>,
    files: &mut Vec<(u64, (PathBuf, PathBuf))>,
) -> Result<(), String> {
    let entries = fs::read_dir(src).map_err(|e| format!("read_dir {}: {e}", src.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("dir entry error: {e}"))?;
        let src_path = entry.path();
        let meta = fs::symlink_metadata(&src_path)
            .map_err(|e| format!("metadata {}: {e}", src_path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "symlink forbidden while copying docs output: {}",
                src_path.display()
            ));
        }
        let dst_path = dst.join(entry.file_name());
        if meta.is_dir() {
            dirs.push(dst_path.clone());
            collect_copy_plan(&src_path, &dst_path, dirs, files)?;
        } else {
            files.push((meta.len().max(1), (src_path, dst_path)));
        }
    }
    Ok(())
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(), String> {
    let src_meta =
        fs::symlink_metadata(src).map_err(|e| format!("metadata {}: {e}", src.display()))?;
    if src_meta.file_type().is_symlink() {
        return Err(format!(
            "symlink forbidden while copying docs directory: {}",
            src.display()
        ));
    }
    let mut dirs = vec![dst.to_path_buf()];
    let mut files = Vec::new();
    collect_copy_plan(src, dst, &mut dirs, &mut files)?;

    for dir in dirs {
        fs::create_dir_all(&dir).map_err(|e| format!("create_dir_all {}: {e}", dir.display()))?;
    }

    let workers = if files.len() >= 16 {
        thread::available_parallelism()
            .map_or(1, usize::from)
            .min(MAX_WORKERS)
            .min(files.len())
    } else {
        1
    };

    if workers <= 1 {
        for (_, (src_path, dst_path)) in files {
            fs::copy(&src_path, &dst_path).map_err(|e| {
                format!(
                    "failed copying {} -> {}: {e}",
                    src_path.display(),
                    dst_path.display()
                )
            })?;
        }
        return Ok(());
    }

    let buckets = lpt_buckets(files, workers);
    let results: Vec<Result<(), String>> = thread::scope(|scope| {
        let mut handles = Vec::with_capacity(buckets.len());
        for bucket in buckets {
            handles.push(scope.spawn(move || {
                for (src_path, dst_path) in bucket {
                    fs::copy(&src_path, &dst_path).map_err(|e| {
                        format!(
                            "failed copying {} -> {}: {e}",
                            src_path.display(),
                            dst_path.display()
                        )
                    })?;
                }
                Ok(())
            }));
        }
        let mut out = Vec::with_capacity(handles.len());
        for handle in handles {
            out.push(
                handle
                    .join()
                    .unwrap_or_else(|_| Err(String::from("copy worker panicked"))),
            );
        }
        out
    });
    for res in results {
        res?;
    }
    Ok(())
}

/// Walks `dir` recursively while checking `symlink_metadata` on every top-level entry and
/// pruning recursion into top-level directories listed in `skip_top_dirs`.
fn collect_files_pruning_top_dirs(
    dir: &Path,
    skip_top_dirs: &[&str],
    out: &mut Vec<(PathBuf, u64)>,
    on_skipped_dir: &mut impl FnMut(&str),
) -> Result<(), String> {
    let dir_meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("metadata {}: {e}", dir.display())),
    };
    if dir_meta.file_type().is_symlink() {
        return Err(format!(
            "symlink forbidden in built docs output: {}",
            dir.display()
        ));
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
            return Err(format!(
                "symlink forbidden in built docs output: {}",
                path.display()
            ));
        }
        if meta.is_dir() {
            if let Some(name) = entry.file_name().to_str()
                && skip_top_dirs.contains(&name)
            {
                on_skipped_dir(name);
                continue;
            }
            collect_all_files_with_sizes(&path, out)?;
        } else {
            out.push((path, meta.len()));
        }
    }
    Ok(())
}

fn collect_all_files_with_sizes(dir: &Path, out: &mut Vec<(PathBuf, u64)>) -> Result<(), String> {
    let dir_meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("metadata {}: {e}", dir.display())),
    };
    if dir_meta.file_type().is_symlink() {
        return Err(format!(
            "symlink forbidden in built docs output: {}",
            dir.display()
        ));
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
            return Err(format!(
                "symlink forbidden in built docs output: {}",
                path.display()
            ));
        }
        if meta.is_dir() {
            collect_all_files_with_sizes(&path, out)?;
        } else {
            out.push((path, meta.len()));
        }
    }
    Ok(())
}

fn collect_all_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let mut with_sizes = Vec::new();
    collect_all_files_with_sizes(dir, &mut with_sizes)?;
    out.extend(with_sizes.into_iter().map(|(path, _)| path));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{heldout_free_site, render_rustdoc_index_html, run};
    use crate::docs::theme::hex_colours;
    use crate::heldout::{self, HeldOut, digest_of};
    use crate::scratch::Scratch;

    #[cfg(target_os = "linux")]
    #[test]
    fn cached_rustdoc_renders_fresh_pages_like_a_clean_build() {
        let scratch = Scratch::new("docs-parity");
        let root = scratch.root();
        scratch.write(
            "Cargo.toml",
            r#"
[workspace]
[package]
name = "hpm-kernel"
version = "0.1.0"
edition = "2024"
"#,
        );
        scratch.write(
            "Cargo.lock",
            r#"
version = 4
[[package]]
name = "hpm-kernel"
version = "0.1.0"
"#,
        );
        scratch.write(".cargo/config.toml", "");
        scratch.write("src/lib.rs", "//! Sample\npub struct Item;");
        scratch.write("apps/docs/rustdoc/head.html", "<!-- __DOCS_BASE_PATH__ -->");
        scratch.write("apps/docs/rustdoc/before-content.html", "");
        let render = |base, dir| {
            let doc = super::stage_rustdoc(root, base, dir).expect("stage documentation");
            assert!(!doc.join("stale.html").exists());
            std::fs::read_to_string(doc.join("hpm_kernel/index.html")).expect("crate index")
        };
        let clean = render("/current", None);
        let private = root.join("private");
        assert!(render("/earlier", Some(&private)).contains("<!-- /earlier -->"));
        scratch.write("target/docs-rustdoc-stage/doc/stale.html", "obsolete");
        assert_eq!(render("/current", Some(&private)), clean);
    }

    #[test]
    fn rustdoc_index_takes_colours_from_the_palette() {
        let bar_css = "  :root {\n    --hpm-bar-accent: oklch(0.435 0.195 264);\n  }\n";
        let html = render_rustdoc_index_html(&[String::from("hpm_kernel")], "/base", bar_css);
        assert!(html.contains(bar_css), "the bar colours are declared first");
        assert!(
            html.contains("color: var(--hpm-bar-accent)"),
            "links use the bar accent"
        );
        assert!(!html.contains(".card"), "the dead .card rule is gone");
        let outside = html.replace(bar_css, "");
        assert_eq!(
            hex_colours(&outside),
            Vec::<&str>::new(),
            "no hard-coded colour remains outside the bar block"
        );
    }

    /// A synthetic stand-in; the real held-out addresses never appear in `xtask`.
    const PLANTED: &str = "0x5eedc0de5eedc0de5eedc0de5eedc0de5eedc0de";

    #[test]
    fn assemble_redacts_published_paths_before_the_theme_gate() {
        let scratch = Scratch::new("assemble-theme-heldout");
        let public = "apps/docs/docs/dist/public";
        scratch.write(&format!("{public}/assets/fixture.txt"), "");
        scratch.write(&format!("{public}/holders/{PLANTED}.html"), "<p>holder</p>");

        let theme_error = run(scratch.root(), &[], &[]).expect_err("missing theme stylesheet");
        assert!(theme_error.contains("docs theme contract failed"));
        assert!(theme_error.contains(PLANTED));

        let error = run(scratch.root(), &[], &held_out()).expect_err("held-out published path");
        assert!(error.contains(
            "[redacted published path]: held-out benchmark address HO-T1 in the published path"
        ));
        assert!(!error.contains(PLANTED));
        assert!(!error.contains("docs theme contract failed"));
    }

    #[test]
    fn assemble_fails_on_a_heldout_address_in_built_output() {
        let held_out = [HeldOut {
            id: "HO-T1",
            digest: digest_of(PLANTED),
        }];
        let scratch = Scratch::new("assemble-heldout");
        scratch.write("index.html", "<p>hpm</p>\n");
        scratch.write("rustdoc/hpm_domain/index.html", "<p>docs</p>\n");
        assert_eq!(heldout_free_site(scratch.root(), &held_out), Ok(2));

        // What a page spelled as `&#53;&#101;…` renders to, in the page and its mirrors.
        scratch.write(
            "guides/holder.html",
            &format!("<p>\n<code>{PLANTED}</code></p>\n"),
        );
        scratch.write("llms-full.txt", &format!("# Holder\n\n{PLANTED}\n"));
        let err = heldout_free_site(scratch.root(), &held_out)
            .expect_err("a built page naming a held-out address must fail assemble");
        assert!(
            err.contains("guides/holder.html:2: held-out benchmark address HO-T1")
                && err.contains("llms-full.txt:3: held-out benchmark address HO-T1"),
            "{err}"
        );
    }

    fn held_out() -> [HeldOut; 1] {
        [HeldOut {
            id: "HO-T1",
            digest: digest_of(PLANTED),
        }]
    }

    /// Every way a page can show `PLANTED` that its bytes do not spell, with the line it is on.
    fn rendered_only() -> Vec<(&'static str, String)> {
        let hex = PLANTED.trim_start_matches("0x");
        let (head, tail) = hex.split_at(14);
        let long_class = "c".repeat(600);
        vec![
            // A tag longer than the byte scan's 512-byte separator, and one across a line break.
            (
                "long-tag",
                format!("<p>\n0x{head}<span class=\"{long_class}\">{tail}</span></p>\n"),
            ),
            (
                "tag-across-lines",
                format!("<p>\n0x{head}<span\n title=\"x\">{tail}</span></p>\n"),
            ),
            // Named references a browser draws as nothing or as a joiner the byte scan does not know.
            (
                "invisible-operator",
                format!("<p>\n0x{head}&InvisibleTimes;{tail}</p>\n"),
            ),
            ("lowbar", format!("<p>\n0x{head}&lowbar;{tail}</p>\n")),
            // Unrendered elements and comments between the pieces.
            (
                "script",
                format!("<p>\n0x{head}<script>var x = 1;</script>{tail}</p>\n"),
            ),
            (
                "self-closing-script",
                format!("<p>\n0x{head}<script/>var x = 1;</script>{tail}</p>\n"),
            ),
            (
                "comment",
                format!("<p>\n0x{head}<!-- a < b -->{tail}</p>\n"),
            ),
            // `<noscript>` content rendered by JS-disabled browsers with a multi-line tag.
            (
                "noscript",
                format!("<noscript>\n0x{head}<span\n title=\"x\">{tail}</span></noscript>\n"),
            ),
            // An attribute value, read on its own.
            (
                "attribute",
                format!("<p>\n<abbr title=\"0x{head}&lowbar;{tail}\">holder</abbr></p>\n"),
            ),
        ]
    }

    #[test]
    fn assemble_reads_pages_as_a_browser_shows_them() {
        let held_out = held_out();
        for (tag, page) in rendered_only() {
            let scratch = Scratch::new(&format!("assemble-rendered-{tag}"));
            // The byte scan alone does not see it; the page as rendered does.
            assert_eq!(
                heldout::sightings(page.as_bytes(), &held_out),
                [],
                "{tag}: only the rendered page names it"
            );
            scratch.write("guides/holder.html", &page);
            let err = heldout_free_site(scratch.root(), &held_out)
                .expect_err("a page that renders a held-out address must fail assemble");
            assert!(
                err.contains(
                    "guides/holder.html:2: held-out benchmark address HO-T1 as the page renders"
                ),
                "{tag}: {err}"
            );
            // The same text in a file no browser renders as a page is read as bytes only.
            let scratch = Scratch::new(&format!("assemble-rendered-txt-{tag}"));
            scratch.write("guides/holder.txt", &page);
            assert_eq!(heldout_free_site(scratch.root(), &held_out), Ok(1), "{tag}");
        }
    }

    #[test]
    fn assemble_fails_on_a_heldout_address_in_a_published_path() {
        let held_out = held_out();
        let scratch = Scratch::new("assemble-path");
        scratch.write(
            &format!("holders/{PLANTED}.html"),
            &format!("<p>{PLANTED}</p>\n"),
        );
        let err = heldout_free_site(scratch.root(), &held_out)
            .expect_err("a published file name is published");
        assert!(
            err.contains(
                "[redacted published path]: held-out benchmark address HO-T1 in the published path"
            ),
            "{err}"
        );
        assert!(err.contains("[redacted published path]:1: held-out benchmark address HO-T1"));
        assert!(!err.contains(PLANTED));
        let scratch = Scratch::new("assemble-path-dir");
        scratch.write(
            &format!("{}/index.html", PLANTED.trim_start_matches("0x")),
            "<p>holder</p>\n",
        );
        let err = heldout_free_site(scratch.root(), &held_out)
            .expect_err("a published directory name is published");
        assert!(!err.contains(PLANTED.trim_start_matches("0x")));
    }

    #[test]
    fn assemble_passes_clean_pages_with_markup_and_references() {
        let held_out = held_out();
        let scratch = Scratch::new("assemble-clean");
        scratch.write(
            "index.html",
            "<p>Vault <code>0x00000000000000000000000000000000000000aa</code> &amp; \
             <span class=\"x\">5eedc0de</span>&lowbar;<!-- -->tail &#50;&#48;</p>\n\
             <script>const a = \"5eedc0de5eedc0de\";</script>\n",
        );
        scratch.write("search-index.js", "var x = [\"5eedc0de\"];\n");
        assert_eq!(heldout_free_site(scratch.root(), &held_out), Ok(2));
    }

    #[test]
    fn assemble_parallel_heldout_scan_reports_deterministic_sorted_order() {
        let held_out = held_out();
        let scratch = Scratch::new("assemble-parallel-order");
        for i in 0..24usize {
            let body = if i % 5 == 0 {
                format!("<p>\n{PLANTED}</p>\n")
            } else {
                format!("<p>clean page {i}</p>\n")
            };
            scratch.write(&format!("pages/p{i:02}.html"), &body);
        }
        let err = heldout_free_site(scratch.root(), &held_out)
            .expect_err("planted pages must fail in deterministic path order");
        let lines: Vec<&str> = err.lines().skip(1).collect();
        assert_eq!(
            lines,
            [
                "  - pages/p00.html:2: held-out benchmark address HO-T1",
                "  - pages/p05.html:2: held-out benchmark address HO-T1",
                "  - pages/p10.html:2: held-out benchmark address HO-T1",
                "  - pages/p15.html:2: held-out benchmark address HO-T1",
                "  - pages/p20.html:2: held-out benchmark address HO-T1",
            ]
        );
    }

    #[test]
    fn assemble_verified_digest_cache_fails_closed_on_modified_file() {
        let held_out = held_out();
        let scratch = Scratch::new("assemble-digest-cache");
        scratch.write("index.html", "<p>clean</p>\n");
        let verified = super::heldout_free_site_verified(scratch.root(), &held_out, None)
            .expect("initial clean site passes");
        assert_eq!(verified.len(), 1);
        // Re-running on unchanged bytes passes.
        let verified2 =
            super::heldout_free_site_verified(scratch.root(), &held_out, Some(&verified))
                .expect("unchanged bytes pass");
        assert_eq!(verified2.len(), 1);
        // Mutating the file invalidates its blake3 digest and fails closed.
        scratch.write("index.html", &format!("<p>{PLANTED}</p>\n"));
        let err = super::heldout_free_site_verified(scratch.root(), &held_out, Some(&verified))
            .expect_err("modified file must be re-scanned and fail");
        assert!(
            err.contains("index.html:1: held-out benchmark address HO-T1"),
            "{err}"
        );
    }

    #[test]
    fn assemble_pruned_manifest_and_include_walks_match_full_scan() {
        let scratch = Scratch::new("assemble-pruned-walks");
        scratch.write("index.html", "<p>home</p>\n");
        scratch.write("guides/cli.html", "<p>cli</p>\n");
        scratch.write("guides/cli.md", "# cli\n");
        scratch.write("assets/search-index-1.json", "{\"ok\":true}\n");
        scratch.write("RSC/chunk.txt", "rsc payload\n");
        scratch.write("rustdoc/index.html", "<h1>rustdoc</h1>\n");
        for i in 0..32usize {
            scratch.write(
                &format!("rustdoc/hpm_crate_{}/page_{i}.html", i % 4),
                "<p>rustdoc page</p>\n",
            );
        }

        let targets =
            super::collect_manifest_targets(scratch.root()).expect("manifest targets collected");
        let rels: Vec<&str> = targets.iter().map(|(_, t)| t.rel.as_str()).collect();
        assert_eq!(
            rels,
            [
                "guides/cli.html",
                "guides/cli.md",
                "index.html",
                "rustdoc/index.html"
            ]
        );
        assert_eq!(
            super::assert_no_unexpanded_includes_in_html(scratch.root()),
            Ok(())
        );

        // Unexpanded `[!include` in search-index must still fail closed.
        scratch.write(
            "assets/search-index-2.json",
            "{\"bad\":\"[!include foo\"}\n",
        );
        let err = super::assert_no_unexpanded_includes_in_html(scratch.root())
            .expect_err("unexpanded include in search index must fail");
        assert!(err.contains("assets/search-index-2.json"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn assemble_mount_staged_dir_and_parallel_copy_reject_symlinks_and_preserve_files() {
        use std::os::unix::fs::symlink;

        let scratch = Scratch::new("assemble-mount-copy");
        let staged = scratch.root().join("staged");
        for i in 0..24usize {
            scratch.write(
                &format!("staged/hpm_mod_{}/f{i:02}.html", i % 4),
                &format!("<p>item {i}</p>\n"),
            );
        }
        let copied = scratch.root().join("copied");
        super::copy_dir_recursive(&staged, &copied).expect("parallel copy succeeds");
        for i in 0..24usize {
            assert_eq!(
                scratch.read(&format!("copied/hpm_mod_{}/f{i:02}.html", i % 4)),
                format!("<p>item {i}</p>\n")
            );
        }

        let mounted = scratch.root().join("mounted");
        super::mount_staged_dir(&staged, &mounted).expect("atomic mount succeeds");
        assert!(!staged.exists(), "same-fs rename moves staged directory");
        for i in 0..24usize {
            assert_eq!(
                scratch.read(&format!("mounted/hpm_mod_{}/f{i:02}.html", i % 4)),
                format!("<p>item {i}</p>\n")
            );
        }

        // Planted symlink inside a subdirectory must fail closed before mounting.
        scratch.write("bad_staged/hpm_a/good.html", "<p>ok</p>");
        symlink(
            scratch.root().join("mounted/hpm_mod_0/f00.html"),
            scratch.root().join("bad_staged/hpm_a/link.html"),
        )
        .expect("create symlink");
        let err = super::mount_staged_dir(
            &scratch.root().join("bad_staged"),
            &scratch.root().join("bad_mounted"),
        )
        .expect_err("symlink inside staged dir must be rejected");
        assert!(err.contains("symlink forbidden"), "{err}");
        assert!(!scratch.root().join("bad_mounted").exists());
    }

    #[test]
    fn assemble_step6_skip_digest_scan_catches_new_and_modified_heldout() {
        let held_out = held_out();
        let scratch = Scratch::new("assemble-step6-skip-digest");
        scratch.write("index.html", "<p>clean</p>\n");
        let pre = super::heldout_free_site_verified(scratch.root(), &held_out, None)
            .expect("step 0 clean");

        // Add new clean rustdoc files -> Step 6 (`DigestCollection::Skip`) counts all files cleanly.
        scratch.write("rustdoc/hpm_kernel/index.html", "<p>clean docs</p>\n");
        let (empty_map, count) = super::heldout_free_site_scan(
            scratch.root(),
            &held_out,
            Some(&pre),
            super::DigestCollection::Skip,
        )
        .expect("step 6 clean");
        assert!(empty_map.is_empty());
        assert_eq!(count, 2);

        // Add planted rustdoc file -> Step 6 fails closed even with `DigestCollection::Skip`.
        scratch.write(
            "rustdoc/hpm_kernel/leak.html",
            &format!("<p>{PLANTED}</p>\n"),
        );
        let err = super::heldout_free_site_scan(
            scratch.root(),
            &held_out,
            Some(&pre),
            super::DigestCollection::Skip,
        )
        .expect_err("new planted file must fail step 6");
        assert!(err.contains("rustdoc/hpm_kernel/leak.html:1:"), "{err}");
    }

    #[test]
    fn assemble_format_docs_manifest_matches_serde_json_byte_for_byte() {
        let canonical_prefix = "https://somehowchris.github.io/hcl-position-manager";
        let git_sha = "f3fb87e8fc1592d881278b6742892943cf3beda6";

        let encode_ref =
            |prefix: &str, sha: &str, items: &[super::HashedManifestEntry]| -> Vec<u8> {
                let vals: Vec<serde_json::Value> = items
                    .iter()
                    .map(|entry| {
                        let approx_tok = entry.bytes.div_ceil(4);
                        serde_json::json!({
                            "path": format!("/{}", entry.rel),
                            "url": format!("{prefix}/{}", entry.rel),
                            "kind": entry.kind,
                            "bytes": entry.bytes,
                            "approx_tokens": approx_tok,
                            "sha256": entry.sha256,
                        })
                    })
                    .collect();
                let manifest = serde_json::json!({
                    "schema_version": hpm_domain::SCHEMA_VERSION,
                    "site_url": prefix,
                    "git_sha": sha,
                    "entry_count": vals.len(),
                    "entries": vals,
                });
                let mut raw = serde_json::to_string_pretty(&manifest).expect("reference encode");
                raw.push('\n');
                raw.into_bytes()
            };

        // Empty manifest
        assert_eq!(
            super::format_docs_manifest_json(canonical_prefix, git_sha, &[]),
            encode_ref(canonical_prefix, git_sha, &[]),
            "empty manifest must match serde_json byte-for-byte"
        );

        // Escaping edge cases across every ASCII byte 0x00..=0x7F plus multibyte UTF-8
        let mut all_ascii = String::with_capacity(140);
        for b in 0u8..=127u8 {
            all_ascii.push(char::from(b));
        }
        all_ascii.push_str("alpha-beta-gamma-delta");
        let entries = vec![
            super::HashedManifestEntry {
                order_idx: 0,
                rel: String::from("index.html"),
                kind: "html",
                bytes: 0,
                sha256: "0".repeat(64),
            },
            super::HashedManifestEntry {
                order_idx: 1,
                rel: all_ascii,
                kind: "markdown",
                bytes: 12_345_678,
                sha256: String::from("a\"b\\c\td\ne\rf"),
            },
            super::HashedManifestEntry {
                order_idx: 2,
                rel: String::from("guides/very-long-clean-swar-path-segment-0123456789.md"),
                kind: "json",
                bytes: 9,
                sha256: String::from("deadbeef"),
            },
        ];
        assert_eq!(
            super::format_docs_manifest_json("https://example.com/\"q\"\\p", git_sha, &entries),
            encode_ref("https://example.com/\"q\"\\p", git_sha, &entries),
            "escaped and multi-entry manifest must match serde_json byte-for-byte"
        );
    }

    #[test]
    fn assemble_crates_index_counts_scanner_matches_serde_json_and_fails_closed() {
        let real_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("workspace root")
            .join("apps/docs/docs/public/data/crates-index.json");
        let real_raw = std::fs::read_to_string(&real_path).expect("read crates-index.json");
        let ref_counts = |raw: &str| -> (usize, usize) {
            let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) else {
                return (0, 0);
            };
            let crates = val
                .get("crate_count")
                .and_then(serde_json::Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(0);
            let traits = val
                .get("first_party_pub_traits")
                .and_then(serde_json::Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(0);
            (crates, traits)
        };

        assert_eq!(
            super::try_scan_crates_index_counts(&real_raw),
            Some(ref_counts(&real_raw)),
            "fast scanner must accept canonical crates-index.json without fallback"
        );

        let cases = [
            "{}",
            "{\"crate_count\": 0, \"first_party_pub_traits\": 0}",
            "{\"first_party_pub_traits\": 7, \"nested\": [true, false, null, -42, {\"k\": \"a\\nb\\\"c\"}], \"crate_count\": 19}",
            // Invalid JSON must fail closed to (0, 0) matching serde_json
            "{\"crate_count\": 26, \"first_party_pub_traits\": 6,}",
            "{\"crate_count\": 26, \"crates\": [1, 2,], \"first_party_pub_traits\": 6}",
            "{\"crate_count\": 01, \"first_party_pub_traits\": 6}",
            "{\"crate_count\": 26, \"first_party_pub_traits\": 6} trailing",
            "{\"crate_count\": 26, \"bad\": \"unclosed",
            "{\"crate_count\": 26, \"bad\": [1, 2}",
            "{\"crate_count\": 26, \"bad\": 1e99999}",
            // Valid non-canonical / fallback cases must still match serde_json identically
            "{\"crate_count\": 1, \"crate_count\": 42, \"first_party_pub_traits\": 9}",
            "{\"crate_count\": -5, \"first_party_pub_traits\": \"nope\"}",
            "{\"crate_count\": 10.0, \"first_party_pub_traits\": 3}",
            "[1, 2, 3]",
        ];
        for case in cases {
            assert_eq!(
                super::parse_crates_index_counts_str(case),
                ref_counts(case),
                "parity mismatch for case: {case}"
            );
        }
    }

    #[test]
    fn parallel_mirror_and_streaming_llms_preserve_error_priority_and_utf8_boundaries() {
        let scratch = Scratch::new("assemble-parallel-mirror-llms");

        // 1. Multi-byte UTF-8 straddling the 256 KiB chunk boundary matches `read_to_string`.
        let mut boundary_utf8 = vec![b'a'; 256 * 1024 - 1];
        boundary_utf8.extend_from_slice("€🚀end".as_bytes());
        scratch.write("valid-boundary.txt", &boundary_utf8);
        assert_eq!(
            super::stream_llms_full_tokens(&scratch.root().join("valid-boundary.txt")),
            boundary_utf8.len().div_ceil(4)
        );
        // Invalid UTF-8 and incomplete trailing sequence must return 0 like `read_to_string`.
        scratch.write("invalid.txt", b"ok\xffbad");
        assert_eq!(
            super::stream_llms_full_tokens(&scratch.root().join("invalid.txt")),
            0
        );
        scratch.write("truncated.txt", &[b'a', 0xf0, 0x9f]);
        assert_eq!(
            super::stream_llms_full_tokens(&scratch.root().join("truncated.txt")),
            0
        );

        // 2. Parallel mirror preserves lowest sorted path error priority and leaves zero partial writes.
        let dist = scratch.root().join("dist_err");
        std::fs::create_dir_all(dist.join("assets/md/guides")).unwrap();
        std::fs::write(dist.join("assets/md/guides/a.md"), "has [!include ~/x]").unwrap();
        std::fs::write(dist.join("assets/md/guides/z.md"), "clean page").unwrap();
        std::fs::create_dir_all(dist.join("guides")).unwrap();
        std::fs::write(dist.join("guides/b.md"), "collision").unwrap();
        std::fs::write(dist.join("assets/md/guides/b.md"), "ok").unwrap();
        let err = super::mirror_markdown_files(&dist).unwrap_err();
        assert!(
            err.contains("guides/a.md"),
            "expected earliest sorted error guides/a.md, got: {err}"
        );
        assert!(
            !dist.join("guides/z.md").exists(),
            "failed validation must not write later pages"
        );

        // 3. Clean parallel mirror + emit_llms_files produces exact shards & llms.txt.
        let clean = scratch.root().join("dist_clean");
        std::fs::create_dir_all(clean.join("assets/md/guides/cli")).unwrap();
        std::fs::create_dir_all(clean.join("assets/md/guides/hcl")).unwrap();
        std::fs::write(clean.join("assets/md/guides/cli/index.md"), "# CLI\n").unwrap();
        std::fs::write(clean.join("assets/md/guides/hcl/index.md"), "# HCL\n").unwrap();
        std::fs::write(clean.join("llms-full.txt"), &boundary_utf8).unwrap();
        let mirrors = super::mirror_markdown_files(&clean).expect("mirror clean");
        assert_eq!(mirrors.len(), 2);
        let counts = super::CorpusCounts {
            diagnostics: 64,
            manifest: crate::verify_contracts::ManifestCounts {
                contracts: 50,
                predicted: 0,
                abis: 40,
            },
            crate_count: 19,
            first_party_pub_traits: 12,
        };
        let tokens =
            super::emit_llms_files(&clean, "https://example.invalid/hpm", &mirrors, counts)
                .expect("emit llms clean");
        assert!(tokens > 0 && tokens <= super::MAX_LLMS_TXT_TOKENS);
        let cli_shard = std::fs::read_to_string(clean.join("llms-cli.txt")).unwrap();
        assert!(cli_shard.contains(
            "<!-- source: https://example.invalid/hpm/guides/cli/index.md -->\n\n# CLI\n\n"
        ));
        let llms_txt = std::fs::read_to_string(clean.join("llms.txt")).unwrap();
        assert!(llms_txt.contains(&format!("~{} tokens", boundary_utf8.len().div_ceil(4))));
    }
}
