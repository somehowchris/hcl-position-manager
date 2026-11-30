//! Stage 3 assembler (`cargo xtask docs assemble --base-path <path> --site-origin <origin>`):
//! 1. Builds clean staged stable `rustdoc` (`0` warnings, `0` broken/private intra-doc links) with
//!    `--html-in-header apps/docs/rustdoc/head.html` and copies it into `dist/public/rustdoc/` +
//!    generates static `/rustdoc/index.html`.
//! 0. Asserts the built-site docs theme contract (`contract.rs`) before anything is copied or
//!    built, so a failure leaves the Vocs output untouched.
//! 2. Copies `dist/public/assets/md/**/*.md` -> root `dist/public/**/*.md` mirrors (asserting 0
//!    collisions and 0 literal `[!include` directives in rendered Markdown).
//! 3. Emits curated `/llms.txt` (`<= 4,000` tokens asserted), topic shards
//!    `/llms-{cli,hcl,protocols,crates}.txt` built from Vocs's rendered `assets/md/`,
//!    `/docs-manifest.json`, and `.nojekyll`.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::json;

use super::sha256_hex;

const DEFAULT_BASE_PATH: &str = "/hcl-position-manager";
const DEFAULT_SITE_ORIGIN: &str = "https://somehowchris.github.io";
const MAX_LLMS_TXT_TOKENS: usize = 4_000;

pub(super) fn run(workspace_root: &Path, args: &[String]) -> Result<String, String> {
    let mut base_path = String::from(DEFAULT_BASE_PATH);
    let mut site_origin = String::from(DEFAULT_SITE_ORIGIN);
    let mut skip_rustdoc = false;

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
            "--skip-rustdoc" => {
                skip_rustdoc = true;
                i = i.saturating_add(1);
            }
            other => {
                return Err(format!(
                    "unknown `xtask docs assemble` flag '{other}'; expected --base-path, --site-origin, or --skip-rustdoc"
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

    let canonical_prefix = format!("{site_origin}{base_path}");

    // 0a. Built-site theme contract: one `_root` stylesheet, no inline styles, no Ask AI, and every
    //     hook, element, token and slot the theme relies on still rendered by Vocs. It reads only
    //     the Vocs output, so it runs before this command changes anything.
    let contract = super::contract::assert_built_site(&dist_public)?;

    // 0b. Sync static public assets (`docs/public/{data,schemas,images}`) into `dist/public/`.
    let static_public = workspace_root.join("apps/docs/docs/public");
    if static_public.is_dir() {
        copy_dir_recursive(&static_public, &dist_public)?;
    }

    // 1. Clean staged stable rustdoc + /rustdoc/index.html
    let rustdoc_crates = if skip_rustdoc {
        Vec::new()
    } else {
        build_and_mount_rustdoc(workspace_root, &dist_public, &base_path)?
    };

    // 2. Mirror assets/md/**/*.md -> root *.md (0 collisions & 0 unexpanded [!include)
    let md_mirrors = mirror_markdown_files(&dist_public)?;

    // 3. Verify llms-full.txt AND every built HTML page have zero unexpanded `[!include` directives
    let llms_full_path = dist_public.join("llms-full.txt");
    if llms_full_path.is_file() {
        let llms_full = fs::read_to_string(&llms_full_path)
            .map_err(|e| format!("failed reading llms-full.txt: {e}"))?;
        if llms_full.contains("[!include") {
            return Err(String::from(
                "unexpanded `[!include` directive detected inside dist/public/llms-full.txt",
            ));
        }
    }
    assert_no_unexpanded_includes_in_html(&dist_public)?;

    // 4. Emit curated /llms.txt (strict cap <= 4,000 tokens) + 4 topic shards
    let llms_tokens = emit_llms_files(&dist_public, &canonical_prefix, &md_mirrors)?;

    // 5. Emit /docs-manifest.json and .nojekyll
    let manifest_entries = emit_docs_manifest(workspace_root, &dist_public, &canonical_prefix)?;
    fs::write(dist_public.join(".nojekyll"), b"")
        .map_err(|e| format!("failed writing .nojekyll: {e}"))?;

    Ok(format!(
        "xtask docs assemble PASS: {} rustdoc crates mounted, {} root .md mirrors (0 collisions), {contract}, /llms.txt = ~{} tok (<= {}), 4 topic shards + /docs-manifest.json ({} entries) + .nojekyll written",
        rustdoc_crates.len(),
        md_mirrors.len(),
        llms_tokens,
        MAX_LLMS_TXT_TOKENS,
        manifest_entries,
    ))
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

fn build_and_mount_rustdoc(
    workspace_root: &Path,
    dist_public: &Path,
    base_path: &str,
) -> Result<Vec<String>, String> {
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

    let rustdocflags = format!(
        "-D warnings -D rustdoc::broken_intra_doc_links -D rustdoc::private_intra_doc_links --html-in-header {} --html-before-content {}",
        temp_head.display(),
        temp_before.display(),
    );

    let status = Command::new("cargo")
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
        .env("RUSTDOCFLAGS", rustdocflags)
        .current_dir(workspace_root)
        .status()
        .map_err(|e| format!("failed spawning cargo doc: {e}"))?;
    if !status.success() {
        return Err(format!("cargo doc failed with status {status}"));
    }

    let staged_doc = staging_target.join("doc");
    let dest_rustdoc = dist_public.join("rustdoc");
    if dest_rustdoc.exists() {
        fs::remove_dir_all(&dest_rustdoc)
            .map_err(|e| format!("failed clearing {}: {e}", dest_rustdoc.display()))?;
    }
    copy_dir_recursive(&staged_doc, &dest_rustdoc)?;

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

fn mirror_markdown_files(dist_public: &Path) -> Result<BTreeMap<String, String>, String> {
    let assets_md = dist_public.join("assets/md");
    let mut mirrored = BTreeMap::new();
    if !assets_md.is_dir() {
        return Err(format!(
            "Vocs did not emit {} — ensure `markdown.output` is enabled in vocs.config.ts",
            assets_md.display()
        ));
    }

    let mut md_paths = Vec::new();
    collect_all_files(&assets_md, &mut md_paths)?;
    md_paths.sort();

    for src_path in md_paths {
        if src_path.extension().and_then(|e| e.to_str()) != Some("md") {
            continue;
        }
        let rel = src_path
            .strip_prefix(&assets_md)
            .map_err(|e| format!("strip_prefix error: {e}"))?;
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        let content = fs::read_to_string(&src_path)
            .map_err(|e| format!("failed reading {}: {e}", src_path.display()))?;

        if content.contains("[!include") {
            return Err(format!(
                "unexpanded `[!include` directive remained in assets/md/{rel_str}"
            ));
        }

        let dest = dist_public.join(rel);
        if dest.exists() {
            return Err(format!(
                "root .md mirror collision detected at {}",
                dest.display()
            ));
        }
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed creating {}: {e}", parent.display()))?;
        }
        fs::write(&dest, content.as_bytes())
            .map_err(|e| format!("failed writing {}: {e}", dest.display()))?;
        mirrored.insert(rel_str, content);
    }

    Ok(mirrored)
}

#[expect(
    clippy::too_many_lines,
    reason = "emits curated llms.txt task router plus 4 topic shards from Vocs assets/md"
)]
fn emit_llms_files(
    dist_public: &Path,
    canonical_prefix: &str,
    md_mirrors: &BTreeMap<String, String>,
) -> Result<usize, String> {
    // 1. Build topic-sharded bundles directly from Vocs's rendered assets/md/
    let shards: [(&str, &str, &[&str]); 4] = [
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

    let mut shard_tokens: BTreeMap<&str, usize> = BTreeMap::new();
    for (filename, title, prefixes) in shards {
        let mut buf = String::with_capacity(65_536);
        let _ = writeln!(buf, "# {title}\n");
        let _ = writeln!(
            buf,
            "> Topic-sharded agent bundle assembled from canonical rendered Markdown at `{canonical_prefix}`.\n"
        );
        for (rel_path, content) in md_mirrors {
            if prefixes.iter().any(|p| rel_path.starts_with(p)) {
                let _ = writeln!(
                    buf,
                    "\n---\n<!-- source: {canonical_prefix}/{rel_path} -->\n\n{content}"
                );
            }
        }
        let approx_tok = approx_tokens(&buf);
        shard_tokens.insert(filename, approx_tok);
        fs::write(dist_public.join(filename), buf.as_bytes())
            .map_err(|e| format!("failed writing {filename}: {e}"))?;
    }

    let llms_full_tok = dist_public
        .join("llms-full.txt")
        .is_file()
        .then(|| fs::read_to_string(dist_public.join("llms-full.txt")).ok())
        .flatten()
        .map_or(0, |s| approx_tokens(&s));

    // 2. Curated llmstxt.org-compliant /llms.txt (strict cap <= 4,000 tokens)
    let mut llms = String::with_capacity(6144);
    let _ = writeln!(
        llms,
        "# HCL Position Manager (`hpm`)\n\n\
         > Local-first, zero-custody, zero-`dyn` Rust DeFi strategy compiler, 5-pass Flow DAG optimizer, 5-stage convex router, local REVM 42 simulator, and Glacier Ledger web workbench.\n\n\
         ## Core Non-Negotiable Invariants\n\
         - **Zero key custody (`INV-CLI-06`):** `hpm serve` and `apps/web` never accept private keys, mnemonics, or passphrases; `/v1/execute` exports unsigned EIP-1559 payloads verified against `ExecutionId` + `approval_digest`.\n\
         - **Strictly RPC-only (`ADR-001` / `INV-CLI-04`):** Zero third-party indexer, analytics, or external simulation HTTP APIs; all state reads go through eRPC / JSON-RPC pinned to EIP-1898 `block_hash`.\n\
         - **Zero-`dyn` static dispatch:** 0 first-party `pub trait`s across 19 crates; zero floats in financial/HCL math; zero `unsafe`.\n\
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
         - [HCL Language & Compiler]({canonical_prefix}/guides/hcl.md): 3-stage compilation, 19 pure Stage-0 builtins, Modes A/B/C, and 56 diagnostics.\n\
         - [Built-in Protocols (ADR-025)]({canonical_prefix}/guides/protocols.md): 35 modules, 58 protocols, 130 verified bindings, and receipt composition.\n\
         - [Authoring a Custom Protocol]({canonical_prefix}/guides/custom-protocol.md): Zero-Rust ERC-4626 walkthrough, `RegistryOnly`, and Rust math boundary.\n\
         - [Remote Git HCL Modules]({canonical_prefix}/guides/remote-hcl.md): Supported Today (submodules/vendoring + SHA-256) vs Planned Roadmap (`hpm.lock.toml`).\n\
         - [Rust Crates SDK & Extensibility]({canonical_prefix}/guides/rust-sdk.md): 6 real static-dispatch extension points + 6 compiled examples.\n\
         - [Agent Quickstart]({canonical_prefix}/guides/agents.md): Machine-readable endpoints, schemas, and token-budgeted consumption.\n\
         - [Deployment & eRPC Quorum]({canonical_prefix}/guides/deployment.md): Rootless Docker, Helm, K8s PodSecurity restricted, and 2-of-2/2-of-3 eRPC consensus.\n\n\
         ## Machine-Readable Data & Schemas\n\
         - [OpenAPI 3.1.0 Spec]({canonical_prefix}/data/openapi.json): Canonical byte-identical HTTP API spec (18 routes).\n\
         - [CLI Command Tree JSON]({canonical_prefix}/data/commands.json): Complete `clap` flags, env vars, exit codes, and defaults.\n\
         - [Workspace Crates API Index]({canonical_prefix}/data/crates-index.json): Compact `cargo metadata` + `syn` index for all 19 crates.\n\
         - [HCL JSON Schema]({canonical_prefix}/schemas/hcl.schema.json): Blocks, actions, attributes, 19 builtins, and limits.\n\
         - [Diagnostics Catalog JSON]({canonical_prefix}/schemas/diagnostics.json): All 56 `DiagCode` entries.\n\
         - [Protocols Catalog JSON]({canonical_prefix}/schemas/protocols-catalog.json): All 35 ADR-025 modules and SHA-256 pins.\n\
         - [Contracts Manifest JSON]({canonical_prefix}/schemas/contracts-manifest.json): All 118 verified contracts and 80 ABIs.\n\
         - [Docs Inventory Manifest]({canonical_prefix}/docs-manifest.json): SHA-256, bytes, and approximate token counts for every asset.\n\n\
         ## Optional\n\
         - [Full Concatenated Corpus]({canonical_prefix}/llms-full.txt): Complete site Markdown (~{llms_full_tok} tokens; prefer topic shards above to preserve context window).\n\
         - [Rustdoc API Reference]({canonical_prefix}/rustdoc/index.html): Full stable `rustc 1.100.0` HTML crate documentation.",
        cli_t = shard_tokens.get("llms-cli.txt").copied().unwrap_or(0),
        hcl_t = shard_tokens.get("llms-hcl.txt").copied().unwrap_or(0),
        proto_t = shard_tokens.get("llms-protocols.txt").copied().unwrap_or(0),
        crate_t = shard_tokens.get("llms-crates.txt").copied().unwrap_or(0),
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

fn emit_docs_manifest(
    workspace_root: &Path,
    dist_public: &Path,
    canonical_prefix: &str,
) -> Result<usize, String> {
    let git_sha = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(workspace_root)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map_or_else(
            || String::from("unknown"),
            |o| String::from_utf8_lossy(&o.stdout).trim().to_owned(),
        );

    let mut all_files = Vec::new();
    collect_all_files(dist_public, &mut all_files)?;
    all_files.sort();

    let mut entries = Vec::new();
    for path in all_files {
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
        let bytes =
            fs::read(&path).map_err(|e| format!("failed reading {}: {e}", path.display()))?;
        let approx_tok = bytes.len() / 4;
        entries.push(json!({
            "path": format!("/{rel_str}"),
            "url": format!("{canonical_prefix}/{rel_str}"),
            "kind": kind,
            "bytes": bytes.len(),
            "approx_tokens": approx_tok,
            "sha256": sha256_hex(&bytes),
        }));
    }

    let manifest = json!({
        "schema_version": hpm_domain::SCHEMA_VERSION,
        "site_url": canonical_prefix,
        "git_sha": git_sha,
        "entry_count": entries.len(),
        "entries": entries,
    });
    let mut raw = serde_json::to_string_pretty(&manifest)
        .map_err(|e| format!("failed encoding docs-manifest.json: {e}"))?;
    raw.push('\n');
    fs::write(dist_public.join("docs-manifest.json"), raw.as_bytes())
        .map_err(|e| format!("failed writing docs-manifest.json: {e}"))?;

    Ok(entries.len())
}

const fn approx_tokens(text: &str) -> usize {
    text.len().div_ceil(4)
}

fn assert_no_unexpanded_includes_in_html(dist_public: &Path) -> Result<(), String> {
    let mut files = Vec::new();
    collect_all_files(dist_public, &mut files)?;
    for path in files {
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
        let body = fs::read_to_string(&path)
            .map_err(|e| format!("failed reading {}: {e}", path.display()))?;
        if body.contains("[!include") {
            return Err(format!(
                "unexpanded `[!include` directive rendered literally in built output: {rel}"
            ));
        }
    }
    Ok(())
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(), String> {
    fs::create_dir_all(dst).map_err(|e| format!("create_dir_all {}: {e}", dst.display()))?;
    let entries = fs::read_dir(src).map_err(|e| format!("read_dir {}: {e}", src.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("dir entry error: {e}"))?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        if src_path.is_dir() {
            copy_dir_recursive(&src_path, &dst_path)?;
        } else {
            fs::copy(&src_path, &dst_path).map_err(|e| {
                format!(
                    "failed copying {} -> {}: {e}",
                    src_path.display(),
                    dst_path.display()
                )
            })?;
        }
    }
    Ok(())
}

fn collect_all_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    if !dir.is_dir() {
        return Ok(());
    }
    let entries = fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("dir entry error: {e}"))?;
        let path = entry.path();
        if path.is_dir() {
            collect_all_files(&path, out)?;
        } else {
            out.push(path);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::render_rustdoc_index_html;

    /// Every `#` followed by 3 to 8 hex digits and then a non-identifier character.
    fn hex_colour_literals(text: &str) -> Vec<&str> {
        text.match_indices('#')
            .filter_map(|(idx, _)| {
                let rest = text.get(idx.saturating_add(1)..)?;
                let digits = rest
                    .find(|c: char| !c.is_ascii_hexdigit())
                    .unwrap_or(rest.len());
                let ends_word = rest
                    .get(digits..)
                    .and_then(|tail| tail.chars().next())
                    .is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'));
                ((3..=8).contains(&digits) && ends_word)
                    .then(|| text.get(idx..idx.saturating_add(1).saturating_add(digits)))
                    .flatten()
            })
            .collect()
    }

    #[test]
    fn hex_colour_literal_helper_finds_colours_only() {
        assert_eq!(
            hex_colour_literals("a { color: #fff; border: 1px solid #d7dde4 } #main-x #abcdefabc"),
            ["#fff", "#d7dde4"],
            "colours found, ids and long runs ignored"
        );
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
            hex_colour_literals(&outside),
            Vec::<&str>::new(),
            "no hard-coded colour remains outside the bar block"
        );
    }
}
