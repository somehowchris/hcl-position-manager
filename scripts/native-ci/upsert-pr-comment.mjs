#!/usr/bin/env node
/**
 * Zero-dependency sticky PR comment manager for HCL Position Manager Native CI.
 *
 * Uses Node 22+ built-in `fetch` (zero external npm packages) to upsert a single
 * marker-tagged sticky comment (`<!-- hpm-native-visual-diff -->`) from
 * `hpm-native-harness pr-summary` output and `publish-visual-diffs.sh` metadata.
 *
 * Behavior:
 *   - Visual / a11y / motion regressions detected:
 *       Creates or updates the sticky PR comment with inline <img> previews
 *       (when published to the orphan preview branch) or graceful fork artifact
 *       links, interactive HTML time-travel trace link, and exact
 *       `hpm-native-harness approve` instructions.
 *   - Zero regressions & zero visual diffs:
 *       Updates any EXISTING sticky comment to
 *       a summary of the submitted platform reports,
 *       and NEVER creates a new comment on clean PRs (zero comment spam).
 *   - Fork PR / read-only token:
 *       Gracefully degrades without failing CI, always writing `--output-md`
 *       and appending to `$GITHUB_STEP_SUMMARY` when available.
 */

import fs from "node:fs";
import path from "node:path";
import process from "node:process";

const DEFAULT_MARKER = "<!-- hpm-native-visual-diff -->";
const MAX_COMMENT_CHARS = 64000;

function printUsage() {
  const msg = `Usage: upsert-pr-comment.mjs [options]

Required:
  --summary-md <PATH>       Markdown produced by hpm-native-harness pr-summary
  --manifest <PATH>         attachments-manifest.json produced by hpm-native-harness pr-summary
  --repo <OWNER/REPO>       GitHub repository slug
  --run-id <ID>             GitHub Actions workflow run ID
  --head-sha <SHA>          Head commit SHA

Optional:
  --pr-number <NUM>         Pull request number (omit on push/workflow_dispatch to skip PR API)
  --published-map <PATH>    published-urls.json from publish-visual-diffs.sh
  --is-fork <true|false>    Whether PR comes from a fork (default: false)
  --marker <HTML_COMMENT>   Sticky comment marker (default: ${DEFAULT_MARKER})
  --output-md <PATH>        Write rendered final comment Markdown here
  --step-summary <PATH>     Append rendered Markdown here (defaults to $GITHUB_STEP_SUMMARY)
  --api-base <URL>          GitHub REST API base URL (default: https://api.github.com)
  --mock-existing <ID|none> Dry-run simulation of existing sticky comment ID
  --dry-run                 Render Markdown and log planned GitHub API action without network calls
  -h, --help                Show this help
`;
  process.stdout.write(msg);
}

function parseArgs(argv) {
  const opts = {
    summaryMd: "",
    manifest: "",
    publishedMap: "",
    prNumber: "",
    repo: "",
    runId: "",
    headSha: "",
    isFork: false,
    marker: DEFAULT_MARKER,
    outputMd: "",
    stepSummary: process.env.GITHUB_STEP_SUMMARY || "",
    apiBase: "https://api.github.com",
    mockExisting: "none",
    dryRun: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const next = () => {
      if (i + 1 >= argv.length) {
        throw new Error(`Missing value for ${arg}`);
      }
      i += 1;
      return argv[i];
    };
    switch (arg) {
      case "--summary-md":
        opts.summaryMd = next();
        break;
      case "--manifest":
        opts.manifest = next();
        break;
      case "--published-map":
        opts.publishedMap = next();
        break;
      case "--pr-number":
        opts.prNumber = next();
        break;
      case "--repo":
        opts.repo = next();
        break;
      case "--run-id":
        opts.runId = next();
        break;
      case "--head-sha":
        opts.headSha = next();
        break;
      case "--is-fork":
        opts.isFork = next() === "true";
        break;
      case "--marker":
        opts.marker = next();
        break;
      case "--output-md":
        opts.outputMd = next();
        break;
      case "--step-summary":
        opts.stepSummary = next();
        break;
      case "--api-base":
        opts.apiBase = next().replace(/\/+$/, "");
        break;
      case "--mock-existing":
        opts.mockExisting = next();
        break;
      case "--dry-run":
        opts.dryRun = true;
        break;
      case "-h":
      case "--help":
        printUsage();
        process.exit(0);
        break;
      default:
        throw new Error(`Unknown argument: ${arg}`);
    }
  }

  for (const [k, v] of [
    ["--summary-md", opts.summaryMd],
    ["--manifest", opts.manifest],
    ["--repo", opts.repo],
    ["--run-id", opts.runId],
    ["--head-sha", opts.headSha],
  ]) {
    if (!v) {
      throw new Error(`Missing required argument: ${k}`);
    }
  }
  return opts;
}

function readJsonFile(filePath) {
  return JSON.parse(fs.readFileSync(filePath, "utf8"));
}

function renderPlatformTable(platforms) {
  if (!Array.isArray(platforms) || platforms.length === 0) {
    return "";
  }
  const lines = [
    "| Platform | Status | Visual Diffs | A11y Issues | Motion Issues |",
    "| :--- | :--- | ---: | ---: | ---: |",
  ];
  for (const p of platforms) {
    const name = String(p.platform || p.name || "unknown");
    const passed = p.passed !== false && !p.visual_changes_detected && !p.a11y_regressions_detected && !p.motion_regressions_detected;
    const status = passed ? "PASS" : "REGRESSION";
    const vis = Number(p.visual_diffs_count ?? p.visual_diffs ?? 0);
    const a11y = Number(p.a11y_issues_count ?? p.a11y_issues ?? 0);
    const motion = Number(p.motion_issues_count ?? p.motion_issues ?? 0);
    lines.push(`| \`${name}\` | ${status} | ${vis} | ${a11y} | ${motion} |`);
  }
  return lines.join("\n");
}

function buildCommentBody(opts, summaryMdRaw, manifest, publishedMap) {
  const marker = opts.marker;
  const runUrl = `https://github.com/${opts.repo}/actions/runs/${opts.runId}`;
  const artifactsUrl = (publishedMap && publishedMap.run_artifacts_url) || `${runUrl}#artifacts`;
  const shortSha = opts.headSha.slice(0, 12);

  const visualChanges = Boolean(manifest.visual_changes_detected);
  const a11yRegressions = Boolean(manifest.a11y_regressions_detected);
  const motionRegressions = Boolean(manifest.motion_regressions_detected);
  const anyFailure = Boolean(manifest.any_failure) || visualChanges || a11yRegressions || motionRegressions;
  const pubMode = (publishedMap && publishedMap.mode) || "artifact-fallback";

  let cleanedSummary = summaryMdRaw.trim();
  if (cleanedSummary.startsWith(marker)) {
    cleanedSummary = cleanedSummary.slice(marker.length).trim();
  }

  const sections = [marker];

  if (!anyFailure) {
    sections.push("### Native visual and accessibility reports");
    sections.push("");
    sections.push(process.env.NATIVE_SCOPE === "linux-only"
      ? "The Linux desktop report shows no visual or accessibility regressions. This PR skipped macOS, Windows, iOS, watchOS and Android."
      : "The submitted reports show no visual or accessibility regressions.");
    sections.push("");
    if (!process.env.NATIVE_SCOPE && cleanedSummary.length > 0 && !cleanedSummary.includes("All native visual & accessibility checks clean")) {
      sections.push(cleanedSummary);
      sections.push("");
    } else {
      const table = renderPlatformTable(manifest.platforms);
      if (table) {
        sections.push(table);
        sections.push("");
      }
    }
    sections.push(
      `> **Trace & Artifacts:** [Download interactive HTML time-travel trace & platform reports](${artifactsUrl}) · Commit \`${shortSha}\` · [Workflow Run #${opts.runId}](${runUrl})`
    );
  } else {
    if (pubMode === "artifact-fallback" && visualChanges) {
      const reason = opts.isFork
        ? "This pull request originates from a fork, so read-only permissions apply and inline preview branch uploads are skipped by design."
        : "Inline preview branch publishing was unavailable for this run (read-only token or branch policy).";
      sections.push(
        `> [!NOTE]\n> **Fork-Safe Artifact Mode:** ${reason} Download the [visual diff PNGs and interactive HTML time-travel trace from this workflow run](${artifactsUrl}).`
      );
      sections.push("");
    }

    if (cleanedSummary.length > 0) {
      sections.push(cleanedSummary);
    } else {
      sections.push("### Native Visual & Accessibility Regressions Detected");
      sections.push("");
      const table = renderPlatformTable(manifest.platforms);
      if (table) {
        sections.push(table);
      }
    }

    if (!cleanedSummary.includes("hpm-native-harness approve")) {
      sections.push("");
      sections.push("#### Approving Intended Visual Changes");
      sections.push("```bash");
      sections.push("# 1. Inspect the interactive HTML trace artifact from this workflow run.");
      sections.push("# 2. If the visual changes are intentional, update committed golden baselines:");
      sections.push("hpm-native-harness approve \\");
      sections.push("  --report <downloaded-artifact>/report.json \\");
      sections.push("  --goldens tools/native-harness/fixtures/goldens");
      sections.push("# Or via cargo from repo root:");
      sections.push("cargo run --manifest-path tools/native-harness/Cargo.toml -- approve \\");
      sections.push("  --report <downloaded-artifact>/report.json \\");
      sections.push("  --goldens tools/native-harness/fixtures/goldens");
      sections.push("```");
    }

    sections.push("");
    sections.push("---");
    sections.push(
      `Interactive HTML time-travel trace & raw PNG bundles: [Workflow Artifacts](${artifactsUrl}) · Preview mode: \`${pubMode}\` · Commit \`${shortSha}\` · [Run #${opts.runId}](${runUrl})`
    );
  }

  let body = `${sections.join("\n")}\n`;
  if (body.length > MAX_COMMENT_CHARS) {
    const notice = `\n\n> [!WARNING]\n> Output truncated to fit GitHub's comment size limit. Download the full [interactive HTML trace & diff bundle](${artifactsUrl}).\n`;
    body = body.slice(0, MAX_COMMENT_CHARS - notice.length) + notice;
  }
  return { body, anyFailure };
}

async function githubRequest(apiBase, token, httpVerb, endpoint, jsonPayload) {
  const headers = {
    Accept: "application/vnd.github+json",
    Authorization: `Bearer ${token}`,
    "X-GitHub-Api-Version": "2022-11-28",
    "User-Agent": "hpm-native-ci-comment-bot",
  };
  const init = {
    method: httpVerb,
    headers,
  };
  if (jsonPayload !== undefined) {
    headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(jsonPayload);
  }
  const resp = await fetch(`${apiBase}${endpoint}`, init);
  const text = await resp.text();
  let parsed = null;
  try {
    parsed = text ? JSON.parse(text) : null;
  } catch {
    parsed = { raw: text };
  }
  return { status: resp.status, ok: resp.ok, data: parsed };
}

async function findStickyCommentId(apiBase, token, repo, prNumber, marker) {
  for (let page = 1; page <= 10; page += 1) {
    const res = await githubRequest(
      apiBase,
      token,
      "GET",
      `/repos/${repo}/issues/${prNumber}/comments?per_page=100&page=${page}`
    );
    if (!res.ok) {
      return { errorStatus: res.status, commentId: null };
    }
    const comments = Array.isArray(res.data) ? res.data : [];
    for (const c of comments) {
      if (typeof c.body === "string" && c.body.includes(marker)) {
        return { errorStatus: 0, commentId: c.id };
      }
    }
    if (comments.length < 100) {
      break;
    }
  }
  return { errorStatus: 0, commentId: null };
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const summaryMdRaw = fs.readFileSync(opts.summaryMd, "utf8");
  const manifest = readJsonFile(opts.manifest);
  const publishedMap = opts.publishedMap && fs.existsSync(opts.publishedMap)
    ? readJsonFile(opts.publishedMap)
    : null;

  const { body, anyFailure } = buildCommentBody(opts, summaryMdRaw, manifest, publishedMap);

  if (opts.outputMd) {
    fs.mkdirSync(path.dirname(path.resolve(opts.outputMd)), { recursive: true });
    fs.writeFileSync(opts.outputMd, body, "utf8");
  }

  if (opts.stepSummary) {
    try {
      fs.appendFileSync(opts.stepSummary, `\n${body}\n`, "utf8");
    } catch (err) {
      process.stderr.write(`WARN: Could not append to GITHUB_STEP_SUMMARY: ${err.message}\n`);
    }
  }

  if (!opts.prNumber) {
    process.stdout.write(
      JSON.stringify({ action: "skipped-not-a-pr", any_failure: anyFailure, output_md: opts.outputMd }) + "\n"
    );
    return;
  }

  if (opts.dryRun) {
    const existingId = opts.mockExisting !== "none" ? opts.mockExisting : null;
    let action = "noop-clean-no-existing-comment";
    if (anyFailure) {
      action = existingId ? `update-comment:${existingId}` : "create-comment";
    } else if (existingId) {
      action = `update-existing-to-clean:${existingId}`;
    }
    process.stdout.write(
      JSON.stringify({
        mode: "dry-run",
        action,
        pr_number: opts.prNumber,
        any_failure: anyFailure,
        body_chars: body.length,
        has_marker: body.startsWith(opts.marker),
      }) + "\n"
    );
    return;
  }

  const token = process.env.GITHUB_TOKEN || "";
  if (!token) {
    process.stdout.write(
      "::notice title=PR comment skipped::GITHUB_TOKEN is unavailable; rendered native visual summary to workflow step summary instead.\n"
    );
    return;
  }

  const lookup = await findStickyCommentId(opts.apiBase, token, opts.repo, opts.prNumber, opts.marker);
  if (lookup.errorStatus !== 0) {
    if (lookup.errorStatus === 403 || lookup.errorStatus === 404) {
      process.stdout.write(
        `::notice title=PR comment fallback::Cannot read PR #${opts.prNumber} comments (HTTP ${lookup.errorStatus}, likely fork PR token scope); summary written to job step summary.\n`
      );
      return;
    }
    throw new Error(`GitHub API error listing comments on PR #${opts.prNumber}: HTTP ${lookup.errorStatus}`);
  }

  const existingId = lookup.commentId;

  if (!anyFailure && !existingId) {
    process.stdout.write(
      `No reported regressions on PR #${opts.prNumber}. Skipping a new comment.\n`
    );
    return;
  }

  const endpoint = existingId
    ? `/repos/${opts.repo}/issues/comments/${existingId}`
    : `/repos/${opts.repo}/issues/${opts.prNumber}/comments`;
  const httpVerb = existingId ? "PATCH" : "POST";

  const writeRes = await githubRequest(opts.apiBase, token, httpVerb, endpoint, { body });
  if (!writeRes.ok) {
    if (writeRes.status === 403 || writeRes.status === 404) {
      process.stdout.write(
        `::notice title=PR comment read-only fallback::Cannot ${httpVerb} sticky comment on PR #${opts.prNumber} (HTTP ${writeRes.status}, fork PR token scope); summary written to job step summary.\n`
      );
      return;
    }
    throw new Error(
      `GitHub API error (${httpVerb} ${endpoint}): HTTP ${writeRes.status} ${JSON.stringify(writeRes.data)}`
    );
  }

  const verbLabel = existingId ? `Updated sticky comment #${existingId}` : `Created sticky comment #${writeRes.data?.id ?? "unknown"}`;
  process.stdout.write(`${verbLabel} on PR #${opts.prNumber} (any_failure=${anyFailure}).\n`);
}

main().catch((err) => {
  process.stderr.write(`ERROR: ${err.message}\n`);
  process.exit(1);
});
