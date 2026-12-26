#!/usr/bin/env bash
# Fork-safe, deterministic PR visual-diff PNG publisher for HCL Position Manager.
#
# Publishes PNG diff attachments listed in `hpm-native-harness pr-summary`'s
# `attachments-manifest.json` onto an isolated single-commit orphan branch
# (`hpm-visual-diffs` by default) with bounded retention pruning so sticky PR
# comments can render live inline <img> previews without bloating main git history.
#
# Fork / read-only token safety:
#   - On fork PRs (`--is-fork true`) or when write access/token is unavailable,
#     never fails CI: emits `mode: "artifact-fallback"` in `--output-map` so the
#     sticky PR comment cleanly links workflow artifacts instead of broken images.
#   - When zero visual diff attachments exist, skips git push (`mode: "clean-no-upload"`).
#
# Usage:
#   publish-visual-diffs.sh --manifest <attachments-manifest.json>
#                           --pr-number <N> --run-id <ID> --sha <SHA> --repo <OWNER/REPO>
#                           --output-map <published-urls.json>
#                           [--branch hpm-visual-diffs] [--retention-days 14]
#                           [--max-prs 50] [--is-fork false]
#                           [--local-remote /path/to/bare.git] [--dry-run]
set -euo pipefail

MANIFEST=""
PR_NUMBER=""
RUN_ID=""
HEAD_SHA=""
REPO=""
BRANCH="hpm-visual-diffs"
RETENTION_DAYS=14
MAX_PRS=50
IS_FORK="false"
OUTPUT_MAP=""
LOCAL_REMOTE=""
RAW_BASE_OVERRIDE=""
DRY_RUN=0
MAX_FILE_BYTES=$((10 * 1024 * 1024))
MAX_TOTAL_BYTES=$((50 * 1024 * 1024))

usage() {
  cat <<'EOF'
Usage: publish-visual-diffs.sh [options]

Required:
  --manifest <PATH>          Path to attachments-manifest.json from hpm-native-harness pr-summary
  --pr-number <NUM>          Pull request number (digits) or "main" / "dispatch"
  --run-id <ID>              GitHub Actions workflow run ID
  --sha <SHA>                Head commit SHA being tested
  --repo <OWNER/REPO>        Repository slug (e.g. somehowchris/hcl-position-manager)
  --output-map <PATH>        Output path for published-urls.json

Optional:
  --branch <NAME>            Orphan preview branch name (default: hpm-visual-diffs)
  --retention-days <DAYS>    Prune PR preview dirs older than N days (default: 14)
  --max-prs <COUNT>          Maximum retained PR preview directories (default: 50)
  --is-fork <true|false>     Whether the PR originates from a fork (default: false)
  --local-remote <PATH>      Local bare git repo path for hermetic testing
  --raw-base-override <URL>  Override base URL prefix (for testing)
  --dry-run                  Validate manifest & emit mapping without pushing
  -h, --help                 Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --manifest) MANIFEST="$2"; shift 2 ;;
    --pr-number) PR_NUMBER="$2"; shift 2 ;;
    --run-id) RUN_ID="$2"; shift 2 ;;
    --sha) HEAD_SHA="$2"; shift 2 ;;
    --repo) REPO="$2"; shift 2 ;;
    --branch) BRANCH="$2"; shift 2 ;;
    --retention-days) RETENTION_DAYS="$2"; shift 2 ;;
    --max-prs) MAX_PRS="$2"; shift 2 ;;
    --is-fork) IS_FORK="$2"; shift 2 ;;
    --output-map) OUTPUT_MAP="$2"; shift 2 ;;
    --local-remote) LOCAL_REMOTE="$2"; shift 2 ;;
    --raw-base-override) RAW_BASE_OVERRIDE="$2"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "ERROR: Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

for req in MANIFEST PR_NUMBER RUN_ID HEAD_SHA REPO OUTPUT_MAP; do
  if [[ -z "${!req}" ]]; then
    echo "ERROR: Missing required option for ${req}" >&2
    usage >&2
    exit 2
  fi
done

if [[ ! -f "${MANIFEST}" ]]; then
  echo "ERROR: Manifest file not found: ${MANIFEST}" >&2
  exit 1
fi

if ! [[ "${PR_NUMBER}" =~ ^[A-Za-z0-9._-]+$ ]]; then
  echo "ERROR: Invalid --pr-number '${PR_NUMBER}'" >&2
  exit 2
fi

if ! [[ "${RUN_ID}" =~ ^[A-Za-z0-9._-]+$ ]]; then
  echo "ERROR: Invalid --run-id '${RUN_ID}'" >&2
  exit 2
fi

if ! [[ "${RETENTION_DAYS}" =~ ^[0-9]+$ ]] || ! [[ "${MAX_PRS}" =~ ^[0-9]+$ ]]; then
  echo "ERROR: --retention-days and --max-prs must be non-negative integers" >&2
  exit 2
fi

mkdir -p "$(dirname "${OUTPUT_MAP}")"
RUN_ARTIFACTS_URL="https://github.com/${REPO}/actions/runs/${RUN_ID}#artifacts"
PR_DIR="pr-${PR_NUMBER}"

WORKDIR="$(mktemp -d)"
trap 'rm -rf "${WORKDIR}"' EXIT

VALIDATED_JSON="${WORKDIR}/validated-attachments.json"

# Pass 1: validate manifest schema, streaming PNG magic bytes + SHA-256 (64 KiB chunks),
# path safety, and byte budgets; emit published-urls.json directly for all fast-exit modes
# (clean-no-upload, dry-run, fork/missing-token artifact-fallback) in a single Python process.
python3 - "${MANIFEST}" "${VALIDATED_JSON}" "${MAX_FILE_BYTES}" "${MAX_TOTAL_BYTES}" \
  "${OUTPUT_MAP}" "${BRANCH}" "${PR_NUMBER}" "${RUN_ID}" "${REPO}" "${RUN_ARTIFACTS_URL}" \
  "${PR_DIR}" "${RAW_BASE_OVERRIDE}" "${DRY_RUN}" "${IS_FORK}" "${LOCAL_REMOTE}" <<'PYEOF'
import hashlib, json, os, re, sys
from pathlib import Path

(
    manifest_arg, validated_arg, max_file_s, max_total_s,
    out_map_arg, branch, pr_num, run_id, repo, run_artifacts_url,
    pr_dir, raw_base_override, dry_run_s, is_fork, local_remote,
) = sys.argv[1:]

manifest_path = Path(manifest_arg).resolve()
validated_path = Path(validated_arg)
max_file_bytes = int(max_file_s)
max_total_bytes = int(max_total_s)
dry_run = dry_run_s == "1"

PNG_MAGIC = bytes([137, 80, 78, 71, 13, 10, 26, 10])
CHUNK_SIZE = 65536
SAFE_REL_RE = re.compile(r"^[A-Za-z0-9._/-]+\.png$")


def emit_map(mode, reason, commit_sha, base_raw_url, pruned_entries, files):
    payload = {
        "schema_version": "1.0.0",
        "mode": mode,
        "reason": reason,
        "branch": branch,
        "commit_sha": commit_sha,
        "pr_number": pr_num,
        "run_id": run_id,
        "base_raw_url": base_raw_url,
        "run_artifacts_url": run_artifacts_url,
        "pruned_entries": pruned_entries,
        "files": files,
    }
    with open(out_map_arg, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, sort_keys=True)
        fh.write("\n")


manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
raw_attachments = manifest.get("attachments", [])
visual_changes = bool(manifest.get("visual_changes_detected", False))

validated = []
total_bytes = 0
seen_rel = set()

for idx, item in enumerate(raw_attachments):
    rel = str(item.get("publish_rel_path", "")).replace("\\", "/").lstrip("/")
    if not rel or not SAFE_REL_RE.match(rel) or ".." in Path(rel).parts:
        raise SystemExit(f"ERROR: Unsafe publish_rel_path at attachment[{idx}]: {rel!r}")
    if rel in seen_rel:
        continue

    src_raw = str(item.get("source_path", "")).replace("\\", "/")
    if not src_raw:
        raise SystemExit(f"ERROR: Missing source_path at attachment[{idx}]")

    candidates = [Path(src_raw), manifest_path.parent / src_raw]
    src_file = None
    for cand in candidates:
        if cand.is_file():
            src_file = cand.resolve()
            break
    if src_file is None:
        raise SystemExit(f"ERROR: Attachment source_path not found: {src_raw}")

    size = src_file.stat().st_size
    if size <= len(PNG_MAGIC) or size > max_file_bytes:
        raise SystemExit(f"ERROR: Attachment {src_file} size {size} out of bounds (max {max_file_bytes})")

    hasher = hashlib.sha256()
    with src_file.open("rb") as fh:
        first = fh.read(CHUNK_SIZE)
        if not first.startswith(PNG_MAGIC):
            raise SystemExit(f"ERROR: Attachment {src_file} does not have valid PNG signature")
        hasher.update(first)
        while True:
            chunk = fh.read(CHUNK_SIZE)
            if not chunk:
                break
            hasher.update(chunk)

    actual_sha = hasher.hexdigest()
    expected_sha = str(item.get("sha256", "")).strip().lower()
    if expected_sha and actual_sha != expected_sha:
        raise SystemExit(
            f"ERROR: SHA-256 mismatch for {src_file}: manifest={expected_sha} actual={actual_sha}"
        )

    total_bytes += size
    if total_bytes > max_total_bytes:
        # Bound upload volume deterministically without crashing CI
        break

    seen_rel.add(rel)
    validated.append({
        "source_path": str(src_file),
        "publish_rel_path": rel,
        "sha256": actual_sha,
        "bytes": size,
        "platform": str(item.get("platform", "")),
        "scenario_id": str(item.get("scenario_id", "")),
        "step_id": str(item.get("step_id", "")),
        "kind": str(item.get("kind", "")),
    })

count = len(validated)

if count == 0:
    emit_map("clean-no-upload", "no-visual-diff-attachments", "", "", [], {})
    print("No visual diff PNG attachments to publish (clean run).")
    raise SystemExit(0)

if dry_run:
    dry_sha = "dryrun0000000000000000000000000000000000"
    if raw_base_override:
        base_url = f"{raw_base_override.rstrip('/')}/{dry_sha}/{pr_dir}/{run_id}"
    else:
        base_url = f"https://raw.githubusercontent.com/{repo}/{dry_sha}/{pr_dir}/{run_id}"
    base_clean = base_url.rstrip("/")
    files = {a["publish_rel_path"]: f"{base_clean}/{a['publish_rel_path']}" for a in validated}
    emit_map("dry-run", "dry-run-requested", dry_sha, base_url, [], files)
    print(f"[dry-run] Validated {count} PNG attachments ({total_bytes} bytes) -> {base_url}")
    raise SystemExit(0)

if is_fork == "true":
    print(
        "::notice title=Fork PR visual-diff fallback::"
        "Fork PR detected; skipping orphan-branch image publish and linking workflow artifacts instead."
    )
    emit_map("artifact-fallback", "fork-pr-read-only", "", "", [], {})
    raise SystemExit(0)

if not local_remote and not os.environ.get("GITHUB_TOKEN", ""):
    print(
        "::notice title=Visual-diff fallback::"
        "GITHUB_TOKEN is unset; skipping orphan-branch image publish and linking workflow artifacts instead."
    )
    emit_map("artifact-fallback", "missing-github-token", "", "", [], {})
    raise SystemExit(0)

validated_path.write_text(
    json.dumps({
        "visual_changes_detected": visual_changes,
        "count": count,
        "total_bytes": total_bytes,
        "attachments": validated,
    }, indent=2) + "\n",
    encoding="utf-8",
)
PYEOF

# Pass 1 handles all fast-exit modes without writing VALIDATED_JSON.
if [[ ! -f "${VALIDATED_JSON}" ]]; then
  exit 0
fi

# Build isolated staging repository and publish a single-commit orphan snapshot.
STAGE="${WORKDIR}/stage"
mkdir -p "${STAGE}"
git -C "${STAGE}" init -q

GIT_AUTH_ARGS=()
if [[ -n "${LOCAL_REMOTE}" ]]; then
  REMOTE_URL="${LOCAL_REMOTE}"
else
  REMOTE_URL="https://github.com/${REPO}.git"
  BASIC_AUTH="$(printf 'x-access-token:%s' "${GITHUB_TOKEN}" | base64 | tr -d '\n')"
  GIT_AUTH_ARGS=(-c "http.extraheader=AUTHORIZATION: basic ${BASIC_AUTH}")
fi

# Fetch existing orphan branch tip (depth 1) if present so other active PR previews stay live.
if git -C "${STAGE}" "${GIT_AUTH_ARGS[@]}" fetch --depth 1 "${REMOTE_URL}" "refs/heads/${BRANCH}:refs/remotes/origin/${BRANCH}" >/dev/null 2>&1; then
  git -C "${STAGE}" checkout -q --detach "refs/remotes/origin/${BRANCH}"
else
  echo "Initializing new orphan visual preview branch '${BRANCH}'."
fi

# Replace only this PR's preview directory so repeated pushes to the same PR never accumulate bloat.
rm -rf "${STAGE:?}/${PR_DIR}"
mkdir -p "${STAGE}/${PR_DIR}/${RUN_ID}"

# Pass 2: copy validated PNGs, prune retained previews, commit orphan snapshot, push, and emit map.
python3 - "${VALIDATED_JSON}" "${STAGE}" "${PR_DIR}" "${RUN_ID}" \
  "${PR_NUMBER}" "${HEAD_SHA}" "${RETENTION_DAYS}" "${MAX_PRS}" \
  "${OUTPUT_MAP}" "${BRANCH}" "${REPO}" "${RUN_ARTIFACTS_URL}" \
  "${RAW_BASE_OVERRIDE}" "${LOCAL_REMOTE}" "${REMOTE_URL}" <<'PYEOF'
import base64, json, os, shutil, subprocess, sys, time
from datetime import datetime, timezone
from pathlib import Path

(
    val_path, stage_str, pr_dir_name, run_id, pr_num, head_sha,
    retention_days_s, max_prs_s, out_map_arg, branch, repo,
    run_artifacts_url, raw_base_override, local_remote, remote_url,
) = sys.argv[1:]

stage = Path(stage_str)
target_run_dir = stage / pr_dir_name / run_id
val = json.loads(Path(val_path).read_text(encoding="utf-8"))

for att in val["attachments"]:
    dest = target_run_dir / att["publish_rel_path"]
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(att["source_path"], dest)

now_epoch = int(time.time())
now_utc = datetime.fromtimestamp(now_epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

meta = {
    "schema_version": "1.0.0",
    "pr_number": pr_num,
    "run_id": run_id,
    "head_sha": head_sha,
    "published_at_epoch": now_epoch,
    "published_at_utc": now_utc,
    "file_count": val["count"],
    "total_bytes": val["total_bytes"],
}
(stage / pr_dir_name / "metadata.json").write_text(
    json.dumps(meta, indent=2, sort_keys=True) + "\n", encoding="utf-8"
)

# Write branch README explaining this isolated orphan store
readme = stage / "README.md"
readme.write_text(
    "# hpm-visual-diffs (Automated Orphan Preview Branch)\n\n"
    "Ephemeral, single-commit orphan branch storing PR visual-diff PNG previews\n"
    "for HCL Position Manager native UI CI. History is intentionally squashed to\n"
    "a single commit on every publish and old PR directories are pruned automatically.\n",
    encoding="utf-8",
)

# Bounded retention pruning across other pr-* directories
retention_secs = int(retention_days_s) * 86400
max_prs = int(max_prs_s)
pruned = []
survivors = []

for entry in sorted(stage.iterdir()):
    if not entry.is_dir() or not entry.name.startswith("pr-"):
        continue
    if entry.name == pr_dir_name:
        survivors.append((now_epoch, entry.name, entry))
        continue
    meta_file = entry / "metadata.json"
    ts = 0
    if meta_file.is_file():
        try:
            ts = int(json.loads(meta_file.read_text(encoding="utf-8")).get("published_at_epoch", 0))
        except (ValueError, OSError, json.JSONDecodeError):
            ts = 0
    if ts == 0 or (now_epoch - ts) > retention_secs:
        shutil.rmtree(entry, ignore_errors=True)
        pruned.append(entry.name)
    else:
        survivors.append((ts, entry.name, entry))

if max_prs > 0 and len(survivors) > max_prs:
    # Sort oldest first, never prune current PR
    others = sorted((s for s in survivors if s[1] != pr_dir_name), key=lambda x: (x[0], x[1]))
    excess = len(survivors) - max_prs
    for _, name, path in others[:excess]:
        shutil.rmtree(path, ignore_errors=True)
        pruned.append(name)

pruned.sort()


def emit_map(mode, reason, commit_sha, base_raw_url, files):
    payload = {
        "schema_version": "1.0.0",
        "mode": mode,
        "reason": reason,
        "branch": branch,
        "commit_sha": commit_sha,
        "pr_number": pr_num,
        "run_id": run_id,
        "base_raw_url": base_raw_url,
        "run_artifacts_url": run_artifacts_url,
        "pruned_entries": pruned,
        "files": files,
    }
    with open(out_map_arg, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, sort_keys=True)
        fh.write("\n")


# Build a single parentless orphan commit so binary PNG history stays O(1) commit forever.
subprocess.run(["git", "-C", stage_str, "add", "-A"], check=True)
tree_sha = subprocess.check_output(
    ["git", "-C", stage_str, "write-tree"], text=True
).strip()

commit_env = os.environ.copy()
commit_env.update({
    "GIT_AUTHOR_NAME": "hpm-native-ci[bot]",
    "GIT_AUTHOR_EMAIL": "hpm-native-ci[bot]@users.noreply.github.com",
    "GIT_COMMITTER_NAME": "hpm-native-ci[bot]",
    "GIT_COMMITTER_EMAIL": "hpm-native-ci[bot]@users.noreply.github.com",
})
commit_msg = f"chore(native-ci): publish visual diffs for {pr_dir_name} (run {run_id}, sha {head_sha[:12]})"
commit_sha = subprocess.check_output(
    ["git", "-C", stage_str, "commit-tree", tree_sha, "-m", commit_msg],
    text=True,
    env=commit_env,
).strip()

git_auth_args = []
if not local_remote:
    basic = base64.b64encode(
        f"x-access-token:{os.environ.get('GITHUB_TOKEN', '')}".encode("utf-8")
    ).decode("ascii")
    git_auth_args = ["-c", f"http.extraheader=AUTHORIZATION: basic {basic}"]

push_res = subprocess.run(
    ["git", "-C", stage_str, *git_auth_args, "push", "--force", remote_url, f"{commit_sha}:refs/heads/{branch}"],
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
    check=False,
)
if push_res.returncode != 0:
    print(
        "::notice title=Visual-diff push fallback::"
        f"Push to refs/heads/{branch} was declined (read-only token or branch protection); "
        "falling back to workflow artifact links."
    )
    emit_map("artifact-fallback", "push-declined-fallback", "", "", {})
    raise SystemExit(0)

if raw_base_override:
    base_raw_url = f"{raw_base_override.rstrip('/')}/{commit_sha}/{pr_dir_name}/{run_id}"
elif local_remote:
    base_raw_url = f"file://{local_remote}#{commit_sha}/{pr_dir_name}/{run_id}"
else:
    base_raw_url = f"https://raw.githubusercontent.com/{repo}/{commit_sha}/{pr_dir_name}/{run_id}"

base_clean = base_raw_url.rstrip("/")
files = {a["publish_rel_path"]: f"{base_clean}/{a['publish_rel_path']}" for a in val["attachments"]}
emit_map("published", "orphan-branch-published", commit_sha, base_raw_url, files)
print(
    f"Published {val['count']} visual diff PNGs ({val['total_bytes']} bytes) to "
    f"{branch}@{commit_sha[:12]} (pruned={json.dumps(pruned)})."
)
PYEOF
