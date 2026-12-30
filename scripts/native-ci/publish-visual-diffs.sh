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

# Single-process validation, zero-checkout bare git object plumbing (partial blob-limit fetch
# skipping existing PNG blobs + single batched metadata.json read + mktree + uncompressed PNG
# pack push), retention pruning, and published-urls.json emission.
python3 - "${MANIFEST}" "${WORKDIR}" "${MAX_FILE_BYTES}" "${MAX_TOTAL_BYTES}" \
  "${OUTPUT_MAP}" "${BRANCH}" "${PR_NUMBER}" "${RUN_ID}" "${HEAD_SHA}" "${REPO}" \
  "${RUN_ARTIFACTS_URL}" "${PR_DIR}" "${RETENTION_DAYS}" "${MAX_PRS}" \
  "${RAW_BASE_OVERRIDE}" "${DRY_RUN}" "${IS_FORK}" "${LOCAL_REMOTE}" <<'PYEOF'
import base64, hashlib, json, os, re, shutil, subprocess, sys, time
from datetime import datetime, timezone
from pathlib import Path

(
    manifest_arg, workdir_arg, max_file_s, max_total_s,
    out_map_arg, branch, pr_num, run_id, head_sha, repo,
    run_artifacts_url, pr_dir_name, retention_days_s, max_prs_s,
    raw_base_override, dry_run_s, is_fork, local_remote,
) = sys.argv[1:]

manifest_path = Path(manifest_arg).resolve()
workdir = Path(workdir_arg)
max_file_bytes = int(max_file_s)
max_total_bytes = int(max_total_s)
retention_secs = int(retention_days_s) * 86400
max_prs = int(max_prs_s)
dry_run = dry_run_s == "1"

PNG_MAGIC = bytes([137, 80, 78, 71, 13, 10, 26, 10])
CHUNK_SIZE = 65536
SAFE_REL_RE = re.compile(r"^[A-Za-z0-9._/-]+\.png$")
README_TEXT = (
    "# hpm-visual-diffs (Automated Orphan Preview Branch)\n\n"
    "Ephemeral, single-commit orphan branch storing PR visual-diff PNG previews\n"
    "for HCL Position Manager native UI CI. History is intentionally squashed to\n"
    "a single commit on every publish and old PR directories are pruned automatically.\n"
)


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
    })

count = len(validated)

if count == 0:
    emit_map("clean-no-upload", "no-visual-diff-attachments", "", "", [], {})
    print("No visual diff PNG attachments to publish (clean run).")
    raise SystemExit(0)

if dry_run:
    dry_sha = "dryrun0000000000000000000000000000000000"
    if raw_base_override:
        base_url = f"{raw_base_override.rstrip('/')}/{dry_sha}/{pr_dir_name}/{run_id}"
    else:
        base_url = f"https://raw.githubusercontent.com/{repo}/{dry_sha}/{pr_dir_name}/{run_id}"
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

remote_url = local_remote if local_remote else f"https://github.com/{repo}.git"
git_auth_args = []
if not local_remote:
    basic = base64.b64encode(
        f"x-access-token:{os.environ.get('GITHUB_TOKEN', '')}".encode("utf-8")
    ).decode("ascii")
    git_auth_args = ["-c", f"http.extraheader=AUTHORIZATION: basic {basic}"]

commit_env = os.environ.copy()
commit_env.update({
    "GIT_AUTHOR_NAME": "hpm-native-ci[bot]",
    "GIT_AUTHOR_EMAIL": "hpm-native-ci[bot]@users.noreply.github.com",
    "GIT_COMMITTER_NAME": "hpm-native-ci[bot]",
    "GIT_COMMITTER_EMAIL": "hpm-native-ci[bot]@users.noreply.github.com",
})
commit_msg = f"chore(native-ci): publish visual diffs for {pr_dir_name} (run {run_id}, sha {head_sha[:12]})"


def hash_bytes(stage_dir, payload_bytes):
    res = subprocess.run(
        ["git", "-C", stage_dir, "hash-object", "-w", "--stdin"],
        input=payload_bytes,
        stdout=subprocess.PIPE,
        check=True,
    )
    return res.stdout.decode("ascii").strip()


def hash_png_files(stage_dir, source_paths):
    oids = []
    # PNGs are already zlib-compressed; core.compression=0 avoids burning CPU on recompression.
    for start in range(0, len(source_paths), 500):
        batch = source_paths[start:start + 500]
        res = subprocess.run(
            ["git", "-C", stage_dir, "-c", "core.compression=0", "hash-object", "-w", "--no-filters", "--", *batch],
            stdout=subprocess.PIPE,
            check=True,
        )
        oids.extend(res.stdout.decode("ascii").splitlines())
    return oids


def mktree(stage_dir, entries):
    # entries: iterable of (mode_str, obj_type_str, oid_str, name_bytes)
    buf = bytearray()
    for mode, obj_type, oid, name_b in entries:
        buf.extend(f"{mode} {obj_type} {oid}\t".encode("ascii"))
        buf.extend(name_b)
        buf.append(0)
    res = subprocess.run(
        ["git", "-C", stage_dir, "mktree", "-z"],
        input=bytes(buf),
        stdout=subprocess.PIPE,
        check=True,
    )
    return res.stdout.decode("ascii").strip()


def build_nested_tree(stage_dir, tree_dict):
    entries = []
    for name, val in tree_dict.items():
        name_b = name.encode("utf-8")
        if isinstance(val, dict):
            sub_oid = build_nested_tree(stage_dir, val)
            entries.append(("040000", "tree", sub_oid, name_b))
        else:
            entries.append(("100644", "blob", val, name_b))
    return mktree(stage_dir, entries)


def read_metadata_timestamps(stage_dir, other_pr_trees, pr_names):
    if not pr_names:
        return {}
    req_lines = "".join(f"{other_pr_trees[name]}:metadata.json\n" for name in pr_names).encode("ascii")
    proc = subprocess.run(
        ["git", "-C", stage_dir, *git_auth_args, "cat-file", "--batch"],
        input=req_lines,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        check=True,
    )
    data = proc.stdout
    pos = 0
    n = len(data)
    timestamps = {}
    for name in pr_names:
        nl = data.find(b"\n", pos)
        if nl == -1:
            timestamps[name] = 0
            break
        header = data[pos:nl]
        pos = nl + 1
        if (
            header.endswith(b" missing")
            or header.endswith(b" ambiguous")
            or header.endswith(b" excluded")
        ):
            timestamps[name] = 0
            continue
        parts = header.split(b" ", 2)
        if len(parts) != 3:
            timestamps[name] = 0
            continue
        obj_type, size_b = parts[1], parts[2]
        size = int(size_b)
        body = data[pos:pos + size]
        pos += size + 1  # skip trailing newline emitted by cat-file --batch
        if obj_type != b"blob" or pos > n + 1:
            timestamps[name] = 0
            continue
        try:
            timestamps[name] = int(json.loads(body.decode("utf-8")).get("published_at_epoch", 0))
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError, AttributeError):
            timestamps[name] = 0
    return timestamps


def publish_once(stage_path, use_partial_filter):
    if stage_path.exists():
        shutil.rmtree(stage_path)
    stage_path.mkdir(parents=True)
    stage_str = str(stage_path)
    remote_ref = f"refs/remotes/origin/{branch}"
    refspec = f"refs/heads/{branch}:{remote_ref}"

    subprocess.run(["git", "-C", stage_str, "init", "--bare", "-q"], check=True)
    subprocess.run(["git", "-C", stage_str, "remote", "add", "origin", remote_url], check=True)

    has_existing = False
    used_partial = False
    if use_partial_filter:
        # Fetch commit, trees, and tiny metadata.json/README blobs (< 4 KiB) while skipping
        # existing PNG screenshots from other active PRs.
        fetch_res = subprocess.run(
            ["git", "-C", stage_str, *git_auth_args, "fetch", "--depth", "1", "--filter=blob:limit=4k", "origin", refspec],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        if fetch_res.returncode == 0:
            has_existing = True
            used_partial = "filtering not recognized" not in fetch_res.stderr.lower()
        elif "couldn't find remote ref" not in fetch_res.stderr.lower():
            # Fallback for servers that reject --filter outright.
            fallback_res = subprocess.run(
                ["git", "-C", stage_str, *git_auth_args, "fetch", "--depth", "1", "origin", refspec],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
            has_existing = fallback_res.returncode == 0
    else:
        fetch_res = subprocess.run(
            ["git", "-C", stage_str, *git_auth_args, "fetch", "--depth", "1", "origin", refspec],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        has_existing = fetch_res.returncode == 0

    if not has_existing and use_partial_filter:
        print(f"Initializing new orphan visual preview branch '{branch}'.")

    preserved_root = []
    other_pr_trees = {}
    if has_existing:
        ls_raw = subprocess.check_output(["git", "-C", stage_str, "ls-tree", "-z", remote_ref])
        for rec in ls_raw.split(b"\0"):
            if not rec:
                continue
            meta_b, name_b = rec.split(b"\t", 1)
            mode_b, obj_type_b, oid_b = meta_b.split(b" ", 2)
            mode = mode_b.decode("ascii")
            obj_type = obj_type_b.decode("ascii")
            oid = oid_b.decode("ascii")
            name_str = name_b.decode("utf-8", errors="surrogateescape")
            if name_str == pr_dir_name or name_str == "README.md":
                continue
            if obj_type == "tree" and name_str.startswith("pr-"):
                other_pr_trees[name_str] = oid
            else:
                preserved_root.append((mode, obj_type, oid, name_b))

    now_epoch = int(time.time())
    now_utc = datetime.fromtimestamp(now_epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    meta = {
        "schema_version": "1.0.0",
        "pr_number": pr_num,
        "run_id": run_id,
        "head_sha": head_sha,
        "published_at_epoch": now_epoch,
        "published_at_utc": now_utc,
        "file_count": count,
        "total_bytes": total_bytes,
    }
    meta_bytes = (json.dumps(meta, indent=2, sort_keys=True) + "\n").encode("utf-8")

    png_oids = hash_png_files(stage_str, [a["source_path"] for a in validated])
    run_tree_dict = {}
    for att, oid in zip(validated, png_oids):
        parts = att["publish_rel_path"].split("/")
        cur = run_tree_dict
        for seg in parts[:-1]:
            cur = cur.setdefault(seg, {})
        cur[parts[-1]] = oid

    run_tree_oid = build_nested_tree(stage_str, run_tree_dict)
    meta_oid = hash_bytes(stage_str, meta_bytes)
    pr_tree_oid = mktree(
        stage_str,
        [
            ("040000", "tree", run_tree_oid, run_id.encode("utf-8")),
            ("100644", "blob", meta_oid, b"metadata.json"),
        ],
    )
    readme_oid = hash_bytes(stage_str, README_TEXT.encode("utf-8"))

    # Bounded retention pruning across other pr-* directories
    pruned = []
    survivors = [(now_epoch, pr_dir_name, pr_tree_oid)]
    sorted_others = sorted(other_pr_trees)
    timestamps = read_metadata_timestamps(stage_str, other_pr_trees, sorted_others) if has_existing else {}

    for name in sorted_others:
        ts = timestamps.get(name, 0)
        if ts == 0 or (now_epoch - ts) > retention_secs:
            pruned.append(name)
        else:
            survivors.append((ts, name, other_pr_trees[name]))

    if max_prs > 0 and len(survivors) > max_prs:
        others = sorted((s for s in survivors if s[1] != pr_dir_name), key=lambda x: (x[0], x[1]))
        excess = len(survivors) - max_prs
        pruned_excess = set()
        for _, name, _ in others[:excess]:
            pruned.append(name)
            pruned_excess.add(name)
        survivors = [s for s in survivors if s[1] not in pruned_excess]

    pruned.sort()

    root_entries = list(preserved_root)
    root_entries.append(("100644", "blob", readme_oid, b"README.md"))
    for _, name, toid in survivors:
        root_entries.append(("040000", "tree", toid, name.encode("utf-8")))

    tree_sha = mktree(stage_str, root_entries)
    commit_sha = subprocess.check_output(
        ["git", "-C", stage_str, "commit-tree", tree_sha, "-m", commit_msg],
        text=True,
        env=commit_env,
    ).strip()

    push_res = subprocess.run(
        [
            "git", "-C", stage_str,
            "-c", "pack.compression=0",
            "-c", "pack.window=0",
            *git_auth_args,
            "push", "--force", "origin", f"{commit_sha}:refs/heads/{branch}",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    return push_res, commit_sha, pruned, used_partial


push_res, commit_sha, pruned, used_partial = publish_once(workdir / "stage.git", use_partial_filter=True)
if push_res.returncode != 0 and used_partial:
    # If a concurrent force-push invalidated a promisor object referenced from the prior tip,
    # retry once with a full depth-1 fetch before degrading to artifact-fallback.
    err_lower = push_res.stderr.lower()
    if any(tok in err_lower for tok in ("missing", "promisor", "bad object", "unable to read", "did not send")):
        push_res, commit_sha, pruned, _ = publish_once(workdir / "stage-full.git", use_partial_filter=False)

if push_res.returncode != 0:
    print(
        "::notice title=Visual-diff push fallback::"
        f"Push to refs/heads/{branch} was declined (read-only token or branch protection); "
        "falling back to workflow artifact links."
    )
    emit_map("artifact-fallback", "push-declined-fallback", "", "", pruned, {})
    raise SystemExit(0)

if raw_base_override:
    base_raw_url = f"{raw_base_override.rstrip('/')}/{commit_sha}/{pr_dir_name}/{run_id}"
elif local_remote:
    base_raw_url = f"file://{local_remote}#{commit_sha}/{pr_dir_name}/{run_id}"
else:
    base_raw_url = f"https://raw.githubusercontent.com/{repo}/{commit_sha}/{pr_dir_name}/{run_id}"

base_clean = base_raw_url.rstrip("/")
files = {a["publish_rel_path"]: f"{base_clean}/{a['publish_rel_path']}" for a in validated}
emit_map("published", "orphan-branch-published", commit_sha, base_raw_url, pruned, files)
print(
    f"Published {count} visual diff PNGs ({total_bytes} bytes) to "
    f"{branch}@{commit_sha[:12]} (pruned={json.dumps(pruned)})."
)
PYEOF
