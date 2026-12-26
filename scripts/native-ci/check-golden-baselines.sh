#!/usr/bin/env bash
# Golden visual & accessibility baseline integrity checker and dry-run update helper.
#
# Modes:
#   --check (default)    Verify golden directory structure, PNG signatures, JSON validity,
#                        file size bounds, and every SHA-256 digest recorded in manifest.json.
#   --dry-run-update     Stage updated golden baselines into --stage-out (never mutates git
#                        working tree) using `hpm-native-harness run --update-goldens`, then
#                        emit a diff summary suitable for CI artifact inspection.
#
# Usage:
#   check-golden-baselines.sh --goldens tools/native-harness/fixtures/goldens [--check]
#   check-golden-baselines.sh --dry-run-update --harness-bin <BIN> \
#                             --suite <SUITE_TOML> --goldens <DIR> --stage-out <OUT_DIR>
set -euo pipefail

MODE="check"
GOLDENS_DIR="tools/native-harness/fixtures/goldens"
SUITE_PATH="tools/native-harness/fixtures/suites/glacier-core.toml"
HARNESS_BIN=""
STAGE_OUT=""
PLATFORM_LABEL="linux-desktop"
MAX_PNG_BYTES=$((5 * 1024 * 1024))

usage() {
  cat <<'EOF'
Usage: check-golden-baselines.sh [options]

Options:
  --check                  Verify committed golden baselines & manifest.json SHA-256 digests (default)
  --dry-run-update         Stage updated golden baselines in --stage-out without touching git tree
  --goldens <DIR>          Golden baseline directory (default: tools/native-harness/fixtures/goldens)
  --suite <PATH>           Scenario suite TOML for dry-run update
  --harness-bin <PATH>     Path to compiled hpm-native-harness binary (required for --dry-run-update)
  --stage-out <DIR>        Output staging directory for --dry-run-update
  --platform-label <STR>   Platform label for dry-run regeneration (default: linux-desktop)
  -h, --help               Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --check) MODE="check"; shift ;;
    --dry-run-update) MODE="dry-run-update"; shift ;;
    --goldens) GOLDENS_DIR="$2"; shift 2 ;;
    --suite) SUITE_PATH="$2"; shift 2 ;;
    --harness-bin) HARNESS_BIN="$2"; shift 2 ;;
    --stage-out) STAGE_OUT="$2"; shift 2 ;;
    --platform-label) PLATFORM_LABEL="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "ERROR: Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

PYTHON_BIN="python3"
if ! command -v python3 >/dev/null 2>&1 || ! python3 -c "import sys" >/dev/null 2>&1; then
  PYTHON_BIN="python"
fi

verify_goldens_dir() {
  local target_dir="$1"
  if [[ ! -d "${target_dir}" ]]; then
    echo "ERROR: Golden baselines directory not found: ${target_dir}" >&2
    exit 1
  fi

  "${PYTHON_BIN}" - "${target_dir}" "${MAX_PNG_BYTES}" <<'PYEOF'
import hashlib, json, sys
from pathlib import Path

root = Path(sys.argv[1]).resolve()
max_png_bytes = int(sys.argv[2])
PNG_MAGIC = bytes([137, 80, 78, 71, 13, 10, 26, 10])

png_files = sorted(root.rglob("*.png"))
json_files = sorted(root.rglob("*.json"))
errors = []

for png in png_files:
    rel = png.relative_to(root).as_posix()
    size = png.stat().st_size
    if size <= len(PNG_MAGIC):
        errors.append(f"{rel}: PNG file too small ({size} bytes)")
        continue
    if size > max_png_bytes:
        errors.append(f"{rel}: PNG file exceeds max size ({size} > {max_png_bytes} bytes)")
        continue
    if not png.read_bytes().startswith(PNG_MAGIC):
        errors.append(f"{rel}: invalid PNG file signature")

for jf in json_files:
    rel = jf.relative_to(root).as_posix()
    try:
        json.loads(jf.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        errors.append(f"{rel}: invalid JSON ({exc})")

manifest_path = root / "manifest.json"
checked_digests = 0

def verify_digest(rel_path: str, expected_hex: str, label: str):
    global checked_digests
    clean_rel = rel_path.replace("\\", "/").lstrip("/")
    p = Path(clean_rel)
    if not clean_rel or ".." in p.parts:
        errors.append(f"manifest.json ({label}): unsafe relative path {rel_path!r}")
        return
    full = (root / p).resolve()
    try:
        full.relative_to(root)
    except ValueError:
        errors.append(f"manifest.json ({label}): path escapes goldens root: {rel_path!r}")
        return
    if not full.is_file():
        errors.append(f"manifest.json ({label}): referenced file missing: {clean_rel}")
        return
    actual = hashlib.sha256(full.read_bytes()).hexdigest()
    exp = expected_hex.strip().lower()
    if exp and actual != exp:
        errors.append(
            f"manifest.json ({label}): SHA-256 mismatch for {clean_rel} (manifest={exp}, actual={actual})"
        )
        return
    checked_digests += 1

if manifest_path.is_file():
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    entries = (
        manifest.get("entries")
        or manifest.get("goldens")
        or manifest.get("baselines")
        or manifest.get("steps")
        or []
    )
    if isinstance(entries, dict):
        iterable = list(entries.items())
    elif isinstance(entries, list):
        iterable = [(str(i), item) for i, item in enumerate(entries)]
    else:
        errors.append("manifest.json: entries/goldens/baselines field must be object or array")
        iterable = []

    for key, item in iterable:
        if not isinstance(item, dict):
            continue
        # Support common schema field shapes from hpm-native-harness
        png_rel = (
            item.get("png_path")
            or item.get("image_path")
            or item.get("baseline_png")
            or item.get("png")
            or item.get("path")
            or ""
        )
        png_sha = (
            item.get("png_sha256")
            or item.get("image_sha256")
            or item.get("sha256")
            or item.get("baseline_sha256")
            or ""
        )
        if png_rel and png_sha:
            verify_digest(str(png_rel), str(png_sha), f"{key}.png")
        a11y_rel = (
            item.get("a11y_path")
            or item.get("a11y_json")
            or item.get("baseline_a11y_json")
            or item.get("a11y")
            or ""
        )
        a11y_sha = item.get("a11y_sha256") or ""
        if a11y_rel and a11y_sha:
            verify_digest(str(a11y_rel), str(a11y_sha), f"{key}.a11y")
else:
    errors.append("manifest.json: missing golden manifest in goldens root")

if errors:
    print("GOLDEN BASELINE CHECK FAILED:", file=sys.stderr)
    for err in errors:
        print(f"  - {err}", file=sys.stderr)
    sys.exit(1)

print(
    f"OK: Golden baselines verified ({len(png_files)} PNGs, {len(json_files)} JSONs, "
    f"{checked_digests} SHA-256 manifest digests) in {root}"
)
PYEOF
}

if [[ "${MODE}" == "check" ]]; then
  verify_goldens_dir "${GOLDENS_DIR}"
  exit 0
fi

# Dry-run golden regeneration mode (never mutates committed files)
if [[ -z "${HARNESS_BIN}" ]] || [[ ! -x "${HARNESS_BIN}" ]]; then
  echo "ERROR: --harness-bin must point to an executable hpm-native-harness binary" >&2
  exit 2
fi
if [[ -z "${STAGE_OUT}" ]]; then
  echo "ERROR: --stage-out is required for --dry-run-update" >&2
  exit 2
fi
if [[ ! -f "${SUITE_PATH}" ]]; then
  echo "ERROR: Scenario suite not found: ${SUITE_PATH}" >&2
  exit 1
fi

rm -rf "${STAGE_OUT}"
mkdir -p "${STAGE_OUT}/goldens" "${STAGE_OUT}/report"
if [[ -d "${GOLDENS_DIR}" ]]; then
  cp -R "${GOLDENS_DIR}/." "${STAGE_OUT}/goldens/"
fi

echo "Running dry-run visual baseline regeneration into isolated staging dir ${STAGE_OUT}/goldens..."
"${HARNESS_BIN}" run \
  --suite "${SUITE_PATH}" \
  --driver synthetic \
  --platform-label "${PLATFORM_LABEL}" \
  --goldens "${STAGE_OUT}/goldens" \
  --out "${STAGE_OUT}/report" \
  --update-goldens \
  --format json

verify_goldens_dir "${STAGE_OUT}/goldens"

# Summarize differences between committed goldens and staged regenerated goldens
"${PYTHON_BIN}" - "${GOLDENS_DIR}" "${STAGE_OUT}/goldens" "${STAGE_OUT}/baseline-diff-summary.json" <<'PYEOF'
import hashlib, json, sys
from pathlib import Path

orig = Path(sys.argv[1]).resolve() if Path(sys.argv[1]).exists() else None
staged = Path(sys.argv[2]).resolve()
out_path = Path(sys.argv[3])

def digest_tree(root: Path | None):
    if root is None or not root.is_dir():
        return {}
    return {
        p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }

a = digest_tree(orig)
b = digest_tree(staged)
added = sorted(set(b) - set(a))
removed = sorted(set(a) - set(b))
modified = sorted(k for k in (set(a) & set(b)) if a[k] != b[k])

summary = {
    "added": added,
    "removed": removed,
    "modified": modified,
    "unchanged_count": len(set(a) & set(b)) - len(modified),
    "changed_total": len(added) + len(removed) + len(modified),
}
out_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
print(json.dumps(summary, indent=2))
PYEOF

echo "Dry-run baseline staging complete (committed tree untouched). Inspect ${STAGE_OUT} to review proposed updates."
