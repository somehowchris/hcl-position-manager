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
if ! command -v python3 >/dev/null 2>&1; then
  PYTHON_BIN="python"
elif [[ "${OSTYPE:-}" == msys* || "${OSTYPE:-}" == cygwin* || "${OSTYPE:-}" == win* ]]; then
  if ! python3 -c "import sys" >/dev/null 2>&1; then
    PYTHON_BIN="python"
  fi
fi

verify_goldens_dir() {
  local target_dir="$1"
  if [[ ! -d "${target_dir}" ]]; then
    echo "ERROR: Golden baselines directory not found: ${target_dir}" >&2
    exit 1
  fi

  "${PYTHON_BIN}" -S - "${target_dir}" "${MAX_PNG_BYTES}" <<'PYEOF'
import _thread, hashlib, io, json, os, stat, sys

root_str = os.path.realpath(sys.argv[1])
root_prefix = root_str if root_str.endswith(os.sep) else root_str + os.sep
max_png_bytes = int(sys.argv[2])
PNG_MAGIC = bytes([137, 80, 78, 71, 13, 10, 26, 10])
O_OPEN_FLAGS = os.O_RDONLY | getattr(os, "O_BINARY", 0)
CHUNK_SIZE = 131072
PARALLEL_BYTES_THRESHOLD = 4 * 1024 * 1024

png_entries = []   # (rel_parts, rel_posix, full_path, size, is_sym)
json_entries = []  # (rel_parts, rel_posix, full_path, size, is_sym)
all_files = {}     # rel_posix -> (full_path, size)
has_symlinks = False


def scan_dir(dir_path: str, prefix_parts: tuple[str, ...], prefix_posix: str) -> None:
    global has_symlinks
    with os.scandir(dir_path) as it:
        for entry in it:
            name = entry.name
            is_sym = entry.is_symlink()
            if is_sym:
                has_symlinks = True
            rel_parts = prefix_parts + (name,)
            rel_posix = f"{prefix_posix}/{name}" if prefix_posix else name
            full_path = entry.path
            if entry.is_dir(follow_symlinks=False):
                if name.endswith(".png"):
                    st = entry.stat(follow_symlinks=True)
                    png_entries.append((rel_parts, rel_posix, full_path, st.st_size, is_sym))
                elif name.endswith(".json"):
                    st = entry.stat(follow_symlinks=True)
                    json_entries.append((rel_parts, rel_posix, full_path, st.st_size, is_sym))
                scan_dir(full_path, rel_parts, rel_posix)
            else:
                if is_sym:
                    try:
                        st = entry.stat(follow_symlinks=True)
                        is_reg = stat.S_ISREG(st.st_mode)
                    except OSError:
                        st = None
                        is_reg = False
                else:
                    st = entry.stat(follow_symlinks=False)
                    is_reg = stat.S_ISREG(st.st_mode)
                size = st.st_size if st is not None else -1
                if is_reg:
                    all_files[rel_posix] = (full_path, size)
                if name.endswith(".png"):
                    png_entries.append((rel_parts, rel_posix, full_path, size, is_sym))
                elif name.endswith(".json"):
                    json_entries.append((rel_parts, rel_posix, full_path, size, is_sym))


def read_all_bytes(path: str, size_hint: int) -> bytes:
    fd = os.open(path, O_OPEN_FLAGS)
    try:
        if 0 <= size_hint <= CHUNK_SIZE:
            first = os.read(fd, size_hint + 1 if size_hint > 0 else CHUNK_SIZE)
            if not first:
                return b""
            if size_hint > 0 and len(first) <= size_hint:
                tail = os.read(fd, CHUNK_SIZE)
                if not tail:
                    return first
                chunks = [first, tail]
            else:
                chunks = [first]
        else:
            chunks = []
        while True:
            chunk = os.read(fd, CHUNK_SIZE)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def read_head_bytes(path: str, limit: int) -> bytes:
    fd = os.open(path, O_OPEN_FLAGS)
    try:
        buf = os.read(fd, limit)
        if len(buf) >= limit or not buf:
            return buf
        parts = [buf]
        remaining = limit - len(buf)
        while remaining > 0:
            chunk = os.read(fd, remaining)
            if not chunk:
                break
            parts.append(chunk)
            remaining -= len(chunk)
        return b"".join(parts)
    finally:
        os.close(fd)


def stream_hash_and_head(path: str, need_head: bool, mv: memoryview) -> tuple[str, bytes]:
    hasher = hashlib.sha256()
    head = b""
    fd = os.open(path, O_OPEN_FLAGS)
    with io.FileIO(fd, "r", closefd=True) as fh:
        while True:
            n = fh.readinto(mv)
            if not n:
                break
            if need_head and len(head) < len(PNG_MAGIC):
                take = min(n, len(PNG_MAGIC) - len(head))
                head += bytes(mv[:take])
            hasher.update(mv[:n])
    return hasher.hexdigest(), head


scan_dir(root_str, (), "")
png_entries.sort(key=lambda item: item[0])
json_entries.sort(key=lambda item: item[0])

manifest_path_str = os.path.join(root_str, "manifest.json")
manifest_info = all_files.get("manifest.json")
manifest_exists = manifest_info is not None or os.path.isfile(manifest_path_str)
manifest_obj = None
manifest_raw = None
manifest_valid_json = False
manifest_shape_error = None
manifest_checks = []
pending_hash = {}  # resolved_path -> size

if manifest_exists:
    manifest_full = manifest_info[0] if manifest_info is not None else manifest_path_str
    manifest_size = manifest_info[1] if manifest_info is not None else os.stat(manifest_path_str).st_size
    try:
        manifest_raw = read_all_bytes(manifest_full, manifest_size)
        parsed = json.loads(manifest_raw.decode("utf-8"))
        manifest_valid_json = True
        if isinstance(parsed, dict):
            manifest_obj = parsed
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        manifest_obj = None
        manifest_raw = None

if manifest_obj is not None:
    entries = (
        manifest_obj.get("entries")
        or manifest_obj.get("goldens")
        or manifest_obj.get("baselines")
        or manifest_obj.get("steps")
        or []
    )
    if isinstance(entries, dict):
        iterable = list(entries.items())
    elif isinstance(entries, list):
        iterable = [(str(i), item) for i, item in enumerate(entries)]
    else:
        manifest_shape_error = "manifest.json: entries/goldens/baselines field must be object or array"
        iterable = []

    def queue_digest(rel_path: str, expected_hex: str, label: str) -> None:
        clean_rel = rel_path.replace("\\", "/").lstrip("/")
        if not clean_rel or ".." in clean_rel.split("/"):
            manifest_checks.append(("err", f"manifest.json ({label}): unsafe relative path {rel_path!r}"))
            return
        if not has_symlinks and clean_rel in all_files:
            full_str, fsize = all_files[clean_rel]
            manifest_checks.append(("hash", full_str, clean_rel, expected_hex.strip().lower(), label))
            pending_hash[full_str] = fsize
            return
        full_str = os.path.realpath(os.path.join(root_str, clean_rel))
        if full_str != root_str and not full_str.startswith(root_prefix):
            manifest_checks.append(("err", f"manifest.json ({label}): path escapes goldens root: {rel_path!r}"))
            return
        if not os.path.isfile(full_str):
            manifest_checks.append(("err", f"manifest.json ({label}): referenced file missing: {clean_rel}"))
            return
        fsize = os.stat(full_str).st_size
        manifest_checks.append(("hash", full_str, clean_rel, expected_hex.strip().lower(), label))
        pending_hash[full_str] = fsize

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
            queue_digest(str(png_rel), str(png_sha), f"{key}.png")
        a11y_rel = (
            item.get("a11y_path")
            or item.get("a11y_json")
            or item.get("baseline_a11y_json")
            or item.get("a11y")
            or ""
        )
        a11y_sha = item.get("a11y_sha256") or ""
        if a11y_rel and a11y_sha:
            queue_digest(str(a11y_rel), str(a11y_sha), f"{key}.a11y")
    manifest_obj = True  # Release parsed manifest dict before bulk I/O

png_errors = {}
json_errors = {}
digests = {}
io_tasks = []  # GIL-free I/O & SHA-256 work: (weight, kind, payload)

if manifest_valid_json and manifest_raw is not None:
    manifest_resolved = os.path.realpath(manifest_path_str) if has_symlinks else manifest_path_str
    if manifest_resolved in pending_hash:
        digests[manifest_resolved] = hashlib.sha256(manifest_raw).hexdigest()
        del pending_hash[manifest_resolved]
    manifest_raw = None

for idx, (_parts, rel, full_path, size, is_sym) in enumerate(png_entries):
    if size < 0:
        size = os.stat(full_path).st_size
    if size <= len(PNG_MAGIC):
        png_errors[idx] = f"{rel}: PNG file too small ({size} bytes)"
        continue
    if size > max_png_bytes:
        png_errors[idx] = f"{rel}: PNG file exceeds max size ({size} > {max_png_bytes} bytes)"
        continue
    resolved = os.path.realpath(full_path) if (is_sym or has_symlinks) else full_path
    if resolved in pending_hash:
        del pending_hash[resolved]
        io_tasks.append((max(size, 4096), "png_hash", (idx, rel, full_path, resolved)))
    else:
        io_tasks.append((8, "png_head", (idx, rel, full_path)))

# Phase 1 (main thread, zero GIL contention): single-pass JSON validation + SHA-256
for idx, (_parts, rel, full_path, size, is_sym) in enumerate(json_entries):
    if rel == "manifest.json" and manifest_valid_json:
        continue
    resolved = os.path.realpath(full_path) if (is_sym or has_symlinks) else full_path
    want_hash = resolved if resolved in pending_hash else None
    if want_hash is not None:
        del pending_hash[want_hash]
    try:
        raw = read_all_bytes(full_path, size)
    except OSError:
        try:
            with open(full_path, "r", encoding="utf-8") as fh:
                json.loads(fh.read())
        except (OSError, json.JSONDecodeError) as exc:
            json_errors[idx] = f"{rel}: invalid JSON ({exc})"
        continue
    if want_hash is not None:
        digests[want_hash] = hashlib.sha256(raw).hexdigest()
    text = raw.decode("utf-8")
    del raw
    try:
        json.loads(text)
    except json.JSONDecodeError:
        del text
        try:
            with open(full_path, "r", encoding="utf-8") as fh:
                json.loads(fh.read())
        except (OSError, json.JSONDecodeError) as exc:
            json_errors[idx] = f"{rel}: invalid JSON ({exc})"
    else:
        del text

for resolved, fsize in pending_hash.items():
    io_tasks.append((max(fsize, 4096), "hash_only", resolved))


def run_io_batch(batch):
    local_png_err = {}
    local_digests = {}
    buf = bytearray(CHUNK_SIZE)
    mv = memoryview(buf)
    try:
        for _weight, kind, payload in batch:
            if kind == "png_hash":
                idx, rel, full_path, resolved = payload
                digest, head = stream_hash_and_head(full_path, True, mv)
                local_digests[resolved] = digest
                if not head.startswith(PNG_MAGIC):
                    local_png_err[idx] = f"{rel}: invalid PNG file signature"
            elif kind == "png_head":
                idx, rel, full_path = payload
                head = read_head_bytes(full_path, len(PNG_MAGIC))
                if not head.startswith(PNG_MAGIC):
                    local_png_err[idx] = f"{rel}: invalid PNG file signature"
            else:
                digest, _ = stream_hash_and_head(payload, False, mv)
                local_digests[payload] = digest
    finally:
        mv.release()
    return local_png_err, local_digests


# Phase 2 (parallel GIL-free C I/O + SHA-256 via lightweight _thread workers)
total_io_bytes = sum(t[0] for t in io_tasks)
if total_io_bytes >= PARALLEL_BYTES_THRESHOLD and len(io_tasks) >= 4:
    workers = min(8, max(2, os.cpu_count() or 2), len(io_tasks))
    buckets = [[] for _ in range(workers)]
    loads = [0] * workers
    for task in sorted(io_tasks, key=lambda t: t[0], reverse=True):
        min_idx = min(range(workers), key=loads.__getitem__)
        buckets[min_idx].append(task)
        loads[min_idx] += task[0]
    active_buckets = [b for b in buckets if b]
    num_w = len(active_buckets)
    results = [None] * num_w
    worker_exc = [None] * num_w
    done_locks = [_thread.allocate_lock() for _ in range(num_w)]
    for lk in done_locks:
        lk.acquire()

    def worker_fn(slot: int, batch) -> None:
        try:
            results[slot] = run_io_batch(batch)
        except BaseException as exc:
            worker_exc[slot] = exc
        finally:
            done_locks[slot].release()

    started = 1
    try:
        for slot in range(1, num_w):
            _thread.start_new_thread(worker_fn, (slot, active_buckets[slot]))
            started += 1
    except BaseException:
        for slot in range(1, started):
            done_locks[slot].acquire()
        raise
    worker_fn(0, active_buckets[0])
    for slot in range(started):
        done_locks[slot].acquire()
    for exc in worker_exc:
        if exc is not None:
            raise exc
    for lp, ld in results:
        png_errors.update(lp)
        digests.update(ld)
else:
    lp, ld = run_io_batch(io_tasks)
    png_errors.update(lp)
    digests.update(ld)

errors = []
for idx in range(len(png_entries)):
    err = png_errors.get(idx)
    if err is not None:
        errors.append(err)
for idx in range(len(json_entries)):
    err = json_errors.get(idx)
    if err is not None:
        errors.append(err)

checked_digests = 0
if manifest_exists:
    if manifest_obj is None:
        # Preserve exact exception behavior for malformed or non-object manifest.json
        with open(manifest_path_str, "r", encoding="utf-8") as fh:
            manifest_fallback = json.loads(fh.read())
        manifest_fallback.get("entries")
    if manifest_shape_error is not None:
        errors.append(manifest_shape_error)
    fallback_buf = None
    fallback_mv = None
    try:
        for item in manifest_checks:
            if item[0] == "err":
                errors.append(item[1])
                continue
            _, full_str, clean_rel, exp, label = item
            actual = digests.get(full_str)
            if actual is None:
                if fallback_mv is None:
                    fallback_buf = bytearray(CHUNK_SIZE)
                    fallback_mv = memoryview(fallback_buf)
                actual, _ = stream_hash_and_head(full_str, False, fallback_mv)
                digests[full_str] = actual
            if exp and actual != exp:
                errors.append(
                    f"manifest.json ({label}): SHA-256 mismatch for {clean_rel} (manifest={exp}, actual={actual})"
                )
                continue
            checked_digests += 1
    finally:
        if fallback_mv is not None:
            fallback_mv.release()
else:
    errors.append("manifest.json: missing golden manifest in goldens root")

if errors:
    print("GOLDEN BASELINE CHECK FAILED:", file=sys.stderr)
    for err in errors:
        print(f"  - {err}", file=sys.stderr)
    sys.exit(1)

print(
    f"OK: Golden baselines verified ({len(png_entries)} PNGs, {len(json_entries)} JSONs, "
    f"{checked_digests} SHA-256 manifest digests) in {root_str}"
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
"${PYTHON_BIN}" -S - "${GOLDENS_DIR}" "${STAGE_OUT}/goldens" "${STAGE_OUT}/baseline-diff-summary.json" <<'PYEOF'
import _thread, io, json, os, sys

orig_str = os.path.realpath(sys.argv[1]) if os.path.exists(sys.argv[1]) else None
staged_str = os.path.realpath(sys.argv[2])
out_path = sys.argv[3]
O_OPEN_FLAGS = os.O_RDONLY | getattr(os, "O_BINARY", 0)
CHUNK_SIZE = 65536
PARALLEL_BYTES_THRESHOLD = 4 * 1024 * 1024


def scan_files(root: str | None) -> dict[str, tuple[str, int]]:
    if root is None or not os.path.isdir(root):
        return {}
    out: dict[str, tuple[str, int]] = {}

    def walk(dir_path: str, prefix: str) -> None:
        with os.scandir(dir_path) as it:
            for entry in it:
                name = entry.name
                rel = f"{prefix}/{name}" if prefix else name
                if entry.is_dir(follow_symlinks=False):
                    walk(entry.path, rel)
                elif entry.is_file(follow_symlinks=True):
                    out[rel] = (entry.path, entry.stat(follow_symlinks=True).st_size)

    walk(root, "")
    return out


def read_full(fh: io.FileIO, mv: memoryview, size: int) -> int:
    n = fh.readinto(mv)
    if not n or n == size:
        return n
    total = n
    while total < size:
        r = fh.readinto(mv[total:])
        if not r:
            break
        total += r
    return total


def files_differ(path_a: str, path_b: str, ba: bytearray, bb: bytearray, ma: memoryview, mb: memoryview) -> bool:
    fd_a = os.open(path_a, O_OPEN_FLAGS)
    try:
        fd_b = os.open(path_b, O_OPEN_FLAGS)
    except BaseException:
        os.close(fd_a)
        raise
    with io.FileIO(fd_a, "r", closefd=True) as ha, io.FileIO(fd_b, "r", closefd=True) as hb:
        while True:
            na = read_full(ha, ma, CHUNK_SIZE)
            nb = read_full(hb, mb, CHUNK_SIZE)
            if na == CHUNK_SIZE and nb == CHUNK_SIZE:
                if ba != bb:
                    return True
            else:
                if na != nb:
                    return True
                if na > 0 and ba[:na] != bb[:nb]:
                    return True
                return False


def compare_batch(batch):
    diff = []
    ba = bytearray(CHUNK_SIZE)
    bb = bytearray(CHUNK_SIZE)
    ma = memoryview(ba)
    mb = memoryview(bb)
    try:
        for k, path_a, path_b, _size in batch:
            if files_differ(path_a, path_b, ba, bb, ma, mb):
                diff.append(k)
    finally:
        ma.release()
        mb.release()
    return diff


a = scan_files(orig_str)
b = scan_files(staged_str)
keys_a = set(a)
keys_b = set(b)
added = sorted(keys_b - keys_a)
removed = sorted(keys_a - keys_b)
common = keys_a & keys_b

modified_list = []
same_size = []
same_size_bytes = 0
for k in common:
    pa, sa = a[k]
    pb, sb = b[k]
    if sa != sb:
        modified_list.append(k)
    elif sa > 0:
        same_size.append((k, pa, pb, sa))
        same_size_bytes += sa

if same_size_bytes >= PARALLEL_BYTES_THRESHOLD and len(same_size) >= 4:
    workers = min(8, max(2, os.cpu_count() or 2), len(same_size))
    buckets = [[] for _ in range(workers)]
    loads = [0] * workers
    for item in sorted(same_size, key=lambda t: t[3], reverse=True):
        min_idx = min(range(workers), key=loads.__getitem__)
        buckets[min_idx].append(item)
        loads[min_idx] += item[3]
    active_buckets = [bk for bk in buckets if bk]
    num_w = len(active_buckets)
    results = [None] * num_w
    worker_exc = [None] * num_w
    done_locks = [_thread.allocate_lock() for _ in range(num_w)]
    for lk in done_locks:
        lk.acquire()

    def cmp_worker(slot: int, batch) -> None:
        try:
            results[slot] = compare_batch(batch)
        except BaseException as exc:
            worker_exc[slot] = exc
        finally:
            done_locks[slot].release()

    started = 1
    try:
        for slot in range(1, num_w):
            _thread.start_new_thread(cmp_worker, (slot, active_buckets[slot]))
            started += 1
    except BaseException:
        for slot in range(1, started):
            done_locks[slot].acquire()
        raise
    cmp_worker(0, active_buckets[0])
    for slot in range(started):
        done_locks[slot].acquire()
    for exc in worker_exc:
        if exc is not None:
            raise exc
    for res in results:
        modified_list.extend(res)
elif same_size:
    modified_list.extend(compare_batch(same_size))

modified = sorted(modified_list)

summary = {
    "added": added,
    "removed": removed,
    "modified": modified,
    "unchanged_count": len(common) - len(modified),
    "changed_total": len(added) + len(removed) + len(modified),
}
with open(out_path, "w", encoding="utf-8") as fh:
    fh.write(json.dumps(summary, indent=2) + "\n")
print(json.dumps(summary, indent=2))
PYEOF

echo "Dry-run baseline staging complete (committed tree untouched). Inspect ${STAGE_OUT} to review proposed updates."
