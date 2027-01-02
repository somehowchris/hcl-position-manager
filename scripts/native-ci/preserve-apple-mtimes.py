#!/usr/bin/env python3
"""Content-verified source mtime preservation for Apple SwiftPM & Xcode DerivedData CI caches.

`actions/checkout` assigns every checked-out file `mtime = NOW`, which is newer than restored
`.build` / `DerivedData` object files and forces full recompilation even on an exact cache hit.
Likewise `xcodegen generate` rewrites `project.pbxproj` with a fresh timestamp on every run even
when its bytes are unchanged.

This helper restores a recorded `mtime_ns` ONLY when a file's exact SHA-256 content digest AND
byte size match the manifest stored inside the restored build cache directory (and `mtime_ns` is
strictly in the past). Any 1-byte source modification, size change, newly added file, or missing
or malformed manifest fails safe (exit 0, keeping fresh checkout mtimes).
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import time

SCHEMA_VERSION = 1
SKIP_DIR_NAMES = frozenset({".git", ".build"})
_MAX_WORKERS = min(16, max(2, os.cpu_count() or 2))
_PARALLEL_MIN_BYTES = 8 * 1024 * 1024
_READ_CHUNK_BYTES = 262144
_OPEN_RO_FLAGS = os.O_RDONLY | getattr(os, "O_BINARY", 0)


def _sha256_and_size_str(path: str) -> tuple[str, int]:
    h = hashlib.sha256()
    total = 0
    fd = os.open(path, _OPEN_RO_FLAGS)
    try:
        while True:
            chunk = os.read(fd, _READ_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            h.update(chunk)
    finally:
        os.close(fd)
    return h.hexdigest(), total


def sha256_and_size(path: Path) -> tuple[str, int]:
    return _sha256_and_size_str(os.fspath(path))


def _scan_tree_entries(
    root: Path, *, skip_apple_build_dirs: bool
) -> list[tuple[str, str, os.stat_result]]:
    out: list[tuple[str, str, os.stat_result]] = []
    root_str = os.fspath(root)
    if not os.path.isdir(root_str):
        return out

    def _walk(dirpath: str, rel_prefix: str) -> None:
        dirs: list[tuple[str, str]] = []
        files: list[tuple[str, str, os.stat_result]] = []
        with os.scandir(dirpath) as it:
            for entry in it:
                name = entry.name
                if entry.is_symlink():
                    continue
                if entry.is_dir(follow_symlinks=False):
                    if skip_apple_build_dirs and (
                        name in SKIP_DIR_NAMES
                        or name.startswith(".DerivedData")
                        or name.endswith(".xcodeproj")
                    ):
                        continue
                    dirs.append((name, entry.path))
                elif entry.is_file(follow_symlinks=False):
                    files.append((name, entry.path, entry.stat(follow_symlinks=False)))
        files.sort(key=lambda item: item[0])
        for name, full_path, st in files:
            rel = f"{rel_prefix}/{name}" if rel_prefix else name
            out.append((rel, full_path, st))
        dirs.sort(key=lambda item: item[0])
        for name, full_path in dirs:
            next_prefix = f"{rel_prefix}/{name}" if rel_prefix else name
            _walk(full_path, next_prefix)

    _walk(root_str, "")
    return out


def iter_tree_files(root: Path, *, skip_apple_build_dirs: bool) -> list[tuple[str, Path]]:
    return [
        (rel, Path(full_path))
        for rel, full_path, _ in _scan_tree_entries(
            root, skip_apple_build_dirs=skip_apple_build_dirs
        )
    ]


def _worker_count(item_count: int, total_bytes: int) -> int:
    if item_count <= 1 or total_bytes < _PARALLEL_MIN_BYTES:
        return 1
    return min(_MAX_WORKERS, item_count)


def _partition_by_size(items: list, sizes: list[int], workers: int) -> list[list]:
    buckets: list[list] = [[] for _ in range(workers)]
    loads = [0] * workers
    order = sorted(range(len(items)), key=sizes.__getitem__, reverse=True)
    for idx in order:
        target = min(range(workers), key=loads.__getitem__)
        buckets[target].append(items[idx])
        loads[target] += sizes[idx] or 1
    return [b for b in buckets if b]


def load_manifest(path: Path) -> dict:
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or data.get("schema_version") != SCHEMA_VERSION:
            return {}
        return data
    except (OSError, ValueError, TypeError):
        return {}


def save_manifest_atomic(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".mtimes-", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, sort_keys=True, separators=(",", ":"))
            fh.write("\n")
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _valid_entry(entry: object, digest: str, size: int, now_ns: int) -> int | None:
    if not isinstance(entry, dict):
        return None
    if entry.get("sha256") != digest:
        return None
    if entry.get("size") != size:
        return None
    mt = entry.get("mtime_ns")
    if isinstance(mt, bool) or not isinstance(mt, int):
        return None
    if not (0 < mt <= now_ns):
        return None
    return mt


def _precheck_entry(entry: object, size: int, now_ns: int) -> tuple[str, int] | None:
    """Validate manifest metadata and byte size before opening/hashing the file."""
    if not isinstance(entry, dict):
        return None
    exp_size = entry.get("size")
    if isinstance(exp_size, bool) or exp_size != size:
        return None
    mt = entry.get("mtime_ns")
    if isinstance(mt, bool) or not isinstance(mt, int) or not (0 < mt <= now_ns):
        return None
    expected_sha = entry.get("sha256")
    if not isinstance(expected_sha, str):
        return None
    return expected_sha, mt


def _verify_and_restore_batch(
    batch: list[tuple[str, str, int, int]],
) -> tuple[int, int]:
    restored = 0
    fresh = 0
    for full_path, expected_sha, expected_size, mt in batch:
        digest, actual_size = _sha256_and_size_str(full_path)
        if actual_size == expected_size and digest == expected_sha:
            os.utime(full_path, ns=(mt, mt))
            restored += 1
        else:
            fresh += 1
    return restored, fresh


def restore_section(
    root: Path,
    manifest_section: dict,
    *,
    skip_apple_build_dirs: bool,
) -> tuple[int, int]:
    now_ns = time.time_ns()
    entries = _scan_tree_entries(root, skip_apple_build_dirs=skip_apple_build_dirs)
    if not isinstance(manifest_section, dict) or not manifest_section:
        return 0, len(entries)

    candidates: list[tuple[str, str, int, int]] = []
    candidate_sizes: list[int] = []
    candidate_bytes = 0
    fresh = 0
    for rel, full_path, st in entries:
        pre = _precheck_entry(manifest_section.get(rel), st.st_size, now_ns)
        if pre is None:
            fresh += 1
        else:
            expected_sha, mt = pre
            candidates.append((full_path, expected_sha, st.st_size, mt))
            candidate_sizes.append(st.st_size)
            candidate_bytes += st.st_size

    workers = _worker_count(len(candidates), candidate_bytes)
    if workers == 1:
        r_count, f_count = _verify_and_restore_batch(candidates)
        return r_count, fresh + f_count

    buckets = _partition_by_size(candidates, candidate_sizes, workers)
    restored = 0
    with ThreadPoolExecutor(max_workers=len(buckets)) as pool:
        for r_count, f_count in pool.map(_verify_and_restore_batch, buckets):
            restored += r_count
            fresh += f_count
    return restored, fresh


def cmd_restore(args: argparse.Namespace) -> int:
    manifest = load_manifest(Path(args.manifest))
    files_section = manifest.get("files", {})
    restored, fresh = restore_section(
        Path(args.root), files_section, skip_apple_build_dirs=True
    )
    print(
        f"preserve-apple-mtimes restore ({args.root}): "
        f"restored={restored} unchanged files, kept_fresh={fresh} modified/new files"
    )
    return 0


def _verify_digest_batch(batch: list[tuple[str, str, int]]) -> bool:
    for full_path, expected_sha, expected_size in batch:
        digest, actual_size = _sha256_and_size_str(full_path)
        if actual_size != expected_size or digest != expected_sha:
            return False
    return True


def cmd_sync_xcodeproj(args: argparse.Namespace) -> int:
    manifest = load_manifest(Path(args.manifest))
    proj_section = manifest.get("xcodeproj", {})
    proj_root = Path(args.xcodeproj)
    entries = _scan_tree_entries(proj_root, skip_apple_build_dirs=False)
    now_ns = time.time_ns()

    # Only restore xcodeproj mtimes when EVERY file in the generated bundle matches its cached
    # SHA-256 digest and byte size, and no files were added or removed.
    exact_match = (
        isinstance(proj_section, dict)
        and bool(entries)
        and len(proj_section) == len(entries)
    )
    checks: list[tuple[str, str, int]] = []
    check_sizes: list[int] = []
    restored_mtimes: list[tuple[str, int]] = []
    total_bytes = 0
    if exact_match:
        for rel, full_path, st in entries:
            pre = _precheck_entry(proj_section.get(rel), st.st_size, now_ns)
            if pre is None:
                exact_match = False
                break
            expected_sha, mt = pre
            checks.append((full_path, expected_sha, st.st_size))
            check_sizes.append(st.st_size)
            restored_mtimes.append((full_path, mt))
            total_bytes += st.st_size

    if exact_match:
        workers = _worker_count(len(checks), total_bytes)
        if workers == 1:
            exact_match = _verify_digest_batch(checks)
        else:
            buckets = _partition_by_size(checks, check_sizes, workers)
            with ThreadPoolExecutor(max_workers=len(buckets)) as pool:
                exact_match = all(pool.map(_verify_digest_batch, buckets))

    if exact_match:
        for full_path, mt in restored_mtimes:
            os.utime(full_path, ns=(mt, mt))
        print(
            f"preserve-apple-mtimes sync-xcodeproj ({proj_root}): "
            f"byte-identical ({len(entries)} files), restored cached project mtimes"
        )
    else:
        print(
            f"preserve-apple-mtimes sync-xcodeproj ({proj_root}): "
            f"changed/new project ({len(entries)} files), kept fresh mtimes"
        )
    return 0


def _hash_snapshot_batch(
    batch: list[tuple[str, str, os.stat_result]],
) -> list[tuple[str, dict[str, object]]]:
    results: list[tuple[str, dict[str, object]]] = []
    for rel, full_path, st in batch:
        digest, size = _sha256_and_size_str(full_path)
        results.append(
            (
                rel,
                {
                    "sha256": digest,
                    "size": size,
                    "mtime_ns": st.st_mtime_ns,
                },
            )
        )
    return results


def _snapshot_tree(root: Path, *, skip_apple_build_dirs: bool) -> dict[str, dict[str, object]]:
    entries = _scan_tree_entries(root, skip_apple_build_dirs=skip_apple_build_dirs)
    sizes = [st.st_size for _, _, st in entries]
    total_bytes = sum(sizes)
    workers = _worker_count(len(entries), total_bytes)
    if workers == 1:
        return dict(_hash_snapshot_batch(entries))
    buckets = _partition_by_size(entries, sizes, workers)
    out: dict[str, dict[str, object]] = {}
    with ThreadPoolExecutor(max_workers=len(buckets)) as pool:
        for batch_out in pool.map(_hash_snapshot_batch, buckets):
            out.update(batch_out)
    return out


def cmd_save(args: argparse.Namespace) -> int:
    manifest_path = Path(args.manifest)
    data: dict[str, object] = {
        "schema_version": SCHEMA_VERSION,
        "files": _snapshot_tree(Path(args.root), skip_apple_build_dirs=True),
    }
    if args.xcodeproj and Path(args.xcodeproj).is_dir():
        data["xcodeproj"] = _snapshot_tree(
            Path(args.xcodeproj), skip_apple_build_dirs=False
        )
    save_manifest_atomic(manifest_path, data)
    print(
        f"preserve-apple-mtimes save ({manifest_path}): "
        f"files={len(data['files'])}, xcodeproj={len(data.get('xcodeproj', {}))}"
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_restore = sub.add_parser(
        "restore", help="Restore cached mtimes for SHA-256-matching files"
    )
    p_restore.add_argument("--root", required=True)
    p_restore.add_argument("--manifest", required=True)
    p_restore.set_defaults(func=cmd_restore)

    p_sync = sub.add_parser(
        "sync-xcodeproj",
        help="Restore cached xcodeproj mtimes when freshly generated bundle is byte-identical",
    )
    p_sync.add_argument("--xcodeproj", required=True)
    p_sync.add_argument("--manifest", required=True)
    p_sync.set_defaults(func=cmd_sync_xcodeproj)

    p_save = sub.add_parser(
        "save", help="Record SHA-256 + size + mtime_ns manifest inside build cache"
    )
    p_save.add_argument("--root", required=True)
    p_save.add_argument("--manifest", required=True)
    p_save.add_argument("--xcodeproj", required=False)
    p_save.set_defaults(func=cmd_save)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
