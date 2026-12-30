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
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import time

SCHEMA_VERSION = 1
SKIP_DIR_NAMES = frozenset({".git", ".build"})


def sha256_and_size(path: Path) -> tuple[str, int]:
    h = hashlib.sha256()
    total = 0
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            total += len(chunk)
            h.update(chunk)
    return h.hexdigest(), total


def iter_tree_files(root: Path, *, skip_apple_build_dirs: bool) -> list[tuple[str, Path]]:
    out: list[tuple[str, Path]] = []
    if not root.is_dir():
        return out
    for dirpath, dirnames, filenames in os.walk(root):
        if skip_apple_build_dirs:
            dirnames[:] = sorted(
                d
                for d in dirnames
                if d not in SKIP_DIR_NAMES
                and not d.startswith(".DerivedData")
                and not d.endswith(".xcodeproj")
                and not (Path(dirpath) / d).is_symlink()
            )
        else:
            dirnames[:] = sorted(
                d for d in dirnames if not (Path(dirpath) / d).is_symlink()
            )
        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            if p.is_symlink() or not p.is_file():
                continue
            out.append((p.relative_to(root).as_posix(), p))
    return out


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


def restore_section(
    root: Path,
    manifest_section: dict,
    *,
    skip_apple_build_dirs: bool,
) -> tuple[int, int]:
    now_ns = time.time_ns()
    restored = 0
    fresh = 0
    for rel, path in iter_tree_files(root, skip_apple_build_dirs=skip_apple_build_dirs):
        digest, size = sha256_and_size(path)
        entry = manifest_section.get(rel) if isinstance(manifest_section, dict) else None
        mt = _valid_entry(entry, digest, size, now_ns)
        if mt is not None:
            os.utime(path, ns=(mt, mt))
            restored += 1
        else:
            fresh += 1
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


def cmd_sync_xcodeproj(args: argparse.Namespace) -> int:
    manifest = load_manifest(Path(args.manifest))
    proj_section = manifest.get("xcodeproj", {})
    proj_root = Path(args.xcodeproj)
    files = iter_tree_files(proj_root, skip_apple_build_dirs=False)
    now_ns = time.time_ns()

    # Only restore xcodeproj mtimes when EVERY file in the generated bundle matches its cached
    # SHA-256 digest and byte size, and no files were added or removed.
    current = {rel: (p, *sha256_and_size(p)) for rel, p in files}
    restored_mtimes: list[tuple[Path, int]] = []
    exact_match = (
        isinstance(proj_section, dict)
        and bool(current)
        and set(proj_section.keys()) == set(current.keys())
    )
    if exact_match:
        for rel, (p, digest, size) in current.items():
            mt = _valid_entry(proj_section.get(rel), digest, size, now_ns)
            if mt is None:
                exact_match = False
                break
            restored_mtimes.append((p, mt))

    if exact_match:
        for p, mt in restored_mtimes:
            os.utime(p, ns=(mt, mt))
        print(
            f"preserve-apple-mtimes sync-xcodeproj ({proj_root}): "
            f"byte-identical ({len(files)} files), restored cached project mtimes"
        )
    else:
        print(
            f"preserve-apple-mtimes sync-xcodeproj ({proj_root}): "
            f"changed/new project ({len(files)} files), kept fresh mtimes"
        )
    return 0


def _snapshot_tree(root: Path, *, skip_apple_build_dirs: bool) -> dict[str, dict[str, object]]:
    out: dict[str, dict[str, object]] = {}
    for rel, p in iter_tree_files(root, skip_apple_build_dirs=skip_apple_build_dirs):
        digest, size = sha256_and_size(p)
        out[rel] = {
            "sha256": digest,
            "size": size,
            "mtime_ns": p.stat().st_mtime_ns,
        }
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
