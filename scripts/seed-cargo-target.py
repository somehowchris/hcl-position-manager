#!/usr/bin/env python3
"""Seed a fresh agent's target directory from a trusted, idle local Cargo 1.100 build.

Usage from the workspace root, before the first build in a new worktree:
    python3 scripts/seed-cargo-target.py /path/to/other/target ./target
    cargo check --locked -p hpm-rpc --all-targets

Requires Unix and Python 3.11+. Only copies native dependency artifacts. Use the
same toolchain and build settings. Cargo still validates fingerprints on use.
"""
import argparse
import fcntl
from pathlib import Path
import shutil
import sys
import tempfile
import tomllib


def dependency_names(lockfile):
    with lockfile.open("rb") as source:
        packages = tomllib.load(source)["package"]
    # Cargo groups versions by name. Never copy a group containing a path package.
    external = set()
    local = set()
    for package in packages:
        if package.get("source", "").startswith(("registry+", "git+")):
            external.add(package["name"])
        else:
            local.add(package["name"])
    return external - local


def reject_links(directory, names):
    for name in names:
        path = Path(directory) / name
        if path.is_symlink():
            raise ValueError(f"refusing symbolic link in dependency cache: {path}")
    return ()


def seed(source, destination, profile, lockfile):
    build = source / profile / "build"
    if destination.exists() or destination.is_symlink():
        raise FileExistsError(f"destination already exists: {destination}")
    if source.resolve() in destination.resolve().parents:
        raise ValueError("destination must be outside the source target")
    allowed = dependency_names(lockfile)
    # Cargo 1.100 stores deps and fingerprints in build/<package>/<hash>.
    # Don't try to infer package ownership for an older, flat layout.
    with (build.parent / ".cargo-build-lock").open("rb") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise ValueError("source is busy, choose an idle target") from error
        packages = [
            entry for entry in build.iterdir()
            if entry.name in allowed and entry.is_dir() and not entry.is_symlink()
        ]
        if not packages:
            raise ValueError("no matching dependencies in the source build directory")
        # Publish all groups together. If a build starts during the copy, mkdir
        # fails and only our private staging area is cleaned up.
        destination.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=destination.parent) as temp:
            stage = Path(temp) / profile
            for package in packages:
                # Hard links can let a later build in either tree change the other.
                shutil.copytree(package, stage / "build" / package.name, ignore=reject_links)
            destination.mkdir()
            stage.rename(destination / profile)
    return len(packages)


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("source", type=Path, help="trusted local Cargo target directory")
    parser.add_argument("destination", type=Path, help="new target directory (must not exist)")
    parser.add_argument("--profile", choices=["debug", "release"], default="debug")
    args = parser.parse_args()
    try:
        lockfile = Path(__file__).resolve().parents[1] / "Cargo.lock"
        count = seed(args.source, args.destination, args.profile, lockfile)
    except (OSError, ValueError) as error:
        sys.exit(f"Cannot seed Cargo target: {error}")
    print(f"Copied {count} dependency groups into {args.destination / args.profile}")


if __name__ == "__main__":
    main()
