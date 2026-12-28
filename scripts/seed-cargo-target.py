#!/usr/bin/env python3
"""Optionally seed an empty native Cargo target from a trusted, idle local build.

From a new worktree, with matching Cargo 1.100 and Rust toolchains:
    python3 scripts/seed-cargo-target.py /path/to/other/target ./target -p hpm-rpc
    cargo check --locked -p hpm-rpc --all-targets

For cargo policy, seed with --profile policy from another policy build.
Run Cargo even if no cache was available. Only Cargo decides which artifacts
are fresh. Requires Unix and Python 3.11+ to seed.
"""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile

try:
    import fcntl
    import tomllib
except ImportError:
    fcntl = None


RESERVE_BYTES = 1024**3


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


def selected_names(workspace, specs):
    """Ask Cargo for the default-feature native dependency tree, including dev and build."""
    command = ["cargo", "tree", "--locked", "--offline", "--color", "never", "--prefix", "none"]
    command.extend(f"--package={spec}" for spec in specs)
    # Keep even Cargo's compiler probes out of the source and the unpublished target.
    with tempfile.TemporaryDirectory() as scratch:
        tree = subprocess.check_output(
            command, cwd=workspace, env={**os.environ, "CARGO_TARGET_DIR": scratch}, text=True
        )
    # Cargo 1.100 prints the package name first, followed by version and optional annotations.
    return {line.partition(" ")[0] for line in tree.splitlines()}


def check_toolchain(source):
    version = subprocess.check_output(["cargo", "-V"], text=True)
    if not re.match(r"cargo 1\.100\.\d+ ", version):
        raise ValueError("requires Cargo 1.100.x")
    rustc = subprocess.check_output([os.environ.get("RUSTC", "rustc"), "-vV"], text=True)
    info = json.loads((source / ".rustc_info.json").read_bytes())
    if not any(
        output.get("success") and output.get("stdout") == rustc
        for output in info["outputs"].values()
    ):
        raise ValueError("source compiler does not match rustc -vV")


def artifact_bytes(path):
    """Preflight the entire copy under the source lock, without following links."""
    meta = path.lstat()
    if stat.S_ISREG(meta.st_mode):
        return meta.st_size
    if stat.S_ISDIR(meta.st_mode):
        return sum(artifact_bytes(child) for child in path.iterdir())
    raise ValueError(f"refusing symbolic link or special file: {path}")


def check_layout(package, flags):
    # Cargo 1.100 native layout. Decline instead of guessing about other versions.
    units = list(package.iterdir())
    if not units:
        raise ValueError(f"empty dependency group: {package.name}")
    for unit in units:
        if not re.fullmatch("[0-9a-f]{16}", unit.name) or not (unit / "out").is_dir():
            raise ValueError(f"unexpected build layout in {package}")
        files = list((unit / "fingerprint").glob("*.json"))
        if len(files) != 1:
            raise ValueError(f"missing or ambiguous fingerprint in {unit}")
        fingerprint = json.loads(files[0].read_bytes())
        if fingerprint.get("rustflags") != flags or fingerprint.get("compile_kind") != 0:
            raise ValueError(f"flags or target differ for {package.name}")


def seed(source, destination, profile, lockfile, source_lockfile=None, *, package_specs=()):
    if destination.exists() or destination.is_symlink():
        raise FileExistsError(f"destination already exists: {destination}")
    if source.resolve() in destination.resolve().parents:
        raise ValueError("destination must be outside the source target")
    build = source / profile / "build"
    lockpath = build.parent / ".cargo-build-lock"
    info = source / ".rustc_info.json"
    if any(p.is_symlink() for p in (source, build.parent, build, lockpath, info)):
        raise ValueError("unexpected symbolic link in source target")
    if not lockpath.is_file() or not info.is_file():
        raise ValueError("missing Cargo build lock or compiler metadata")
    if os.environ.get("CARGO_BUILD_BUILD_DIR") or os.environ.get("CARGO_BUILD_TARGET"):
        raise ValueError("custom build directory or target")
    source_lockfile = source_lockfile or source.parent / "Cargo.lock"
    if not source_lockfile.is_file() or not lockfile.is_file():
        raise ValueError("cannot find a regular Cargo.lock, check --source-lockfile")

    # Cargo tree may wait for the global package cache. Keep the source build unlocked then.
    selected = selected_names(lockfile.parent, package_specs) if package_specs else None
    with lockpath.open("rb") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise ValueError("source is busy, choose an idle target") from error
        check_toolchain(source)
        if source_lockfile.read_bytes() != lockfile.read_bytes():
            raise ValueError("Cargo.lock files differ")
        allowed = dependency_names(lockfile)
        if selected is not None:
            allowed.intersection_update(selected)
        packages = [entry for entry in build.iterdir() if entry.name in allowed]
        if not packages or any(not p.is_dir() for p in packages):
            raise ValueError("no matching dependencies in the source build directory")
        if "CARGO_ENCODED_RUSTFLAGS" in os.environ:
            encoded = os.environ["CARGO_ENCODED_RUSTFLAGS"]
            flags = encoded.split("\x1f") if encoded else []
        else:
            flags = os.environ.get("RUSTFLAGS", os.environ.get("CARGO_BUILD_RUSTFLAGS", "")).split()
        size = sum(artifact_bytes(package) for package in packages)
        for package in packages:
            check_layout(package, flags)

        destination.parent.mkdir(parents=True, exist_ok=True)
        if shutil.disk_usage(destination.parent).free < size + RESERVE_BYTES:
            raise ValueError(f"need {size:,} bytes plus 1 GiB free after copying")

        # Reserve the destination only after the private copy succeeds. A competing
        # creator wins without being overwritten, even if their directory is empty.
        with tempfile.TemporaryDirectory(dir=destination.parent) as temp:
            stage = Path(temp) / profile
            for package in packages:
                shutil.copytree(package, stage / "build" / package.name)
            # A later cargo clean needs a valid cache tag. Publish the complete
            # tag without overwriting any file another process may have created.
            tag = Path(temp) / "CACHEDIR.TAG"
            tag.write_bytes(b"Signature: 8a477f597d28d172789f06886806bc55\n")
            destination.mkdir()
            os.link(tag, destination / tag.name)
            stage.rename(destination / profile)
    return len(packages), size


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("source", type=Path, help="trusted local Cargo target directory")
    parser.add_argument("destination", type=Path, help="new target directory (must not exist)")
    parser.add_argument("--profile", choices=["debug", "policy", "release"], default="debug")
    parser.add_argument(
        "-p", "--package", action="append", default=[],
        help="only seed dependencies of this package (repeatable, native default features)",
    )
    parser.add_argument(
        "--source-lockfile", type=Path, help="defaults to Cargo.lock beside the source target"
    )
    args = parser.parse_args()
    if fcntl is None:
        print("Skipping Cargo seed: requires Unix and Python 3.11+", file=sys.stderr)
        return
    try:
        lockfile = Path(__file__).resolve().parents[1] / "Cargo.lock"
        count, size = seed(
            args.source, args.destination, args.profile, lockfile, args.source_lockfile,
            package_specs=args.package,
        )
    except FileExistsError as error:
        sys.exit(f"Cannot seed Cargo target: {error}")
    except (
        OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.CalledProcessError
    ) as error:
        print(f"Skipping Cargo seed: {error}. Run the usual Cargo command.", file=sys.stderr)
        return
    print(f"Copied {count} dependency groups ({size:,} bytes) into {args.destination / args.profile}")


if __name__ == "__main__":
    main()
