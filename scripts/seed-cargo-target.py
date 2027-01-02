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
import concurrent.futures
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
_HEX16_RE = re.compile(r"^[0-9a-f]{16}$")
_CARGO_VERSION_RE = re.compile(r"cargo 1\.100\.\d+ ")
_FICLONE = 0x40049409
_IS_LINUX = sys.platform.startswith("linux")
_UTIME_SUPPORTS_FD = os.utime in os.supports_fd
_ORIG_COPYTREE = shutil.copytree
_ORIG_CHECK_OUTPUT = subprocess.check_output


def _same_file_contents(path_a, path_b):
    if path_a == path_b or os.path.samefile(path_a, path_b):
        return True
    if os.stat(path_a).st_size != os.stat(path_b).st_size:
        return False
    with open(path_a, "rb") as fa, open(path_b, "rb") as fb:
        while True:
            ca = fa.read(65536)
            cb = fb.read(65536)
            if ca != cb:
                return False
            if not ca:
                return True


def dependency_names(lockfile):
    """Stream external-only crate names from Cargo.lock with exact tomllib fallback."""
    external = set()
    local = set()
    in_pkg = False
    name = None
    src = b""
    fallback = False
    with open(lockfile, "rb") as fh:
        for raw_line in fh:
            if b'\\"' in raw_line or b"'''" in raw_line or b'"""' in raw_line:
                fallback = True
                break
            stripped = raw_line.strip()
            if not stripped or stripped.startswith(b"#"):
                continue
            if stripped == b"[[package]]":
                if in_pkg:
                    if name is None:
                        fallback = True
                        break
                    (external if src.startswith((b"registry+", b"git+")) else local).add(name)
                in_pkg = True
                name = None
                src = b""
            elif in_pkg:
                if stripped.startswith((b"name ", b"name=", b"name\t")):
                    if (
                        stripped.startswith(b'name = "')
                        and stripped.endswith(b'"')
                        and b"\\" not in stripped
                        and b'"' not in stripped[8:-1]
                    ):
                        try:
                            name = stripped[8:-1].decode("utf-8")
                        except UnicodeDecodeError:
                            fallback = True
                            break
                    else:
                        fallback = True
                        break
                elif stripped.startswith((b"source ", b"source=", b"source\t")):
                    if (
                        stripped.startswith(b'source = "')
                        and stripped.endswith(b'"')
                        and b"\\" not in stripped
                        and b'"' not in stripped[10:-1]
                    ):
                        src = stripped[10:-1]
                    else:
                        fallback = True
                        break
                elif stripped.startswith(b"["):
                    if name is None:
                        fallback = True
                        break
                    (external if src.startswith((b"registry+", b"git+")) else local).add(name)
                    in_pkg = False
                    name = None
                    src = b""
    if not fallback:
        if in_pkg:
            if name is None:
                fallback = True
            else:
                (external if src.startswith((b"registry+", b"git+")) else local).add(name)
        if not fallback and (external or local):
            return external - local

    with Path(lockfile).open("rb") as source:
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


def _verify_toolchain_outputs(source, version, rustc):
    if not _CARGO_VERSION_RE.match(version):
        raise ValueError("requires Cargo 1.100.x")
    info = json.loads((source / ".rustc_info.json").read_bytes())
    if not any(
        output.get("success") and output.get("stdout") == rustc
        for output in info["outputs"].values()
    ):
        raise ValueError("source compiler does not match rustc -vV")


def check_toolchain(source):
    version = subprocess.check_output(["cargo", "-V"], text=True)
    if not _CARGO_VERSION_RE.match(version):
        raise ValueError("requires Cargo 1.100.x")
    rustc = subprocess.check_output([os.environ.get("RUSTC", "rustc"), "-vV"], text=True)
    _verify_toolchain_outputs(source, version, rustc)


def _start_toolchain_probes():
    """Launch cargo -V and rustc -vV concurrently when subprocess.check_output is unpatched."""
    cargo_proc = subprocess.Popen(
        ["cargo", "-V"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )
    rustc_cmd = [os.environ.get("RUSTC", "rustc"), "-vV"]
    try:
        rustc_proc = subprocess.Popen(
            rustc_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
        )
    except OSError:
        cargo_proc.kill()
        cargo_proc.wait()
        raise
    return cargo_proc, rustc_proc, rustc_cmd


def _finish_toolchain_probes(source, probes):
    cargo_proc, rustc_proc, rustc_cmd = probes
    try:
        cargo_out, cargo_err = cargo_proc.communicate()
    finally:
        rustc_out, rustc_err = rustc_proc.communicate()
    if cargo_proc.returncode != 0:
        raise subprocess.CalledProcessError(cargo_proc.returncode, ["cargo", "-V"], cargo_out, cargo_err)
    if not _CARGO_VERSION_RE.match(cargo_out):
        raise ValueError("requires Cargo 1.100.x")
    if rustc_proc.returncode != 0:
        raise subprocess.CalledProcessError(rustc_proc.returncode, rustc_cmd, rustc_out, rustc_err)
    _verify_toolchain_outputs(source, cargo_out, rustc_out)


def _cancel_toolchain_probes(probes):
    if probes is None:
        return
    cargo_proc, rustc_proc, _ = probes
    for proc in (cargo_proc, rustc_proc):
        if proc.poll() is None:
            proc.kill()
        proc.wait()


def artifact_bytes(path):
    """Preflight the entire copy under the source lock, without following links."""
    root = os.fspath(path)
    meta = os.lstat(root)
    if stat.S_ISREG(meta.st_mode):
        return meta.st_size
    if not stat.S_ISDIR(meta.st_mode):
        raise ValueError(f"refusing symbolic link or special file: {path}")
    total = 0
    stack = [root]
    while stack:
        cur = stack.pop()
        with os.scandir(cur) as entries:
            for entry in entries:
                entry_meta = entry.stat(follow_symlinks=False)
                mode = entry_meta.st_mode
                if stat.S_ISREG(mode):
                    total += entry_meta.st_size
                elif stat.S_ISDIR(mode):
                    stack.append(entry.path)
                else:
                    raise ValueError(f"refusing symbolic link or special file: {entry.path}")
    return total


def check_layout(package, flags):
    # Cargo 1.100 native layout. Decline instead of guessing about other versions.
    pkg_path = os.fspath(package)
    pkg_name = package.name if isinstance(package, Path) else os.path.basename(pkg_path)
    units = 0
    with os.scandir(pkg_path) as unit_it:
        for unit in unit_it:
            units += 1
            if not _HEX16_RE.match(unit.name) or not os.path.isdir(os.path.join(unit.path, "out")):
                raise ValueError(f"unexpected build layout in {package}")
            fp_dir = os.path.join(unit.path, "fingerprint")
            fp_path = None
            try:
                with os.scandir(fp_dir) as fp_it:
                    for entry in fp_it:
                        if entry.name.endswith(".json"):
                            if fp_path is not None:
                                raise ValueError(f"missing or ambiguous fingerprint in {unit.path}")
                            fp_path = entry.path
            except FileNotFoundError:
                pass
            if fp_path is None:
                raise ValueError(f"missing or ambiguous fingerprint in {unit.path}")
            with open(fp_path, "rb") as fh:
                fingerprint = json.loads(fh.read())
            if fingerprint.get("rustflags") != flags or fingerprint.get("compile_kind") != 0:
                raise ValueError(f"flags or target differ for {pkg_name}")
    if units == 0:
        raise ValueError(f"empty dependency group: {pkg_name}")


def _preflight_packages(build_dir, allowed, flags):
    """Single-pass scandir preflight returning ([(path, name, bytes)], total_bytes)."""
    packages = []
    total_size = 0
    first_layout_error = None

    with os.scandir(build_dir) as build_it:
        for pkg_entry in build_it:
            if pkg_entry.name not in allowed:
                continue
            pkg_meta = pkg_entry.stat(follow_symlinks=False)
            if stat.S_ISLNK(pkg_meta.st_mode):
                if pkg_entry.is_dir(follow_symlinks=True):
                    raise ValueError(f"refusing symbolic link or special file: {pkg_entry.path}")
                continue
            if not stat.S_ISDIR(pkg_meta.st_mode):
                continue
            pkg_name = pkg_entry.name
            pkg_path = pkg_entry.path
            pkg_size = 0
            units = 0
            with os.scandir(pkg_path) as unit_it:
                for unit in unit_it:
                    u_meta = unit.stat(follow_symlinks=False)
                    u_mode = u_meta.st_mode
                    if stat.S_ISREG(u_mode):
                        pkg_size += u_meta.st_size
                        if first_layout_error is None:
                            first_layout_error = ValueError(f"unexpected build layout in {pkg_path}")
                        continue
                    if not stat.S_ISDIR(u_mode):
                        raise ValueError(f"refusing symbolic link or special file: {unit.path}")
                    units += 1
                    valid_name = bool(_HEX16_RE.match(unit.name))
                    has_out = False
                    fp_count = 0
                    fp_path = None
                    stack = [(unit.path, 1, False)]
                    while stack:
                        cur_src, depth, is_fp_dir = stack.pop()
                        with os.scandir(cur_src) as sub_it:
                            for entry in sub_it:
                                e_meta = entry.stat(follow_symlinks=False)
                                e_mode = e_meta.st_mode
                                if stat.S_ISREG(e_mode):
                                    pkg_size += e_meta.st_size
                                    if is_fp_dir and entry.name.endswith(".json"):
                                        fp_count += 1
                                        fp_path = entry.path
                                elif stat.S_ISDIR(e_mode):
                                    if depth == 1 and entry.name == "out":
                                        has_out = True
                                    stack.append(
                                        (entry.path, depth + 1, depth == 1 and entry.name == "fingerprint")
                                    )
                                else:
                                    raise ValueError(f"refusing symbolic link or special file: {entry.path}")
                    if first_layout_error is None:
                        if not valid_name or not has_out:
                            first_layout_error = ValueError(f"unexpected build layout in {pkg_path}")
                        elif fp_count != 1 or fp_path is None:
                            first_layout_error = ValueError(f"missing or ambiguous fingerprint in {unit.path}")
                        else:
                            with open(fp_path, "rb") as fh:
                                fp = json.loads(fh.read())
                            if fp.get("rustflags") != flags or fp.get("compile_kind") != 0:
                                first_layout_error = ValueError(f"flags or target differ for {pkg_name}")
            if units == 0 and first_layout_error is None:
                first_layout_error = ValueError(f"empty dependency group: {pkg_name}")
            total_size += pkg_size
            packages.append((pkg_path, pkg_name, pkg_size))

    if not packages:
        raise ValueError("no matching dependencies in the source build directory")
    if first_layout_error is not None:
        raise first_layout_error
    return packages, total_size


def _copy_file_fd(src, dst, st, try_reflink):
    mode = stat.S_IMODE(st.st_mode)
    sz = st.st_size
    sfd = os.open(src, os.O_RDONLY)
    try:
        dfd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
        try:
            os.fchmod(dfd, mode)
            cloned = False
            if try_reflink and sz > 0 and fcntl is not None:
                try:
                    fcntl.ioctl(dfd, _FICLONE, sfd)
                    cloned = True
                except OSError:
                    cloned = False
            if not cloned and sz > 0:
                copied = False
                if _IS_LINUX:
                    sendfile = getattr(os, "sendfile", None)
                    if sendfile is not None:
                        off = 0
                        try:
                            while off < sz:
                                written = sendfile(dfd, sfd, off, sz - off)
                                if written <= 0:
                                    break
                                off += written
                            copied = True
                        except OSError:
                            if off > 0:
                                raise
                if not copied:
                    rem = sz
                    while rem > 0:
                        chunk = os.read(sfd, min(rem, 1024 * 1024))
                        if not chunk:
                            break
                        mv = memoryview(chunk)
                        while mv:
                            n = os.write(dfd, mv)
                            mv = mv[n:]
                        rem -= len(chunk)
            os.utime(dfd if _UTIME_SUPPORTS_FD else dst, ns=(st.st_atime_ns, st.st_mtime_ns))
            return cloned
        finally:
            os.close(dfd)
    finally:
        os.close(sfd)


def _copy_package_tree(src_root, dst_root, reflink_state):
    root_st = os.lstat(src_root)
    root_mode = stat.S_IMODE(root_st.st_mode)
    os.mkdir(dst_root, root_mode)
    os.chmod(dst_root, root_mode)
    dir_times = [(dst_root, root_st.st_atime_ns, root_st.st_mtime_ns)]
    stack = [(src_root, dst_root)]
    while stack:
        cur_src, cur_dst = stack.pop()
        with os.scandir(cur_src) as entries:
            for entry in entries:
                dst_path = f"{cur_dst}/{entry.name}"
                st = entry.stat(follow_symlinks=False)
                if stat.S_ISDIR(st.st_mode):
                    mode = stat.S_IMODE(st.st_mode)
                    os.mkdir(dst_path, mode)
                    os.chmod(dst_path, mode)
                    dir_times.append((dst_path, st.st_atime_ns, st.st_mtime_ns))
                    stack.append((entry.path, dst_path))
                else:
                    if reflink_state[0] is None and st.st_size > 0:
                        reflink_state[0] = _copy_file_fd(entry.path, dst_path, st, True)
                    else:
                        _copy_file_fd(entry.path, dst_path, st, bool(reflink_state[0]))
    for dpath, atime, mtime in reversed(dir_times):
        os.utime(dpath, ns=(atime, mtime))


def _copy_packages_parallel(stage_build, packages):
    os.makedirs(stage_build, exist_ok=True)
    # Greedy LPT bin-packing balances total bytes cleanly across <=8 worker threads.
    ordered = sorted(packages, key=lambda item: item[2], reverse=True)
    workers = min(8, max(1, os.cpu_count() or 4), len(ordered))
    if workers <= 1:
        reflink_state = [None]
        for src_path, pkg_name, _ in ordered:
            _copy_package_tree(src_path, f"{stage_build}/{pkg_name}", reflink_state)
        return

    buckets = [[] for _ in range(workers)]
    loads = [0] * workers
    for item in ordered:
        lightest = min(range(workers), key=loads.__getitem__)
        buckets[lightest].append(item)
        loads[lightest] += item[2]

    def _copy_batch(batch):
        reflink_state = [None]
        for src_path, pkg_name, _ in batch:
            _copy_package_tree(src_path, f"{stage_build}/{pkg_name}", reflink_state)

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(_copy_batch, batch) for batch in buckets if batch]
        for fut in futures:
            fut.result()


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

    # Overlap toolchain version probes with cargo tree & preflight when subprocess is unpatched.
    use_async_probes = subprocess.check_output is _ORIG_CHECK_OUTPUT
    probes = _start_toolchain_probes() if use_async_probes else None
    try:
        # Cargo tree may wait for the global package cache. Keep the source build unlocked then.
        selected = selected_names(lockfile.parent, package_specs) if package_specs else None
        with lockpath.open("rb") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise ValueError("source is busy, choose an idle target") from error
            if not use_async_probes:
                check_toolchain(source)
            try:
                if not _same_file_contents(source_lockfile, lockfile):
                    raise ValueError("Cargo.lock files differ")
                allowed = dependency_names(lockfile)
                if selected is not None:
                    allowed.intersection_update(selected)
                if "CARGO_ENCODED_RUSTFLAGS" in os.environ:
                    encoded = os.environ["CARGO_ENCODED_RUSTFLAGS"]
                    flags = encoded.split("\x1f") if encoded else []
                else:
                    flags = os.environ.get("RUSTFLAGS", os.environ.get("CARGO_BUILD_RUSTFLAGS", "")).split()

                packages, size = _preflight_packages(str(build), allowed, flags)
            except Exception:
                if use_async_probes and probes is not None:
                    _finish_toolchain_probes(source, probes)
                    probes = None
                raise
            if use_async_probes:
                _finish_toolchain_probes(source, probes)
                probes = None

            destination.parent.mkdir(parents=True, exist_ok=True)
            if shutil.disk_usage(destination.parent).free < size + RESERVE_BYTES:
                raise ValueError(f"need {size:,} bytes plus 1 GiB free after copying")

            # Reserve the destination only after the private copy succeeds. A competing
            # creator wins without being overwritten, even if their directory is empty.
            with tempfile.TemporaryDirectory(dir=destination.parent) as temp:
                stage = Path(temp) / profile
                if shutil.copytree is _ORIG_COPYTREE:
                    _copy_packages_parallel(os.path.join(temp, profile, "build"), packages)
                else:
                    for src_path, pkg_name, _ in packages:
                        shutil.copytree(Path(src_path), stage / "build" / pkg_name)
                # A later cargo clean needs a valid cache tag. Publish the complete
                # tag without overwriting any file another process may have created.
                tag = Path(temp) / "CACHEDIR.TAG"
                tag.write_bytes(b"Signature: 8a477f597d28d172789f06886806bc55\n")
                destination.mkdir()
                os.link(tag, destination / tag.name)
                stage.rename(destination / profile)
        return len(packages), size
    finally:
        _cancel_toolchain_probes(probes)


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
