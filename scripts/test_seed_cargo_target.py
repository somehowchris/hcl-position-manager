"""Run with python3 scripts/test_seed_cargo_target.py.

Set HPM_TEST_CARGO_SEED=1 to also build the offline hpm-domain test suite
twice. Requires a warm registry and a supported native toolchain.
"""

from contextlib import redirect_stderr
import io
import json
import os
from pathlib import Path
from runpy import run_path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch


module = run_path(str(Path(__file__).with_name("seed-cargo-target.py")))
seed = module["seed"]
fcntl = module["fcntl"]
HASH = "0123456789abcdef"


@unittest.skipIf(fcntl is None, "requires Unix and Python 3.11+")
class SeedTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.source = root / "source"
        self.dest = root / "dest"
        self.lockfile = root / "Cargo.lock"
        self.lockfile.write_text("""
[[package]]
name = "dep"
source = "registry+example"
[[package]]
name = "shared"
source = "git+example"
[[package]]
name = "shared"
[[package]]
name = "local"
""")
        self.build = self.source / "debug" / "build"
        for name in ("dep", "local", "shared", "unlisted"):
            package = self.build / name / HASH
            (package / "out").mkdir(parents=True)
            (package / "out/lib").write_text(name)
            (package / "fingerprint").mkdir()
            (package / "fingerprint/lib.json").write_text('{"rustflags": [], "compile_kind": 0}')
        self.unit = self.build / "dep" / HASH
        self.lock = self.build.parent / ".cargo-build-lock"
        self.lock.touch()
        info = {"outputs": {"1": {"success": True, "stdout": "rustc-test"}}}
        (self.source / ".rustc_info.json").write_text(json.dumps(info))
        self.enterContext(patch.dict(os.environ, {}, clear=True))
        def version(cmd, **kwargs):
            return "cargo 1.100.0 (test)" if cmd[0] == "cargo" else "rustc-test"

        self.tool = self.enterContext(patch.object(subprocess, "check_output", side_effect=version))
        self.space = Mock(free=2**34)
        self.enterContext(patch.object(shutil, "disk_usage", return_value=self.space))

    def copy(self):
        return seed(self.source, self.dest, "debug", self.lockfile)

    def test_only_external_packages_are_copied_and_writes_are_private(self):
        count, size = self.copy()
        self.assertEqual(self.tool.call_count, 2)  # No tree query for a full seed.
        self.assertEqual(count, 1)
        self.assertGreater(size, 0)
        copied = self.dest / "debug" / "build"
        self.assertEqual(list(copied.iterdir()), [copied / "dep"])
        artifact = Path("dep") / HASH / "out/lib"
        self.assertEqual((copied / artifact).read_text(), "dep")
        (copied / artifact).write_text("new")
        self.assertEqual((self.build / artifact).read_text(), "dep")
        self.assertTrue((self.dest / "CACHEDIR.TAG").is_file())

    def test_package_filter_applies_before_space_check_and_excludes_local_names(self):
        with self.lockfile.open("a") as lock:
            lock.write('[[package]]\nname = "unlisted"\nsource = "registry+example"\n')
        size = module["artifact_bytes"](self.unit)
        self.space.free = 2**30 + size
        with self.assertRaisesRegex(ValueError, "1 GiB"):
            self.copy()

        version = self.tool.side_effect

        def query(cmd, **kwargs):
            if cmd[:2] == ["cargo", "tree"]:
                with self.lock.open("rb") as lock:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return "local v1\nshared v1\ndep v1 (proc-macro)\ndep v1 (*)\n"
            return version(cmd, **kwargs)

        self.tool.reset_mock()
        self.tool.side_effect = query
        result = seed(
            self.source, self.dest, "debug", self.lockfile, package_specs=["local", "shared"]
        )
        self.assertEqual(result, (1, size))
        copied = self.dest / "debug/build"
        self.assertEqual(list(copied.iterdir()), [copied / "dep"])
        tree = self.tool.call_args_list[0]
        command = tree.args[0]
        self.assertEqual(command[:2], ["cargo", "tree"])
        for arg in ("--locked", "--offline", "--package=local", "--package=shared"):
            self.assertIn(arg, command)
        self.assertEqual(tree.kwargs["cwd"], self.lockfile.parent)
        scratch = Path(tree.kwargs["env"]["CARGO_TARGET_DIR"])
        self.assertFalse(scratch.exists())

    def test_failed_package_query_never_falls_back_to_full_copy(self):
        self.tool.side_effect = subprocess.CalledProcessError(101, "cargo tree")
        with self.assertRaises(subprocess.CalledProcessError):
            seed(self.source, self.dest, "debug", self.lockfile, package_specs=["missing"])
        self.assertFalse(self.dest.exists())

    def test_existing_destination_is_untouched(self):
        self.dest.mkdir()
        with self.assertRaises(FileExistsError):
            self.copy()
        self.assertEqual(list(self.dest.iterdir()), [])

    def test_competing_creator_wins(self):
        real_copy = shutil.copytree

        def race(*args, **kwargs):
            self.dest.mkdir(exist_ok=True)
            (self.dest / "keep").write_text("other build")
            return real_copy(*args, **kwargs)

        with patch.object(shutil, "copytree", side_effect=race), self.assertRaises(FileExistsError):
            self.copy()
        self.assertEqual(list(self.dest.iterdir()), [self.dest / "keep"])

    def test_interrupted_copy_only_removes_staging_area(self):
        before = set(self.dest.parent.iterdir())
        with patch.object(shutil, "copytree", side_effect=OSError("disk full")), self.assertRaises(OSError):
            self.copy()
        self.assertEqual(before, set(self.dest.parent.iterdir()))

    def test_policy_cli_seeds_only_policy_dependencies(self):
        shutil.copytree(self.source / "debug", self.source / "policy")
        (self.source / "policy/build/dep" / HASH / "out/lib").write_text("policy")
        args = ["seed", str(self.source), str(self.dest), "--profile", "policy"]
        with patch.dict(module["main"].__globals__, {
            "__file__": str(self.dest.parent / "scripts/seed-cargo-target.py")
        }), patch.object(sys, "argv", args):
            module["main"]()
        copied = self.dest / "policy/build"
        self.assertEqual(list(copied.iterdir()), [copied / "dep"])
        self.assertEqual((copied / "dep" / HASH / "out/lib").read_text(), "policy")
        self.assertFalse((self.dest / "debug").exists())

    def test_busy_source_is_refused(self):
        with self.lock.open("rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            with self.assertRaisesRegex(ValueError, "busy"):
                self.copy()
        self.assertFalse(self.dest.exists())

    def test_symlink_and_fifo_are_refused_before_copy(self):
        link = self.unit / "out/link"
        link.symlink_to(self.lockfile)
        with self.assertRaisesRegex(ValueError, "symbolic link"):
            self.copy()
        link.unlink()
        os.mkfifo(link)
        with self.assertRaisesRegex(ValueError, "special file"):
            self.copy()
        self.assertFalse(self.dest.exists())

    def test_recursive_copy_is_refused(self):
        self.dest = self.unit / "clone"
        with self.assertRaisesRegex(ValueError, "outside"):
            self.copy()
        self.assertFalse(self.dest.exists())

    def test_toolchain_and_compiler_mismatch(self):
        self.tool.side_effect = ["cargo 1.101.0 (other)", "cargo 1.100.0 (test)", "different rustc"]
        for reason in ["Cargo 1.100", "compiler"]:
            with self.assertRaisesRegex(ValueError, reason):
                self.copy()
        self.assertFalse(self.dest.exists())

    def test_different_lockfile(self):
        other = self.dest.parent / "other.lock"
        other.write_text("different")
        with self.assertRaisesRegex(ValueError, "lock files differ"):
            seed(self.source, self.dest, "debug", self.lockfile, other)
        self.assertFalse(self.dest.exists())

    def test_lockfile_must_be_regular(self):
        fifo = self.dest.parent / "pipe"
        os.mkfifo(fifo)
        with self.assertRaisesRegex(ValueError, "regular Cargo.lock"):
            seed(self.source, self.dest, "debug", self.lockfile, fifo)
        self.assertFalse(self.dest.exists())

    def test_empty_or_unfingerprinted_groups_are_refused(self):
        (self.unit / "fingerprint/lib.json").unlink()
        with self.assertRaisesRegex(ValueError, "fingerprint"):
            self.copy()
        shutil.rmtree(self.unit)
        with self.assertRaisesRegex(ValueError, "empty dependency"):
            self.copy()
        self.assertFalse(self.dest.exists())

    def test_failed_publish_leaves_no_partial_profile(self):
        with patch.object(Path, "rename", side_effect=OSError("busy")), self.assertRaises(OSError):
            self.copy()
        self.assertEqual(list(self.dest.iterdir()), [self.dest / "CACHEDIR.TAG"])
        self.assertTrue((self.unit / "out/lib").is_file())

    def test_unsupported_layout(self):
        self.unit.rename(self.unit.with_name("older-layout"))
        with self.assertRaisesRegex(ValueError, "layout"):
            self.copy()
        self.assertFalse(self.dest.exists())

    def test_flags_and_custom_builds(self):
        for var in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_BUILD_TARGET", "CARGO_BUILD_BUILD_DIR"):
            with self.subTest(var=var), patch.dict(os.environ, {var: "changed"}), self.assertRaises(ValueError):
                self.copy()
        self.assertFalse(self.dest.exists())

    def test_insufficient_space(self):
        self.space.free = 2**30
        with self.assertRaisesRegex(ValueError, "1 GiB"):
            self.copy()
        self.assertFalse(self.dest.exists())

    def test_cli_skips_incompatible_source_without_publishing(self):
        self.tool.side_effect = ["cargo 1.99.0 (test)"]
        error = io.StringIO()
        with patch.object(sys, "argv", ["seed", str(self.source), str(self.dest)]), redirect_stderr(error):
            module["main"]()
        self.assertIn("Skipping Cargo seed", error.getvalue())
        self.assertFalse(self.dest.exists())


@unittest.skipUnless(os.environ.get("HPM_TEST_CARGO_SEED") == "1", "opt-in Cargo build")
class CargoIntegration(unittest.TestCase):
    def test_fresh_and_seeded_builds_pass_the_same_tests(self):
        workspace = Path(__file__).resolve().parents[1]

        def run_suite(target):
            text = subprocess.check_output(
                ["cargo", "test", "--locked", "--offline", "-p", "hpm-domain", "--lib",
                 "--target-dir", str(target), "--", "--color", "never"],
                cwd=workspace, text=True,
            )
            return sorted(line for line in text.splitlines() if line.endswith(" ... ok"))

        with TemporaryDirectory() as temp:
            root = Path(temp)
            source, destination = root / "source", root / "new"
            expected = run_suite(source)
            self.assertTrue(expected)
            lock = workspace / "Cargo.lock"
            count, _ = seed(source, destination, "debug", lock, lock, package_specs=["hpm-domain"])
            self.assertGreater(count, 0)
            self.assertFalse((destination / "debug/build/hpm-domain").exists())
            source.rename(root / "unavailable")
            self.assertEqual(run_suite(destination), expected)


if __name__ == "__main__":
    unittest.main()
