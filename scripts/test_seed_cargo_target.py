"""Run with python3 scripts/test_seed_cargo_target.py."""

import fcntl
from pathlib import Path
from runpy import run_path
from tempfile import TemporaryDirectory
import unittest


seed = run_path(str(Path(__file__).with_name("seed-cargo-target.py")))["seed"]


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
            package = self.build / name / "hash"
            package.mkdir(parents=True)
            (package / "out").write_text(name)
        self.lock = self.build.parent / ".cargo-build-lock"
        self.lock.touch()

    def copy(self):
        return seed(self.source, self.dest, "debug", self.lockfile)

    def test_only_external_packages_are_copied_and_writes_are_private(self):
        self.assertEqual(self.copy(), 1)
        copied = self.dest / "debug" / "build"
        self.assertEqual(list(copied.iterdir()), [copied / "dep"])
        artifact = Path("dep/hash/out")
        self.assertEqual((copied / artifact).read_text(), "dep")
        (copied / artifact).write_text("new")
        self.assertEqual((self.build / artifact).read_text(), "dep")

    def test_existing_destination_is_untouched(self):
        self.dest.mkdir()
        with self.assertRaises(FileExistsError):
            self.copy()
        self.assertEqual(list(self.dest.iterdir()), [])

    def test_busy_source_is_refused(self):
        with self.lock.open("rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            with self.assertRaisesRegex(ValueError, "busy"):
                self.copy()
        self.assertFalse(self.dest.exists())

    def test_symlink_does_not_escape_or_publish_a_partial_build(self):
        (self.build / "dep/hash/link").symlink_to(self.lockfile)
        with self.assertRaisesRegex(ValueError, "symbolic link"):
            self.copy()
        self.assertFalse(self.dest.exists())

    def test_recursive_copy_is_refused(self):
        self.dest = self.source / "debug" / "build" / "dep" / "clone"
        with self.assertRaisesRegex(ValueError, "outside"):
            self.copy()
        self.assertFalse(self.dest.exists())


if __name__ == "__main__":
    unittest.main()
