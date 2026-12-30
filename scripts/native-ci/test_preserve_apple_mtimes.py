"""Unit tests for scripts/native-ci/preserve-apple-mtimes.py."""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import tempfile
import time
import unittest


SCRIPT_PATH = Path(__file__).with_name("preserve-apple-mtimes.py")
SPEC = importlib.util.spec_from_file_location("preserve_apple_mtimes", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


class PreserveAppleMtimesTest(unittest.TestCase):
    def test_restore_matches_unchanged_and_keeps_modified_or_new_fresh(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "apple"
            cache = root / ".DerivedData-iOS"
            proj = root / "HpmGlacier.xcodeproj"
            manifest = cache / ".hpm-source-mtimes.json"

            (root / "iOS").mkdir(parents=True)
            (root / "Packages" / "HpmGlacierKit" / ".build").mkdir(parents=True)
            proj.mkdir(parents=True)

            f_same = root / "iOS" / "Same.swift"
            f_edit = root / "iOS" / "Edit.swift"
            f_ignored = root / "Packages" / "HpmGlacierKit" / ".build" / "ignored.o"
            pbx = proj / "project.pbxproj"

            f_same.write_text("struct Same {}\n", encoding="utf-8")
            f_edit.write_text("struct Edit { let v = 1 }\n", encoding="utf-8")
            f_ignored.write_bytes(b"\x00\x01")
            pbx.write_text("// !$*UTF8*$!\nproject v1\n", encoding="utf-8")

            old_ns = 1_700_000_000_123_456_000
            os.utime(f_same, ns=(old_ns, old_ns))
            os.utime(f_edit, ns=(old_ns, old_ns))
            os.utime(pbx, ns=(old_ns, old_ns))

            self.assertEqual(
                MOD.main(
                    [
                        "save",
                        "--root",
                        str(root),
                        "--manifest",
                        str(manifest),
                        "--xcodeproj",
                        str(proj),
                    ]
                ),
                0,
            )
            saved = json.loads(manifest.read_text(encoding="utf-8"))
            self.assertIn("iOS/Same.swift", saved["files"])
            self.assertIn("iOS/Edit.swift", saved["files"])
            self.assertNotIn("Packages/HpmGlacierKit/.build/ignored.o", saved["files"])
            self.assertIn("project.pbxproj", saved["xcodeproj"])

            # Simulate fresh actions/checkout: all mtimes reset to NOW, 1-byte edit, +1 new file.
            now_ns = time.time_ns()
            os.utime(f_same, ns=(now_ns, now_ns))
            f_edit.write_text("struct Edit { let v = 2 }\n", encoding="utf-8")
            f_new = root / "iOS" / "New.swift"
            f_new.write_text("struct New {}\n", encoding="utf-8")
            os.utime(pbx, ns=(now_ns, now_ns))

            self.assertEqual(
                MOD.main(["restore", "--root", str(root), "--manifest", str(manifest)]),
                0,
            )
            self.assertEqual(f_same.stat().st_mtime_ns, old_ns)
            self.assertGreater(f_edit.stat().st_mtime_ns, old_ns)
            self.assertGreater(f_new.stat().st_mtime_ns, old_ns)

            # Byte-identical regenerated xcodeproj restores cached mtime.
            self.assertEqual(
                MOD.main(
                    ["sync-xcodeproj", "--xcodeproj", str(proj), "--manifest", str(manifest)]
                ),
                0,
            )
            self.assertEqual(pbx.stat().st_mtime_ns, old_ns)

            # Any 1-byte change in xcodeproj keeps fresh mtime.
            pbx.write_text("// !$*UTF8*$!\nproject v2\n", encoding="utf-8")
            os.utime(pbx, ns=(now_ns, now_ns))
            self.assertEqual(
                MOD.main(
                    ["sync-xcodeproj", "--xcodeproj", str(proj), "--manifest", str(manifest)]
                ),
                0,
            )
            self.assertGreater(pbx.stat().st_mtime_ns, old_ns)

            # Adding an extra file inside xcodeproj invalidates bundle match.
            pbx.write_text("// !$*UTF8*$!\nproject v1\n", encoding="utf-8")
            os.utime(pbx, ns=(now_ns, now_ns))
            (proj / "extra.plist").write_text("<plist/>", encoding="utf-8")
            self.assertEqual(
                MOD.main(
                    ["sync-xcodeproj", "--xcodeproj", str(proj), "--manifest", str(manifest)]
                ),
                0,
            )
            self.assertGreater(pbx.stat().st_mtime_ns, old_ns)

    def test_corrupt_missing_or_future_manifest_fails_safe(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "apple"
            root.mkdir()
            f = root / "App.swift"
            f.write_text("struct App {}\n", encoding="utf-8")
            initial_ns = f.stat().st_mtime_ns

            # Missing manifest
            missing = Path(tmp) / "nope.json"
            self.assertEqual(
                MOD.main(["restore", "--root", str(root), "--manifest", str(missing)]), 0
            )
            self.assertEqual(f.stat().st_mtime_ns, initial_ns)

            # Corrupt JSON
            corrupt = Path(tmp) / "corrupt.json"
            corrupt.write_text("{not valid json", encoding="utf-8")
            self.assertEqual(
                MOD.main(["restore", "--root", str(root), "--manifest", str(corrupt)]), 0
            )
            self.assertEqual(f.stat().st_mtime_ns, initial_ns)

            # Future timestamp or size mismatch must be rejected
            digest, size = MOD.sha256_and_size(f)
            future_manifest = Path(tmp) / "future.json"
            future_manifest.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "files": {
                            "App.swift": {
                                "sha256": digest,
                                "size": size,
                                "mtime_ns": time.time_ns() + 60_000_000_000,
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )
            self.assertEqual(
                MOD.main(
                    ["restore", "--root", str(root), "--manifest", str(future_manifest)]
                ),
                0,
            )
            self.assertEqual(f.stat().st_mtime_ns, initial_ns)


if __name__ == "__main__":
    unittest.main()
