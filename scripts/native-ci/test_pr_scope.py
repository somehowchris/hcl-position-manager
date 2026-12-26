"""Regression checks for native PR selection. Run from the repository root."""

import unittest
from unittest.mock import patch

from pr_scope import linux_only, native_packages, unrelated


class NativeScopeTest(unittest.TestCase):
    def test_shared_inputs_require_every_platform(self):
        packages = native_packages()
        for path in (
            "apps/apple/project.yml", "apps/android/gradlew", "apps/desktop/Cargo.toml",
            "apps/web/src/styles/tokens.css", "design-tokens/tokens.native.json",
            "fixtures/ui/manifest.json", "scripts/native-ci/pr_scope.py",
            "crates/hpm-domain/src/lib.rs", "crates/hpm-kernel/src/lib.rs",
            "crates/hpm-app-core/src/lib.rs", "crates/hpm-hcl/src/lib.rs",
            "crates/hpm-registry/src/lib.rs", "crates/hpm-execution-ir/src/lib.rs",
            "crates/hpm-indexer/Cargo.toml", "Cargo.lock", "unknown",
        ):
            with self.subTest(path=path):
                self.assertFalse(unrelated(path, packages))

    @patch("pr_scope.subprocess.check_output")
    def test_only_a_known_unrelated_diff_selects_linux(self, git):
        git.side_effect = ["base head", b"apps/docs/new file\nname\0crates/hpm-indexer/src/lib.rs\0"]
        self.assertTrue(linux_only("base", "head"))
        self.assertIn("--no-renames", git.call_args.args[0])
        for diff in (b"", b"apps/docs/to\0apps/apple/from\0", b"infra/a\0.github/workflows/ci.yml\0"):
            git.side_effect = ["base head", diff]
            self.assertFalse(linux_only("base", "head"))
        git.side_effect = ["other head", "base other", ""]
        for _ in range(3):
            self.assertFalse(linux_only("base", "head"))


if __name__ == "__main__":
    unittest.main()
