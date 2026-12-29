"""Exercise the PR selector without network access or a working tree."""

import subprocess
import unittest
from unittest.mock import patch

from ci_scope import select, unrelated


PR = {"GITHUB_EVENT_NAME": "pull_request", "BASE_SHA": "base", "HEAD_SHA": "head"}
SOURCE = b"crates/hpm-hcl/src/lib.rs"
INDEX = b"apps/docs/docs/public/data/crates-index.json"


class ScopeTests(unittest.TestCase):
    def test_only_explicitly_unrelated_paths_skip(self):
        self.assertEqual(unrelated([SOURCE, INDEX, b"bins/hpm-cli/tests/test.rs"]), (True, True))
        self.assertEqual(unrelated([b"crates/hpm-exex-core/src/wire.rs"]), (True, False))
        self.assertEqual(unrelated([b"crates/hpm-exex-sentinel/src/client.rs"]), (True, False))
        for path in [b"apps/web/public/wasm/hcl.js", b"apps/web/src/app/page.tsx",
                     b"apps/web/.storybook/main.ts", b"apps/desktop/Cargo.lock",
                     b"crates/hpm-api/Cargo.toml", b"crates/hpm-cli/build.rs"]:
            with self.subTest(path=path):
                self.assertEqual(unrelated([SOURCE, path]), (False, True))

    def test_shared_and_unknown_inputs_run_both(self):
        self.assertEqual(unrelated([]), (False, False))
        for path in [b"fixtures/ui/openapi.json", b"models/model.onnx", b"Cargo.lock",
                     b"integrations/hpm-onnx-sidecar/src/lib.rs", b"scripts/ci_scope.py",
                     b".cargo/config.toml", b".github/workflows/ci.yml", b"unknown"]:
            with self.subTest(path=path):
                self.assertEqual(unrelated([SOURCE, path]), (False, False))

    @patch("ci_scope.subprocess.check_output")
    def test_requires_verified_merge(self, git):
        self.assertEqual(select({"GITHUB_EVENT_NAME": "push"}), (False, False))
        git.assert_not_called()
        for parents in ["head base", "base", "base other", ""]:
            git.return_value = parents
            self.assertEqual(select(PR), (False, False))
        git.side_effect = subprocess.CalledProcessError(128, "git")
        with patch("builtins.print") as warning:
            self.assertEqual(select(PR), (False, False))
            warning.assert_called_once()

    @patch("ci_scope.subprocess.check_output")
    def test_renames_raw_filenames_and_incomplete_diffs(self, git):
        for diff, expected in [
            (b"", (False, False)), (SOURCE, (False, False)),
            (SOURCE + b"\0", (True, True)),
            (b"models/old\nname\0" + SOURCE + b"\0", (False, False)),
            (b"apps/web/a\nfile\xff\0" + SOURCE + b"\0", (False, True)),
        ]:
            git.side_effect = ["base head\n", diff]
            self.assertEqual(select(PR), expected)
            git.assert_called_with(["git", "diff", "--no-renames", "--name-only", "-z",
                                    "HEAD^1", "HEAD", "--"])


if __name__ == "__main__":
    unittest.main()
