"""Run from the repository root after the Linux native dependency audit."""

import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import pr_scope
from check_reports import verify


PR = {"GITHUB_EVENT_NAME": "pull_request", "BASE_SHA": "base", "HEAD_SHA": "head"}
DISPATCH = {"GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REF": "refs/heads/main",
            "RELEASE_DRY_RUN": "false"}


class NativeScopeTest(unittest.TestCase):
    def test_all_resolved_local_packages_require_full_checks(self):
        # Resolve independently of the selector's --no-deps walk. Include
        # optional features, dev dependencies and all target platforms.
        eligible = pr_scope.unrelated_crates()
        self.assertTrue(eligible)
        for workspace in pr_scope.NATIVE_WORKSPACES:
            metadata = subprocess.check_output([
                "cargo", "metadata", "--locked", "--all-features", "--format-version", "1",
                "--manifest-path", f"{workspace}/Cargo.toml",
            ])
            for package in json.loads(metadata)["packages"]:
                if package["source"] is None:
                    root = Path(package["manifest_path"]).parent.relative_to(Path.cwd())
                    with self.subTest(workspace=workspace, package=root):
                        self.assertFalse(pr_scope.unrelated(f"{root}/src/lib.rs", eligible))
                        self.assertFalse(pr_scope.unrelated(f"{root}/tests/example.rs", eligible))

    def test_unknown_and_shared_files_require_full_checks(self):
        for path in (
            "apps/apple/project.yml", "apps/android/gradlew", "apps/desktop/Cargo.toml",
            "apps/web/src/styles/tokens.css", "apps/web/src/features/score/HclCodeMirror.tsx",
            "apps/web/src/lib/api/client.ts", "apps/web/src/app/page.tsx",
            "design-tokens/tokens.native.json", "fixtures/ui/manifest.json",
            "scripts/native-ci/pr_scope.py", "crates/hpm-indexer/Cargo.toml",
            "crates/unmapped/src/lib.rs", "Cargo.lock", "unknown",
        ):
            with self.subTest(path=path):
                self.assertFalse(pr_scope.unrelated(path, {"crates/hpm-indexer"}))

    @patch("pr_scope.unrelated_crates", return_value={"crates/hpm-indexer"})
    @patch("pr_scope.subprocess.check_output")
    def test_only_verified_unrelated_changes_can_skip(self, git, _crates):
        git.side_effect = ["base head", b"apps/docs/docs/public/data/crates-index.json\0crates/hpm-indexer/src/new\nname.rs\0"]
        self.assertEqual(pr_scope.selection(PR), "linux-only")
        self.assertIn("--no-renames", git.call_args.args[0])
        for diff in (b"", b"crates/hpm-indexer/src/lib.rs", b"apps/apple/from\0crates/hpm-indexer/src/to.rs\0",
                     b"crates/hpm-indexer/src/x.rs\0" * 350 + b"Cargo.toml\0"):
            git.side_effect = ["base head", diff]
            self.assertEqual(pr_scope.selection(PR), "all")
        for parents in ("other head", "base other", "", "base head extra"):
            git.side_effect = [parents]
            self.assertEqual(pr_scope.selection(PR), "all")
        with patch("builtins.print") as warn:
            for error in (OSError(), subprocess.CalledProcessError(1, "git"), ValueError()):
                git.side_effect = error
                self.assertEqual(pr_scope.selection(PR), "all")
            self.assertEqual(warn.call_count, 3)

    def test_missing_lock_entry_or_unmapped_local_edge_cannot_shrink_the_matrix(self):
        root = {Path("/repo/shared"): {"name": "shared", "dependencies": []}}
        app = {Path("/repo/app"): {"name": "app", "dependencies": [{"path": "/repo/shared"}]}}
        with patch("pr_scope.members", side_effect=[root, app]), patch("pr_scope.tomllib.loads",
                return_value={"package": [{"name": "app"}]}):
            with self.assertRaises(ValueError):
                pr_scope.unrelated_crates()
        with patch("pr_scope.members", side_effect=[{}, app]):
            with self.assertRaises(KeyError):
                pr_scope.unrelated_crates()

    def test_ordinary_manual_slices_and_full_release_coverage(self):
        for platform in ("linux", "macos", "windows", "ios-watchos", "android"):
            request = dict(DISPATCH, PLATFORM_FILTER=platform)
            expected = platform if platform in ("ios-watchos", "android") else "desktop"
            self.assertEqual(pr_scope.selection(request), expected)
            for override in ({"GITHUB_EVENT_NAME": "push"}, {"GITHUB_EVENT_NAME": "schedule"},
                             {"GITHUB_REF": "refs/tags/native-v1"}, {"RELEASE_DRY_RUN": "true"}):
                self.assertEqual(pr_scope.selection(request | override), "all")
        self.assertEqual(pr_scope.selection(DISPATCH | {"PLATFORM_FILTER": "release"}), "all")


class NativeReportsTest(unittest.TestCase):
    def test_full_gate_requires_success_and_current_evidence(self):
        env = dict(SCOPE_RESULT="success", NATIVE_SCOPE="all", DESKTOP_RESULT="success",
                   APPLE_RESULT="success", ANDROID_RESULT="success", HEAD_SHA="head",
                   ANY_REGRESSION="false")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for platform in ("linux-desktop", "macos-desktop", "windows-desktop",
                             "android-emulator", "ios-simulator", "watchos-simulator"):
                path = root / f"native-report-{platform}" / "report.json"
                path.parent.mkdir()
                path.write_text(json.dumps(dict(platform=platform, git_sha="head", passed=True)))
            verify(env, root)
            for key in ("SCOPE_RESULT", "DESKTOP_RESULT", "APPLE_RESULT", "ANDROID_RESULT"):
                for result in ("failure", "skipped", "cancelled"):
                    with self.subTest(key=key, result=result), self.assertRaises(ValueError):
                        verify(env | {key: result}, root)
            for change in ({"HEAD_SHA": "other"}, {"ANY_REGRESSION": "true"}, {"ANY_REGRESSION": ""}):
                with self.assertRaises(ValueError):
                    verify(env | change, root)
            for bad_report in (dict(platform="other", git_sha="head", passed=True),
                               dict(platform=platform, git_sha="head", passed=False)):
                path.write_text(json.dumps(bad_report))
                with self.assertRaises(ValueError):
                    verify(env, root)
            path.unlink()
            with self.assertRaises(FileNotFoundError):
                verify(env, root)
            verify(dict(env, NATIVE_SCOPE="linux-only", APPLE_RESULT="skipped", ANDROID_RESULT="skipped"), root)


if __name__ == "__main__":
    unittest.main()
