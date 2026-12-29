"""Hermetic unit and parity tests for scripts/native-ci/publish-visual-diffs.sh.

Run with: python3 -I scripts/native-ci/test_publish_visual_diffs.py
"""

import hashlib
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import tempfile
import time
import unittest
import zlib


REPO_ROOT = Path(__file__).resolve().parents[2]
PUBLISH_SH = REPO_ROOT / "scripts" / "native-ci" / "publish-visual-diffs.sh"
PNG_MAGIC = bytes([137, 80, 78, 71, 13, 10, 26, 10])
GIT_ENV = {
    **os.environ,
    "GIT_AUTHOR_NAME": "test-bot",
    "GIT_AUTHOR_EMAIL": "test-bot@example.invalid",
    "GIT_COMMITTER_NAME": "test-bot",
    "GIT_COMMITTER_EMAIL": "test-bot@example.invalid",
}


def make_png(payload_bytes: bytes) -> bytes:
    def chunk(typ: bytes, data: bytes) -> bytes:
        return (
            struct.pack(">I", len(data))
            + typ
            + data
            + struct.pack(">I", zlib.crc32(typ + data) & 0xFFFFFFFF)
        )

    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    return PNG_MAGIC + chunk(b"IHDR", ihdr) + chunk(b"IDAT", payload_bytes) + chunk(b"IEND", b"")


def write_png(path: Path, payload_bytes: bytes) -> tuple[Path, str]:
    raw = make_png(payload_bytes)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)
    return path, hashlib.sha256(raw).hexdigest()


def run_publish(args: list[str], extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env.pop("GITHUB_TOKEN", None)
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        ["bash", str(PUBLISH_SH), *args],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=30,
    )


def seed_remote_repo(bare_dir: Path, pr_entries: dict[str, dict], *, allow_filter: bool, extra_files: dict[str, bytes] | None = None) -> str:
    subprocess.run(["git", "init", "--bare", "-q", str(bare_dir)], check=True)
    if allow_filter:
        subprocess.run(["git", "-C", str(bare_dir), "config", "uploadpack.allowFilter", "true"], check=True)
    with tempfile.TemporaryDirectory() as seed_tmp:
        seed = Path(seed_tmp)
        subprocess.run(["git", "-C", str(seed), "init", "-q"], check=True)
        for pr_name, spec in pr_entries.items():
            pr_dir = seed / pr_name
            pr_dir.mkdir(parents=True, exist_ok=True)
            if spec.get("meta_raw") is not None:
                (pr_dir / "metadata.json").write_bytes(spec["meta_raw"])
            elif spec.get("meta_is_dir"):
                (pr_dir / "metadata.json").mkdir()
                (pr_dir / "metadata.json" / "dummy.txt").write_text("dir", encoding="utf-8")
            elif spec.get("ts") is not None:
                (pr_dir / "metadata.json").write_text(
                    json.dumps({"published_at_epoch": spec["ts"], "pr_number": pr_name[3:]}),
                    encoding="utf-8",
                )
            for rel, raw in spec.get("files", {}).items():
                p = pr_dir / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(raw)
        for rel, raw in (extra_files or {}).items():
            p = seed / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(raw)
        subprocess.run(["git", "-C", str(seed), "add", "-A"], check=True)
        tree = subprocess.check_output(["git", "-C", str(seed), "write-tree"], text=True).strip()
        commit = subprocess.check_output(
            ["git", "-C", str(seed), "commit-tree", tree, "-m", "seed"],
            text=True,
            env=GIT_ENV,
        ).strip()
        subprocess.run(
            ["git", "-C", str(seed), "push", "-q", str(bare_dir), f"{commit}:refs/heads/hpm-visual-diffs"],
            check=True,
        )
        return commit


class PublishVisualDiffsTests(unittest.TestCase):
    def test_fast_exit_modes_clean_dry_run_fork_missing_token(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            png_path, png_sha = write_png(root / "img.png", b"sample-png-bytes-123456")

            # 1. clean-no-upload
            empty_manifest = root / "empty.json"
            empty_manifest.write_text(json.dumps({"attachments": []}), encoding="utf-8")
            out_clean = root / "clean.json"
            res = run_publish([
                "--manifest", str(empty_manifest), "--pr-number", "10", "--run-id", "1",
                "--sha", "a" * 40, "--repo", "org/repo", "--output-map", str(out_clean),
            ])
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(json.loads(out_clean.read_text())["mode"], "clean-no-upload")

            # 2. dry-run
            manifest = root / "manifest.json"
            manifest.write_text(json.dumps({
                "visual_changes_detected": True,
                "attachments": [{
                    "source_path": str(png_path),
                    "publish_rel_path": "linux-desktop/diff.png",
                    "sha256": png_sha,
                }],
            }), encoding="utf-8")
            out_dry = root / "dry.json"
            res = run_publish([
                "--manifest", str(manifest), "--pr-number", "10", "--run-id", "2",
                "--sha", "a" * 40, "--repo", "org/repo", "--output-map", str(out_dry),
                "--dry-run",
            ])
            self.assertEqual(res.returncode, 0, res.stderr)
            dry_data = json.loads(out_dry.read_text())
            self.assertEqual(dry_data["mode"], "dry-run")
            self.assertIn("linux-desktop/diff.png", dry_data["files"])

            # 3. fork PR fallback
            out_fork = root / "fork.json"
            res = run_publish([
                "--manifest", str(manifest), "--pr-number", "10", "--run-id", "3",
                "--sha", "a" * 40, "--repo", "org/repo", "--output-map", str(out_fork),
                "--is-fork", "true",
            ])
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(json.loads(out_fork.read_text())["reason"], "fork-pr-read-only")

            # 4. missing token fallback
            out_notok = root / "notok.json"
            res = run_publish([
                "--manifest", str(manifest), "--pr-number", "10", "--run-id", "4",
                "--sha", "a" * 40, "--repo", "org/repo", "--output-map", str(out_notok),
            ])
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(json.loads(out_notok.read_text())["reason"], "missing-github-token")

    def test_validation_rejects_traversal_bad_magic_and_sha_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            png_path, _ = write_png(root / "ok.png", b"valid-png-data")
            bad_png = root / "bad.png"
            bad_png.write_bytes(b"NOT_A_PNG_FILE_1234567890")
            out_map = root / "out.json"

            cases = [
                ("traversal", [{"source_path": str(png_path), "publish_rel_path": "../escape.png"}]),
                ("bad_magic", [{"source_path": str(bad_png), "publish_rel_path": "a/b.png"}]),
                ("bad_sha", [{"source_path": str(png_path), "publish_rel_path": "a/b.png", "sha256": "0" * 64}]),
            ]
            for label, atts in cases:
                with self.subTest(case=label):
                    mf = root / f"m_{label}.json"
                    mf.write_text(json.dumps({"attachments": atts}), encoding="utf-8")
                    res = run_publish([
                        "--manifest", str(mf), "--pr-number", "11", "--run-id", "1",
                        "--sha", "b" * 40, "--repo", "org/repo", "--output-map", str(out_map),
                        "--dry-run",
                    ])
                    self.assertNotEqual(res.returncode, 0, f"{label} should fail closed")

    def test_publish_new_branch_and_existing_with_pruning_filter_and_non_filter(self):
        now = int(time.time())
        for allow_filter in (True, False):
            with self.subTest(allow_filter=allow_filter), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                bare = root / "remote.git"
                seed_remote_repo(
                    bare,
                    {
                        "pr-1": {"ts": now - 20 * 86400, "files": {"1/a.png": make_png(b"old-1" * 1000)}},
                        "pr-2": {"meta_raw": b"not-json{", "files": {"1/a.png": make_png(b"corrupt" * 1000)}},
                        "pr-3": {"files": {"1/a.png": make_png(b"missing-meta" * 1000)}},
                        "pr-4": {"meta_is_dir": True, "files": {"1/a.png": make_png(b"dir-meta" * 1000)}},
                        "pr-5": {"ts": now - 5000, "files": {"1/a.png": make_png(b"oldest-live" * 1000)}},
                        "pr-6": {"ts": now - 2000, "files": {"1/a.png": make_png(b"newer-live" * 1000)}},
                        "pr-7": {"ts": now - 1000, "files": {"1/old.png": make_png(b"to-replace" * 1000)}},
                    },
                    allow_filter=allow_filter,
                    extra_files={
                        "KEEP.txt": b"keep-non-pr-file\n",
                        "pr-note.txt": b"top-level-file-not-dir\n",
                    },
                )

                png1, sha1 = write_png(root / "src" / "with spaces.png", b"new-payload-1" * 500)
                png2, sha2 = write_png(root / "src" / "deep.png", b"new-payload-2" * 500)
                manifest = root / "manifest.json"
                manifest.write_text(json.dumps({
                    "visual_changes_detected": True,
                    "attachments": [
                        {"source_path": str(png1), "publish_rel_path": "linux-desktop/diff1.png", "sha256": sha1},
                        {"source_path": str(png2), "publish_rel_path": "a/b/c/diff2.png", "sha256": sha2},
                    ],
                }), encoding="utf-8")
                out_map = root / "published.json"

                res = run_publish([
                    "--manifest", str(manifest), "--pr-number", "7", "--run-id", "202",
                    "--sha", "c" * 40, "--repo", "org/repo", "--output-map", str(out_map),
                    "--local-remote", str(bare), "--retention-days", "14", "--max-prs", "2",
                ])
                self.assertEqual(res.returncode, 0, f"stdout={res.stdout}\nstderr={res.stderr}")
                published = json.loads(out_map.read_text())
                self.assertEqual(published["mode"], "published")
                # pr-1 (expired), pr-2 (corrupt), pr-3 (missing meta), pr-4 (dir meta), pr-5 (excess oldest over max_prs=2)
                self.assertEqual(published["pruned_entries"], ["pr-1", "pr-2", "pr-3", "pr-4", "pr-5"])

                # Verify single-commit orphan history, fsck integrity, preserved files, and exact PNG content
                commit_sha = published["commit_sha"]
                parents = subprocess.check_output(
                    ["git", "-C", str(bare), "rev-list", "--parents", "-n", "1", commit_sha], text=True
                ).strip().split()
                self.assertEqual(parents, [commit_sha], "published commit must be a parentless orphan")

                fsck = subprocess.run(
                    ["git", "-C", str(bare), "fsck", "--full"],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                )
                self.assertEqual(fsck.returncode, 0, fsck.stderr)

                tree_files = subprocess.check_output(
                    ["git", "-C", str(bare), "ls-tree", "-r", "--name-only", commit_sha], text=True
                ).splitlines()
                self.assertIn("KEEP.txt", tree_files)
                self.assertIn("pr-note.txt", tree_files)
                self.assertIn("README.md", tree_files)
                self.assertIn("pr-6/1/a.png", tree_files)
                self.assertIn("pr-7/metadata.json", tree_files)
                self.assertIn("pr-7/202/linux-desktop/diff1.png", tree_files)
                self.assertIn("pr-7/202/a/b/c/diff2.png", tree_files)
                self.assertNotIn("pr-7/1/old.png", tree_files)
                for gone in ("pr-1", "pr-2", "pr-3", "pr-4", "pr-5"):
                    self.assertFalse(any(f.startswith(gone + "/") for f in tree_files), f"{gone} was not pruned")

                blob1 = subprocess.check_output(
                    ["git", "-C", str(bare), "cat-file", "blob", f"{commit_sha}:pr-7/202/linux-desktop/diff1.png"]
                )
                self.assertEqual(blob1, png1.read_bytes())

    def test_first_publish_initializes_new_orphan_branch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bare = root / "empty.git"
            subprocess.run(["git", "init", "--bare", "-q", str(bare)], check=True)
            png, sha = write_png(root / "first.png", b"first-publish" * 200)
            mf = root / "manifest.json"
            mf.write_text(json.dumps({
                "visual_changes_detected": True,
                "attachments": [{"source_path": str(png), "publish_rel_path": "first.png", "sha256": sha}],
            }), encoding="utf-8")
            out_map = root / "out.json"
            res = run_publish([
                "--manifest", str(mf), "--pr-number", "42", "--run-id", "9",
                "--sha", "d" * 40, "--repo", "org/repo", "--output-map", str(out_map),
                "--local-remote", str(bare),
            ])
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("Initializing new orphan visual preview branch", res.stdout)
            data = json.loads(out_map.read_text())
            self.assertEqual(data["mode"], "published")
            self.assertEqual(data["pruned_entries"], [])

    def test_push_declined_emits_artifact_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bare = root / "ro.git"
            seed_remote_repo(bare, {}, allow_filter=True)
            hook = bare / "hooks" / "pre-receive"
            hook.write_text("#!/bin/sh\necho 'protected branch' >&2\nexit 1\n", encoding="utf-8")
            hook.chmod(hook.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

            png, sha = write_png(root / "x.png", b"payload-x" * 100)
            mf = root / "manifest.json"
            mf.write_text(json.dumps({
                "visual_changes_detected": True,
                "attachments": [{"source_path": str(png), "publish_rel_path": "x.png", "sha256": sha}],
            }), encoding="utf-8")
            out_map = root / "out.json"
            res = run_publish([
                "--manifest", str(mf), "--pr-number", "50", "--run-id", "1",
                "--sha", "e" * 40, "--repo", "org/repo", "--output-map", str(out_map),
                "--local-remote", str(bare),
            ])
            self.assertEqual(res.returncode, 0, res.stderr)
            data = json.loads(out_map.read_text())
            self.assertEqual(data["mode"], "artifact-fallback")
            self.assertEqual(data["reason"], "push-declined-fallback")


if __name__ == "__main__":
    unittest.main(verbosity=2)
