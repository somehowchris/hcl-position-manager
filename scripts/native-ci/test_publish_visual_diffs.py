"""Hermetic unit and parity tests for scripts/native-ci/publish-visual-diffs.sh.

Run with: python3 -I scripts/native-ci/test_publish_visual_diffs.py
"""

import _thread
import hashlib
import json
import os
from pathlib import Path
import shutil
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


def _run_parallel_tasks(tasks: dict[str, object]) -> dict[str, tuple[object, BaseException | None]]:
    """Execute independent callables concurrently via lightweight _thread workers."""
    keys = list(tasks)
    out: dict[str, tuple[object, BaseException | None]] = {}
    if not keys:
        return out
    done_locks = [_thread.allocate_lock() for _ in range(len(keys))]
    for lk in done_locks:
        lk.acquire()

    def runner(slot: int, key: str, fn) -> None:
        try:
            out[key] = (fn(), None)
        except BaseException as exc:
            out[key] = (None, exc)
        finally:
            done_locks[slot].release()

    started = 1
    try:
        for slot in range(1, len(keys)):
            k = keys[slot]
            _thread.start_new_thread(runner, (slot, k, tasks[k]))
            started += 1
    except BaseException:
        for slot in range(1, started):
            done_locks[slot].acquire()
        raise
    runner(0, keys[0], tasks[keys[0]])
    for slot in range(started):
        done_locks[slot].acquire()
    return out


def seed_remote_repo(bare_dir: Path, pr_entries: dict[str, dict], *, allow_filter: bool, extra_files: dict[str, bytes] | None = None) -> str:
    subprocess.run(["git", "init", "--bare", "-q", str(bare_dir)], check=True)
    if allow_filter:
        with (bare_dir / "config").open("a", encoding="utf-8") as cfg:
            cfg.write("[uploadpack]\n\tallowFilter = true\n")
    chunks: list[bytes] = [
        b"commit refs/heads/hpm-visual-diffs\n",
        b"mark :1\n",
        b"author test-bot <test-bot@example.invalid> 1700000000 +0000\n",
        b"committer test-bot <test-bot@example.invalid> 1700000000 +0000\n",
        b"data 4\nseed\n",
    ]

    def add_file(rel_posix: str, raw: bytes) -> None:
        chunks.append(f"M 100644 inline {rel_posix}\ndata {len(raw)}\n".encode("utf-8"))
        chunks.append(raw)
        chunks.append(b"\n")

    for pr_name, spec in pr_entries.items():
        if spec.get("meta_raw") is not None:
            add_file(f"{pr_name}/metadata.json", spec["meta_raw"])
        elif spec.get("meta_is_dir"):
            add_file(f"{pr_name}/metadata.json/dummy.txt", b"dir")
        elif spec.get("ts") is not None:
            raw = json.dumps({"published_at_epoch": spec["ts"], "pr_number": pr_name[3:]}).encode("utf-8")
            add_file(f"{pr_name}/metadata.json", raw)
        for rel, raw in spec.get("files", {}).items():
            add_file(f"{pr_name}/{rel}", raw)
    for rel, raw in (extra_files or {}).items():
        add_file(rel, raw)
    chunks.append(b"done\n")
    subprocess.run(
        ["git", "-C", str(bare_dir), "fast-import", "--quiet", "--done"],
        input=b"".join(chunks),
        check=True,
    )
    return (bare_dir / "refs" / "heads" / "hpm-visual-diffs").read_text(encoding="utf-8").strip()


class PublishVisualDiffsTests(unittest.TestCase):
    _tmpdir: tempfile.TemporaryDirectory[str] | None = None
    _batch: dict[str, tuple[object, BaseException | None]] = {}

    @classmethod
    def setUpClass(cls) -> None:
        cls._tmpdir = tempfile.TemporaryDirectory()
        base = Path(cls._tmpdir.name)
        now = int(time.time())

        # Shared fixture files for fast-exit and validation cases
        fast_dir = base / "fast_exit"
        fast_dir.mkdir()
        fast_png, fast_sha = write_png(fast_dir / "img.png", b"sample-png-bytes-123456")
        empty_manifest = fast_dir / "empty.json"
        empty_manifest.write_text(json.dumps({"attachments": []}), encoding="utf-8")
        fast_manifest = fast_dir / "manifest.json"
        fast_manifest.write_text(json.dumps({
            "visual_changes_detected": True,
            "attachments": [{
                "source_path": str(fast_png),
                "publish_rel_path": "linux-desktop/diff.png",
                "sha256": fast_sha,
            }],
        }), encoding="utf-8")

        val_dir = base / "validation"
        val_dir.mkdir()
        ok_png, _ = write_png(val_dir / "ok.png", b"valid-png-data")
        bad_png = val_dir / "bad.png"
        bad_png.write_bytes(b"NOT_A_PNG_FILE_1234567890")
        val_manifests: dict[str, tuple[Path, Path]] = {}
        for label, atts in [
            ("traversal", [{"source_path": str(ok_png), "publish_rel_path": "../escape.png"}]),
            ("bad_magic", [{"source_path": str(bad_png), "publish_rel_path": "a/b.png"}]),
            ("bad_sha", [{"source_path": str(ok_png), "publish_rel_path": "a/b.png", "sha256": "0" * 64}]),
        ]:
            mf = val_dir / f"m_{label}.json"
            mf.write_text(json.dumps({"attachments": atts}), encoding="utf-8")
            val_manifests[label] = (mf, val_dir / f"out_{label}.json")

        # Seed one pruning bare template once via fast-import, then clone for allow_filter=True/False
        prune_dir = base / "pruning"
        prune_dir.mkdir()
        bare_false = prune_dir / "remote_false.git"
        bare_true = prune_dir / "remote_true.git"
        png1, sha1 = write_png(prune_dir / "src" / "with spaces.png", b"new-payload-1" * 500)
        png2, sha2 = write_png(prune_dir / "src" / "deep.png", b"new-payload-2" * 500)
        png1_bytes = png1.read_bytes()
        prune_manifest = prune_dir / "manifest.json"
        prune_manifest.write_text(json.dumps({
            "visual_changes_detected": True,
            "attachments": [
                {"source_path": str(png1), "publish_rel_path": "linux-desktop/diff1.png", "sha256": sha1},
                {"source_path": str(png2), "publish_rel_path": "a/b/c/diff2.png", "sha256": sha2},
            ],
        }), encoding="utf-8")

        def run_pruning_pair() -> dict[bool, dict]:
            seed_remote_repo(
                bare_false,
                {
                    "pr-1": {"ts": now - 20 * 86400, "files": {"1/a.png": make_png(b"old-1" * 1000)}},
                    "pr-2": {"meta_raw": b"not-json{", "files": {"1/a.png": make_png(b"corrupt" * 1000)}},
                    "pr-3": {"files": {"1/a.png": make_png(b"missing-meta" * 1000)}},
                    "pr-4": {"meta_is_dir": True, "files": {"1/a.png": make_png(b"dir-meta" * 1000)}},
                    "pr-5": {"ts": now - 5000, "files": {"1/a.png": make_png(b"oldest-live" * 1000)}},
                    "pr-6": {"ts": now - 2000, "files": {"1/a.png": make_png(b"newer-live" * 1000)}},
                    "pr-7": {"ts": now - 1000, "files": {"1/old.png": make_png(b"to-replace" * 1000)}},
                },
                allow_filter=False,
                extra_files={
                    "KEEP.txt": b"keep-non-pr-file\n",
                    "pr-note.txt": b"top-level-file-not-dir\n",
                },
            )
            shutil.copytree(bare_false, bare_true)
            with (bare_true / "config").open("a", encoding="utf-8") as cfg:
                cfg.write("[uploadpack]\n\tallowFilter = true\n")

            def exec_one(allow_filter: bool) -> dict:
                bare = bare_true if allow_filter else bare_false
                out_map = prune_dir / f"published_{allow_filter}.json"
                res = run_publish([
                    "--manifest", str(prune_manifest), "--pr-number", "7", "--run-id", "202",
                    "--sha", "c" * 40, "--repo", "org/repo", "--output-map", str(out_map),
                    "--local-remote", str(bare), "--retention-days", "14", "--max-prs", "2",
                ])
                info: dict[str, object] = {"res": res, "png1_bytes": png1_bytes}
                if res.returncode == 0:
                    published = json.loads(out_map.read_text(encoding="utf-8"))
                    info["published"] = published
                    commit_sha = published["commit_sha"]
                    checks = _run_parallel_tasks({
                        "parents": lambda: subprocess.check_output(
                            ["git", "-C", str(bare), "rev-list", "--parents", "-n", "1", commit_sha],
                            text=True,
                        ).strip().split(),
                        "fsck": lambda: subprocess.run(
                            ["git", "-C", str(bare), "fsck", "--full"],
                            stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE,
                            text=True,
                        ),
                        "tree_files": lambda: subprocess.check_output(
                            ["git", "-C", str(bare), "ls-tree", "-r", "--name-only", commit_sha],
                            text=True,
                        ).splitlines(),
                        "blob1": lambda: subprocess.check_output(
                            ["git", "-C", str(bare), "cat-file", "blob", f"{commit_sha}:pr-7/202/linux-desktop/diff1.png"]
                        ),
                    })
                    for ck, (cval, cexc) in checks.items():
                        if cexc is not None:
                            raise cexc
                        info[ck] = cval
                return info

            pair = _run_parallel_tasks({
                "true": lambda: exec_one(True),
                "false": lambda: exec_one(False),
            })
            out_pair: dict[bool, dict] = {}
            for key, flag in (("true", True), ("false", False)):
                val, exc = pair[key]
                if exc is not None:
                    raise exc
                out_pair[flag] = val
            return out_pair

        def run_first_publish() -> tuple[subprocess.CompletedProcess[str], Path]:
            first_dir = base / "first_publish"
            first_dir.mkdir()
            bare = first_dir / "empty.git"
            subprocess.run(["git", "init", "--bare", "-q", str(bare)], check=True)
            png, sha = write_png(first_dir / "first.png", b"first-publish" * 200)
            mf = first_dir / "manifest.json"
            mf.write_text(json.dumps({
                "visual_changes_detected": True,
                "attachments": [{"source_path": str(png), "publish_rel_path": "first.png", "sha256": sha}],
            }), encoding="utf-8")
            out_map = first_dir / "out.json"
            res = run_publish([
                "--manifest", str(mf), "--pr-number", "42", "--run-id", "9",
                "--sha", "d" * 40, "--repo", "org/repo", "--output-map", str(out_map),
                "--local-remote", str(bare),
            ])
            return res, out_map

        def run_push_declined() -> tuple[subprocess.CompletedProcess[str], Path]:
            dec_dir = base / "push_declined"
            dec_dir.mkdir()
            bare = dec_dir / "ro.git"
            seed_remote_repo(bare, {}, allow_filter=True)
            hook = bare / "hooks" / "pre-receive"
            hook.write_text("#!/bin/sh\necho 'protected branch' >&2\nexit 1\n", encoding="utf-8")
            hook.chmod(hook.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
            png, sha = write_png(dec_dir / "x.png", b"payload-x" * 100)
            mf = dec_dir / "manifest.json"
            mf.write_text(json.dumps({
                "visual_changes_detected": True,
                "attachments": [{"source_path": str(png), "publish_rel_path": "x.png", "sha256": sha}],
            }), encoding="utf-8")
            out_map = dec_dir / "out.json"
            res = run_publish([
                "--manifest", str(mf), "--pr-number", "50", "--run-id", "1",
                "--sha", "e" * 40, "--repo", "org/repo", "--output-map", str(out_map),
                "--local-remote", str(bare),
            ])
            return res, out_map

        out_clean = fast_dir / "clean.json"
        out_dry = fast_dir / "dry.json"
        out_fork = fast_dir / "fork.json"
        out_notok = fast_dir / "notok.json"

        tasks: dict[str, object] = {
            "pruning": run_pruning_pair,
            "first_publish": run_first_publish,
            "push_declined": run_push_declined,
            "fast_clean": lambda: (
                run_publish([
                    "--manifest", str(empty_manifest), "--pr-number", "10", "--run-id", "1",
                    "--sha", "a" * 40, "--repo", "org/repo", "--output-map", str(out_clean),
                ]),
                out_clean,
            ),
            "fast_dry": lambda: (
                run_publish([
                    "--manifest", str(fast_manifest), "--pr-number", "10", "--run-id", "2",
                    "--sha", "a" * 40, "--repo", "org/repo", "--output-map", str(out_dry),
                    "--dry-run",
                ]),
                out_dry,
            ),
            "fast_fork": lambda: (
                run_publish([
                    "--manifest", str(fast_manifest), "--pr-number", "10", "--run-id", "3",
                    "--sha", "a" * 40, "--repo", "org/repo", "--output-map", str(out_fork),
                    "--is-fork", "true",
                ]),
                out_fork,
            ),
            "fast_notok": lambda: (
                run_publish([
                    "--manifest", str(fast_manifest), "--pr-number", "10", "--run-id", "4",
                    "--sha", "a" * 40, "--repo", "org/repo", "--output-map", str(out_notok),
                ]),
                out_notok,
            ),
        }
        for label, (mf, om) in val_manifests.items():
            tasks[f"val_{label}"] = (
                lambda m=mf, o=om: run_publish([
                    "--manifest", str(m), "--pr-number", "11", "--run-id", "1",
                    "--sha", "b" * 40, "--repo", "org/repo", "--output-map", str(o),
                    "--dry-run",
                ])
            )
        cls._batch = _run_parallel_tasks(tasks)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._batch = {}
        if cls._tmpdir is not None:
            cls._tmpdir.cleanup()
            cls._tmpdir = None

    def _result(self, key: str):
        val, exc = self._batch[key]
        if exc is not None:
            raise exc
        return val

    def test_fast_exit_modes_clean_dry_run_fork_missing_token(self):
        # 1. clean-no-upload
        res, out_clean = self._result("fast_clean")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(json.loads(out_clean.read_text())["mode"], "clean-no-upload")

        # 2. dry-run
        res, out_dry = self._result("fast_dry")
        self.assertEqual(res.returncode, 0, res.stderr)
        dry_data = json.loads(out_dry.read_text())
        self.assertEqual(dry_data["mode"], "dry-run")
        self.assertIn("linux-desktop/diff.png", dry_data["files"])

        # 3. fork PR fallback
        res, out_fork = self._result("fast_fork")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(json.loads(out_fork.read_text())["reason"], "fork-pr-read-only")

        # 4. missing token fallback
        res, out_notok = self._result("fast_notok")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(json.loads(out_notok.read_text())["reason"], "missing-github-token")

    def test_validation_rejects_traversal_bad_magic_and_sha_mismatch(self):
        for label in ("traversal", "bad_magic", "bad_sha"):
            with self.subTest(case=label):
                res = self._result(f"val_{label}")
                self.assertNotEqual(res.returncode, 0, f"{label} should fail closed")

    def test_publish_new_branch_and_existing_with_pruning_filter_and_non_filter(self):
        pair = self._result("pruning")
        for allow_filter in (True, False):
            with self.subTest(allow_filter=allow_filter):
                info = pair[allow_filter]
                res = info["res"]
                self.assertEqual(res.returncode, 0, f"stdout={res.stdout}\nstderr={res.stderr}")
                published = info["published"]
                self.assertEqual(published["mode"], "published")
                # pr-1 (expired), pr-2 (corrupt), pr-3 (missing meta), pr-4 (dir meta), pr-5 (excess oldest over max_prs=2)
                self.assertEqual(published["pruned_entries"], ["pr-1", "pr-2", "pr-3", "pr-4", "pr-5"])

                # Verify single-commit orphan history, fsck integrity, preserved files, and exact PNG content
                commit_sha = published["commit_sha"]
                self.assertEqual(info["parents"], [commit_sha], "published commit must be a parentless orphan")

                fsck = info["fsck"]
                self.assertEqual(fsck.returncode, 0, fsck.stderr)

                tree_files = info["tree_files"]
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

                self.assertEqual(info["blob1"], info["png1_bytes"])

    def test_first_publish_initializes_new_orphan_branch(self):
        res, out_map = self._result("first_publish")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("Initializing new orphan visual preview branch", res.stdout)
        data = json.loads(out_map.read_text())
        self.assertEqual(data["mode"], "published")
        self.assertEqual(data["pruned_entries"], [])

    def test_push_declined_emits_artifact_fallback(self):
        res, out_map = self._result("push_declined")
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(out_map.read_text())
        self.assertEqual(data["mode"], "artifact-fallback")
        self.assertEqual(data["reason"], "push-declined-fallback")


if __name__ == "__main__":
    unittest.main(verbosity=2)
