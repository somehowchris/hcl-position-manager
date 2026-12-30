"""Unix subprocess tests for the opt-in agent budget."""

import os
from pathlib import Path
import select
import subprocess
import sys
import tempfile
import unittest


RUN = [sys.executable, str(Path(__file__).with_name("agent_run.py").resolve())]


class AgentRunTests(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.home = Path(root.name)
        self.env = {**os.environ, "HOME": root.name, "TMPDIR": root.name}
        self.env.pop("HPM_AGENT_RUNNING", None)

    def test_budget_status_and_arguments(self):
        self.env.update(CARGO_BUILD_JOBS="1", RAYON_NUM_THREADS="30", RUST_TEST_THREADS="8",
                        NEXTEST_TEST_THREADS="12")
        child = """import os, sys
print(*(os.environ[key] for key in ('CARGO_BUILD_JOBS', 'RAYON_NUM_THREADS',
                                    'RUST_TEST_THREADS', 'NEXTEST_TEST_THREADS')))
print(sys.argv[1])
sys.exit(17)
"""
        result = subprocess.run([*RUN, sys.executable, "-c", child, "one arg; $HOME"],
                                env=self.env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 17, result.stderr)
        self.assertEqual(result.stdout, "1 2 2 2\none arg; $HOME\n")

    def test_invalid_scratch_stops_before_command(self):
        self.env["TMPDIR"] = str(self.home / "absent")
        result = subprocess.run([*RUN, sys.executable, "-c", "print('ran')"],
                                env=self.env, capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"")

    def test_nested_command_does_not_reserve_another_slot(self):
        result = subprocess.run([*RUN, *RUN, sys.executable, "-c", "print('ran')"],
                                env=self.env, capture_output=True, timeout=20)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"Nested", result.stderr)
        self.assertEqual(result.stdout, b"")

    def test_cross_worktree_queue_and_signal_release(self):
        children = []
        try:
            for i in range(3):
                cwd = self.home / str(i)
                cwd.mkdir()
                children.append(subprocess.Popen(
                    [*RUN, sys.executable, "-c", "import sys; print('ready', flush=True); input()"],
                    env=self.env, cwd=cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE, text=True,
                ))
                child = children[-1]
                if i < 2:
                    self.assertTrue(select.select([child.stdout], [], [], 20)[0])
                    self.assertEqual(child.stdout.readline(), "ready\n")
            self.assertTrue(select.select([children[2].stderr], [], [], 20)[0])
            self.assertIn("Waiting", children[2].stderr.readline())
            children[0].terminate()
            children[0].wait(timeout=10)
            out, _ = children[2].communicate("\n", timeout=20)
            self.assertEqual(out, "ready\n")
            self.assertEqual(children[2].returncode, 0)
        finally:
            for child in children:
                if child.poll() is None:
                    child.kill()
                child.communicate()


if __name__ == "__main__":
    unittest.main()
