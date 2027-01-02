"""Run a foreground command with a shared per-user budget for HPM worktrees (Unix)."""

import fcntl
import os
from pathlib import Path
import shutil
import sys
import tempfile
import time


def reserve_slot():
    # POSIX record locks survive exec, but are not inherited by forked workers.
    # Keep the descriptor open until the command exits, including on a signal.
    directory = Path.home() / ".cache" / "hpm"
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(directory / "agent-slots", os.O_RDWR | os.O_CREAT, 0o600)
    waiting = False
    delay = 0.005
    while True:
        for slot in range(2):
            try:
                fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB, 1, slot)
            except BlockingIOError:
                continue
            os.set_inheritable(fd, True)
            return
        if not waiting:
            print("Both HPM agent slots are in use. Waiting for one to finish.", file=sys.stderr)
            waiting = True
        time.sleep(delay)
        delay = min(delay * 2.0, 1.0)


def check_storage(directory):
    # A quota can prevent writing even when the filesystem reports free space.
    try:
        with tempfile.TemporaryFile(dir=directory) as probe:
            probe.write(bytes(4096))
            probe.flush()
            os.fsync(probe.fileno())
    except OSError as error:
        sys.exit(f"Cannot write to {directory}: {error}")
    free = shutil.disk_usage(directory).free
    print(f"{directory} has {free // (1024 ** 2)} MiB free", file=sys.stderr)


def run(command):
    if not command or command[0] in ("-h", "--help"):
        print("Usage: python3 scripts/agent_run.py COMMAND [ARG ...]", file=sys.stderr)
        return 0 if command else 2
    if os.environ.get("HPM_AGENT_RUNNING"):
        sys.exit("Nested agent_run.py is unnecessary. Run the inner command directly.")
    reserve_slot()
    # Probe after waiting. Never move a target or clear someone else's cache.
    check_storage(Path(os.environ.get("TMPDIR") or tempfile.gettempdir()))
    if Path(command[0]).name == "cargo":
        target = Path(os.environ.get("CARGO_TARGET_DIR") or "target").absolute()
        while not target.exists():
            target = target.parent
        check_storage(target)
    for key in ("CARGO_BUILD_JOBS", "RUST_TEST_THREADS", "NEXTEST_TEST_THREADS", "RAYON_NUM_THREADS"):
        if os.environ.get(key) != "1":
            os.environ[key] = "2"
    os.environ["HPM_AGENT_RUNNING"] = "1"
    os.execvp(command[0], command)


if __name__ == "__main__":
    try:
        sys.exit(run(sys.argv[1:]))
    except OSError as error:
        sys.exit(f"Cannot start agent command: {error}")
