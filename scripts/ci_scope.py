"""Find independent jobs that can skip a verified PR merge diff."""

import os
import subprocess


def unrelated(paths: list[bytes]) -> tuple[bool, bool]:
    """Return whether the Storybook and ONNX jobs respectively have no changed inputs."""
    storybook = sidecar = bool(paths)
    for path in paths:
        # Storybook serves the tracked web assets and UI fixtures. The Rust
        # gates still check that those fixtures match the implementation.
        parts = path.split(b"/")
        if path != b"apps/docs/docs/public/data/crates-index.json" and not (
            len(parts) >= 4 and parts[0] in (b"crates", b"bins")
            and parts[2] in (b"src", b"tests") and path.endswith(b".rs")
        ):
            storybook = False

        # The standalone sidecar has its own lockfile and no path dependencies.
        # Keep the ExEx wire protocol and client, models and shared inputs covered.
        if path.startswith(b"crates/hpm-exex-") or not path.startswith(
            (b"apps/", b"crates/", b"bins/")
        ):
            sidecar = False
    return storybook, sidecar


def select(env) -> tuple[bool, bool]:
    if env.get("GITHUB_EVENT_NAME") != "pull_request":
        return False, False
    try:
        parents = subprocess.check_output(["git", "show", "-s", "--format=%P", "HEAD"], text=True)
        if parents.split() != [env["BASE_SHA"], env["HEAD_SHA"]]:
            return False, False
        # Use both sides of a rename, without filename quoting or an API file cap.
        diff = subprocess.check_output([
            "git", "diff", "--no-renames", "--name-only", "-z", "HEAD^1", "HEAD", "--",
        ])
        if diff.endswith(b"\0"):
            return unrelated(diff[:-1].split(b"\0"))
    except (KeyError, OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"::warning::Cannot verify PR inputs ({type(error).__name__}). Running all jobs.")
    return False, False


if __name__ == "__main__":
    skip_storybook, skip_sidecar = select(os.environ)
    print(f"Unrelated to Storybook = {skip_storybook}, unrelated to ONNX = {skip_sidecar}")
    with open(os.environ["GITHUB_OUTPUT"], "a") as output:
        print(f"skip_storybook={str(skip_storybook).lower()}", file=output)
        print(f"skip_sidecar={str(skip_sidecar).lower()}", file=output)
