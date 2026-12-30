"""Require the selected jobs and their evidence before the native gate passes."""

import json
import os
from pathlib import Path


DESKTOP = ("linux-desktop", "macos-desktop", "windows-desktop")
APPLE = ("ios-simulator", "watchos-simulator")
ANDROID = ("android-emulator",)
COVERAGE = {
    "all": (DESKTOP, APPLE, ANDROID),
    "linux-only": (("linux-desktop",), (), ()),
    "desktop": (DESKTOP, (), ()),
    "ios-watchos": ((), APPLE, ()),
    "android": ((), (), ANDROID),
}


def verify(env, artifacts: Path) -> None:
    if env["SCOPE_RESULT"] != "success":
        raise ValueError("Platform selection failed")
    groups = COVERAGE[env["NATIVE_SCOPE"]]
    only_one = sum(map(len, groups)) == 1
    for key, platforms in zip(("DESKTOP_RESULT", "APPLE_RESULT", "ANDROID_RESULT"), groups, strict=True):
        expected = "success" if platforms else "skipped"
        if env[key] != expected:
            raise ValueError(f"{key} was {env[key]}, expected {expected}")
        for platform in platforms:
            path = artifacts / f"native-report-{platform}" / "report.json"
            if only_one and not path.exists():
                # download-artifact unpacks a single match without its named folder.
                path = artifacts / "report.json"
            report = json.loads(path.read_text())
            if report["platform"] != platform or report["git_sha"] != env["HEAD_SHA"]:
                raise ValueError(f"Wrong platform or commit in {path}")
            if report["passed"] is not True:
                raise ValueError(f"Native checks failed for {platform}")
    if env["ANY_REGRESSION"] != "false":
        raise ValueError("Visual aggregation failed or reported a regression")


if __name__ == "__main__":
    verify(os.environ, Path("downloaded-reports"))
    print("All selected native jobs and their reports passed.")
