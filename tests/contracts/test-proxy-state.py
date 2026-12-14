#!/usr/bin/env python3
"""Run JVM-only daemon admission and proxy transaction/recovery contracts."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import sys
import time


ROOT = Path(__file__).resolve().parents[2]
DAEMON = ROOT / "daemon"
TEST_CLASSES = (
    "dev.xenoid.daemon.ProxyStateStoreTest",
    "dev.xenoid.daemon.CloneAdoptionManagerTest",
    "dev.xenoid.daemon.JsonRequestTest",
    "dev.xenoid.daemon.DaemonHttpServerTest",
    "dev.xenoid.daemon.HidePolicyTest",
    "dev.xenoid.daemon.DeviceProfileManagerTest",
)
sys.path.insert(0, str(ROOT / "src"))
from xenoid.process import run_bounded  # noqa: E402


def _gradle_command() -> list[str] | None:
    wrapper = DAEMON / "gradlew"
    if wrapper.is_file() and os.access(wrapper, os.X_OK):
        return [str(wrapper)]
    gradle = shutil.which("gradle")
    return [gradle] if gradle else None


def main() -> int:
    command = _gradle_command()
    if command is None:
        print(
            json.dumps(
                {
                    "ok": False,
                    "error": "gradle_unavailable",
                    "testClasses": TEST_CLASSES,
                },
                sort_keys=True,
                separators=(",", ":"),
            )
        )
        return 2
    completed = run_bounded(
        [
            *command,
            "--no-daemon",
            "--console=plain",
            ":app:testDebugUnitTest",
            *(argument for name in TEST_CLASSES for argument in ("--tests", name)),
        ],
        cwd=DAEMON,
        deadline=time.monotonic() + 300.0,
        env={
            **os.environ,
            "LC_ALL": "C",
            "TZ": "UTC",
        },
        project_root=ROOT,
    )
    ok = completed.ok
    print(
        json.dumps(
            {
                "ok": ok,
                "error": (
                    None
                    if ok
                    else completed.error_code
                    or "proxy_state_contract_failed"
                ),
                "returncode": completed.returncode,
                **(
                    {}
                    if ok
                    else {
                        "detail": (
                            completed.stderr_tail
                            or completed.stdout_tail
                        )[-1024:]
                    }
                ),
            },
            sort_keys=True,
            separators=(",", ":"),
        )
    )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
