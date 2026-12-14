#!/usr/bin/env python3
"""Combined snapshot/clone recovery and fleet orchestration gate."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TESTS = (
    "tests/contracts/test-snapshot-core.py",
    "tests/contracts/test-fleet-and-web-assets.py",
)


def main() -> int:
    passed = []
    for relative in TESTS:
        process = subprocess.run(
            [sys.executable, relative],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=300,
            check=False,
        )
        if process.returncode != 0:
            print(json.dumps({
                "ok": False,
                "schema": "dev.xenoid.snapshot-fleet-contract/v1",
                "failed": relative,
                "stdout": process.stdout[-65536:],
                "stderr": process.stderr[-65536:],
            }, sort_keys=True))
            return 1
        passed.append(relative)
    print(json.dumps({
        "ok": True,
        "schema": "dev.xenoid.snapshot-fleet-contract/v1",
        "passed": passed,
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
