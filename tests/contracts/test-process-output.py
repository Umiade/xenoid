#!/usr/bin/env python3
"""Bounded process output and timeout-state contracts."""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from xenoid.process import run_bounded  # noqa: E402
from xenoid.util import run  # noqa: E402


def emit(count: int) -> list[str]:
    return [sys.executable, "-c", f"import sys;sys.stdout.write('x'*{count})"]


def main() -> None:
    default = run_bounded(emit(70000), cwd=ROOT, deadline=time.monotonic() + 5)
    assert default.ok and len(default.stdout_tail) == 65536 and default.stdout_truncated
    expanded = run_bounded(
        emit(100000), cwd=ROOT, deadline=time.monotonic() + 5,
        max_output_bytes=2 * 1024 * 1024,
    )
    assert expanded.ok and len(expanded.stdout_tail) == 100000 and not expanded.stdout_truncated
    truncated = run_bounded(
        emit(2 * 1024 * 1024 + 100), cwd=ROOT, deadline=time.monotonic() + 10,
        max_output_bytes=2 * 1024 * 1024,
    )
    assert truncated.ok and len(truncated.stdout_tail) == 2 * 1024 * 1024
    assert truncated.stdout_truncated and not truncated.stderr_truncated
    invalid = run_bounded(
        emit(1), cwd=ROOT, deadline=time.monotonic() + 5,
        max_output_bytes=1000,
    )
    assert not invalid.ok and invalid.error_code == "process_output_bound_invalid"
    timed = run_bounded(
        [sys.executable, "-c", "import time;time.sleep(2)"],
        cwd=ROOT, deadline=time.monotonic() + 0.02,
    )
    assert timed.state == "timed_out" and timed.error_code == "process_timeout"
    completed = run(emit(100000), timeout=5, output_limit=2 * 1024 * 1024)
    assert completed.returncode == 0 and len(completed.stdout) == 100000
    assert completed.xenoid_state == "passed" and completed.xenoid_error_code is None
    print(json.dumps({"ok": True, "schema": "dev.xenoid.process-output-contract/v1", "cases": 6}))


if __name__ == "__main__":
    main()
