#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess


def main() -> int:
    parser = argparse.ArgumentParser(description="Plan a trusted local Xenoid JavaScript task.")
    parser.add_argument("script", type=Path)
    args = parser.parse_args()
    runner = Path(__file__).resolve().with_name("xenoid-js-runner.mjs")
    output: dict = {"ok": False, "script": str(args.script), "calls": [], "count": 0}
    try:
        result = subprocess.run(
            ["node", str(runner), str(args.script.resolve()), "--plan"],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, timeout=32,
        )
        data = json.loads(result.stdout)
        calls = data["calls"]
        if not isinstance(calls, list):
            raise ValueError("expected a list of calls")
        output["calls"] = calls
        output["count"] = len(calls)
        output["ok"] = result.returncode == 0 and data["ok"] is True
        if not output["ok"]:
            output["error"] = data.get("error", "automation_script_failed")
    except FileNotFoundError:
        output["error"] = "node_unavailable"
    except subprocess.TimeoutExpired:
        output["error"] = "automation_timeout"
    except (ValueError, TypeError, KeyError):
        output["error"] = "automation_result_invalid"
    print(json.dumps(output, indent=2))
    return 0 if output["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
