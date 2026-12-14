#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Contract tests for scripts/bench-compare.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
from typing import Optional

ROOT = Path(__file__).resolve().parents[2]
BENCH_SCRIPT = ROOT / "scripts" / "bench-compare.py"


def _load_bench_module():
    spec = importlib.util.spec_from_file_location("xenoid_bench_compare", BENCH_SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["xenoid_bench_compare"] = module
    spec.loader.exec_module(module)
    return module


bench = _load_bench_module()


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def _write_fake_runner(path: Path) -> None:
    path.write_text(
        "\n".join(
            [
                "import json, pathlib, sys",
                "side = sys.argv[1]",
                "log_file = pathlib.Path(sys.argv[2])",
                "series_file = pathlib.Path(sys.argv[3])",
                "fmt = sys.argv[4]",
                "existing = log_file.read_text(encoding='utf-8').splitlines() if log_file.exists() else []",
                "side_idx = sum(1 for item in existing if item == side)",
                "with log_file.open('a', encoding='utf-8') as handle:",
                "    handle.write(side + '\\n')",
                "series = json.loads(series_file.read_text(encoding='utf-8'))[side]",
                "sample = series[side_idx]",
                "if fmt == 'json':",
                "    print(json.dumps(sample))",
                "else:",
                "    for key, val in sample.items():",
                "        print(f'{key} {val} ms')",
            ]
        )
        + "\n",
        encoding="utf-8",
    )


def _run_bench_cli(
    tmp_dir: Path,
    series: dict[str, list[dict[str, float]]],
    *,
    rounds: int = 5,
    limit: float = 15.0,
    fmt: str = "text",
    summary_path: Optional[Path] = None,
    as_json: bool = True,
) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    runner = tmp_dir / "fake_bench.py"
    _write_fake_runner(runner)
    log_file = tmp_dir / "order.log"
    if log_file.exists():
        log_file.unlink()
    series_file = tmp_dir / "series.json"
    series_file.write_text(json.dumps(series), encoding="utf-8")

    py = shlex.quote(sys.executable)
    base_cmd = f"{py} {shlex.quote(str(runner))} base {shlex.quote(str(log_file))} {shlex.quote(str(series_file))} {fmt}"
    head_cmd = f"{py} {shlex.quote(str(runner))} head {shlex.quote(str(log_file))} {shlex.quote(str(series_file))} {fmt}"

    cmd = [
        sys.executable,
        str(BENCH_SCRIPT),
        "--base-cmd",
        base_cmd,
        "--head-cmd",
        head_cmd,
        "--rounds",
        str(rounds),
        "--limit",
        str(limit),
    ]
    if summary_path is not None:
        cmd.extend(["--summary", str(summary_path)])
    if as_json:
        cmd.append("--json")

    proc = subprocess.run(
        cmd,
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    order = log_file.read_text(encoding="utf-8").splitlines() if log_file.exists() else []
    return proc, order


def test_interleaved_order_and_noise_immunity() -> None:
    expected_schedule = ["base", "head", "head", "base", "base", "head", "head", "base", "base", "head"]
    require(bench.build_schedule(5) == expected_schedule, f"bad schedule: {bench.build_schedule(5)}")

    with tempfile.TemporaryDirectory(prefix="xenoid-bench-test-") as tmp:
        tmp_dir = Path(tmp)

        # Case 1: Median regressed (+25% > 15%), but min did NOT (+0%) -> PASS (noise immune).
        series_median_only = {
            "base": [{"op_a": 100.0}, {"op_a": 100.0}, {"op_a": 100.0}, {"op_a": 100.0}, {"op_a": 100.0}],
            "head": [{"op_a": 100.0}, {"op_a": 102.0}, {"op_a": 125.0}, {"op_a": 130.0}, {"op_a": 140.0}],
        }
        proc, order = _run_bench_cli(tmp_dir, series_median_only, rounds=5, limit=15.0, fmt="text")
        require(order == expected_schedule, f"interleaved order mismatch: {order}")
        require(proc.returncode == 0, f"median-only regression must pass, got {proc.returncode}: {proc.stdout}")
        doc = json.loads(proc.stdout)
        require(doc["ok"] is True and doc["regressedMetrics"] == [], f"unexpected doc: {doc}")
        m = doc["metrics"][0]
        require(
            m["medianRegressed"] is True and m["minRegressed"] is False and m["regressed"] is False,
            f"expected medianRegressed=True minRegressed=False: {m}",
        )

        # Case 2: Min regressed (+20% > 15%), but median did NOT (+5%) -> PASS (noise immune).
        series_min_only = {
            "base": [{"op_a": 80.0}, {"op_a": 100.0}, {"op_a": 100.0}, {"op_a": 100.0}, {"op_a": 100.0}],
            "head": [{"op_a": 96.0}, {"op_a": 100.0}, {"op_a": 105.0}, {"op_a": 105.0}, {"op_a": 105.0}],
        }
        proc, order = _run_bench_cli(tmp_dir, series_min_only, rounds=5, limit=15.0, fmt="json")
        require(order == expected_schedule, f"interleaved order mismatch on json mode: {order}")
        require(proc.returncode == 0, f"min-only regression must pass, got {proc.returncode}: {proc.stdout}")
        doc = json.loads(proc.stdout)
        m = doc["metrics"][0]
        require(
            m["medianRegressed"] is False and m["minRegressed"] is True and m["regressed"] is False,
            f"expected medianRegressed=False minRegressed=True: {m}",
        )

        # Case 3: BOTH median (+25%) AND min (+20%) regressed > 15% -> FAIL (exit 1) + Markdown summary.
        summary_file = tmp_dir / "summary.md"
        series_both = {
            "base": [
                {"op_fast": 50.0, "op_slow": 100.0},
                {"op_fast": 50.0, "op_slow": 100.0},
                {"op_fast": 50.0, "op_slow": 100.0},
                {"op_fast": 50.0, "op_slow": 100.0},
                {"op_fast": 50.0, "op_slow": 100.0},
            ],
            "head": [
                {"op_fast": 49.0, "op_slow": 120.0},
                {"op_fast": 50.0, "op_slow": 122.0},
                {"op_fast": 51.0, "op_slow": 125.0},
                {"op_fast": 50.0, "op_slow": 128.0},
                {"op_fast": 50.0, "op_slow": 130.0},
            ],
        }
        proc, order = _run_bench_cli(
            tmp_dir,
            series_both,
            rounds=5,
            limit=15.0,
            fmt="text",
            summary_path=summary_file,
            as_json=True,
        )
        require(order == expected_schedule, f"interleaved order mismatch on fail case: {order}")
        require(proc.returncode == 1, f"dual regression must exit 1, got {proc.returncode}: {proc.stdout}")
        doc = json.loads(proc.stdout)
        require(doc["schema"] == bench.BENCH_SCHEMA, f"bad schema: {doc}")
        require(doc["ok"] is False and doc["regressedMetrics"] == ["op_slow"], f"bad fail doc: {doc}")

        summary_text = summary_file.read_text(encoding="utf-8")
        require("## Performance Regression Comparison" in summary_text, "missing summary heading")
        require("| `op_slow` |" in summary_text and "**SLOWER**" in summary_text, "missing SLOWER row in summary")
        require("| `op_fast` |" in summary_text and "**OK**" in summary_text, "missing OK row in summary")

        # Case 4: Metric set mismatch across runs -> FAIL (exit 2).
        series_mismatch = {
            "base": [{"op_a": 10.0}, {"op_a": 10.0}],
            "head": [{"op_a": 10.0}, {"op_a": 10.0, "op_extra": 5.0}],
        }
        proc_bad, _ = _run_bench_cli(tmp_dir, series_mismatch, rounds=2, limit=15.0, fmt="text")
        require(proc_bad.returncode == 2, f"expected exit 2 on metric set mismatch, got {proc_bad.returncode}")


def test_builtin_micro_and_host_suite() -> None:
    expected_metrics = {"archetype_catalog_load", "gate_catalog_build", "sensitive_scanner_1mb"}

    # Text mode
    proc_text = subprocess.run(
        [sys.executable, str(BENCH_SCRIPT), "--builtin-micro"],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    require(proc_text.returncode == 0, f"--builtin-micro text failed: {proc_text.stderr}")
    parsed_text = bench.parse_metrics(proc_text.stdout, label="builtin-micro")
    require(set(parsed_text) == expected_metrics, f"unexpected builtin metrics: {parsed_text}")
    require(all(v > 0.0 for v in parsed_text.values()), f"metrics must be positive: {parsed_text}")

    # JSON mode
    proc_json = subprocess.run(
        [sys.executable, str(BENCH_SCRIPT), "--builtin-micro", "--json"],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    require(proc_json.returncode == 0, f"--builtin-micro --json failed: {proc_json.stderr}")
    parsed_json = bench.parse_metrics(proc_json.stdout, label="builtin-micro-json")
    require(set(parsed_json) == expected_metrics, f"unexpected builtin json metrics: {parsed_json}")

    # Self-comparison via --suite host-micro (generous limit for shared CI host stability)
    proc_suite = subprocess.run(
        [
            sys.executable,
            str(BENCH_SCRIPT),
            "--suite",
            "host-micro",
            "--rounds",
            "2",
            "--limit",
            "200",
            "--json",
        ],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    require(proc_suite.returncode == 0, f"--suite host-micro failed: {proc_suite.stderr or proc_suite.stdout}")
    suite_doc = json.loads(proc_suite.stdout)
    require(suite_doc["ok"] is True and suite_doc["rounds"] == 2, f"bad suite report: {suite_doc}")
    require(
        {m["name"] for m in suite_doc["metrics"]} == expected_metrics,
        f"suite metric set mismatch: {suite_doc['metrics']}",
    )


def main() -> int:
    test_interleaved_order_and_noise_immunity()
    test_builtin_micro_and_host_suite()
    print(json.dumps({"contract": "bench-compare", "ok": True}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
