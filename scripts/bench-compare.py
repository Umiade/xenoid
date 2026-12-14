#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Interleaved A/B performance regression comparator for Xenoid host hot paths."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import math
import os
from pathlib import Path
import re
import statistics
import subprocess
import sys
import time
from typing import Any, Mapping, Optional, Sequence, Union

ROOT = Path(__file__).resolve().parents[1]
BENCH_SCHEMA = "dev.xenoid.bench-compare/v1"

_METRIC_LINE_RE = re.compile(
    r"^\s*([A-Za-z0-9_./-]+)\s+([0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)\s+ms\s*$"
)

CommandSpec = Union[str, Sequence[str]]


class BenchError(RuntimeError):
    """Raised when benchmark invocation, output parsing, or metric sets are invalid."""


@dataclass(frozen=True)
class MetricComparison:
    name: str
    base_samples_ms: tuple[float, ...]
    head_samples_ms: tuple[float, ...]
    base_median_ms: float
    head_median_ms: float
    median_delta_pct: float
    base_min_ms: float
    head_min_ms: float
    min_delta_pct: float
    median_regressed: bool
    min_regressed: bool
    regressed: bool
    status: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "baseSamplesMs": [round(x, 6) for x in self.base_samples_ms],
            "headSamplesMs": [round(x, 6) for x in self.head_samples_ms],
            "baseMedianMs": round(self.base_median_ms, 6),
            "headMedianMs": round(self.head_median_ms, 6),
            "medianDeltaPct": None if not math.isfinite(self.median_delta_pct) else round(self.median_delta_pct, 3),
            "baseMinMs": round(self.base_min_ms, 6),
            "headMinMs": round(self.head_min_ms, 6),
            "minDeltaPct": None if not math.isfinite(self.min_delta_pct) else round(self.min_delta_pct, 3),
            "medianRegressed": self.median_regressed,
            "minRegressed": self.min_regressed,
            "regressed": self.regressed,
            "status": self.status,
        }


@dataclass(frozen=True)
class BenchReport:
    ok: bool
    rounds: int
    limit_percent: float
    schedule: tuple[str, ...]
    metrics: tuple[MetricComparison, ...]

    @property
    def regressed_metrics(self) -> tuple[str, ...]:
        return tuple(item.name for item in self.metrics if item.regressed)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": BENCH_SCHEMA,
            "ok": self.ok,
            "rounds": self.rounds,
            "limitPercent": self.limit_percent,
            "schedule": list(self.schedule),
            "regressedMetrics": list(self.regressed_metrics),
            "metrics": [item.to_dict() for item in self.metrics],
        }


def build_schedule(rounds: int) -> list[str]:
    """Return ABBA-interleaved execution order: BASE HEAD HEAD BASE BASE HEAD ..."""
    if rounds < 1:
        raise BenchError(f"rounds must be >= 1, got {rounds}")
    schedule: list[str] = []
    for idx in range(rounds):
        if idx % 2 == 0:
            schedule.extend(("base", "head"))
        else:
            schedule.extend(("head", "base"))
    return schedule


def _validate_metric_value(name: str, value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise BenchError(f"metric {name!r} has non-numeric value: {value!r}")
    num = float(value)
    if not math.isfinite(num) or num < 0.0:
        raise BenchError(f"metric {name!r} must be a finite non-negative number, got {value!r}")
    return num


def parse_metrics(stdout: str, *, label: str = "command") -> dict[str, float]:
    """Parse '<metric_name> <float> ms' lines or a JSON '{metric: float_ms}' object."""
    stripped = stdout.strip()
    if not stripped:
        raise BenchError(f"{label} produced empty stdout")

    if stripped.startswith("{"):
        try:
            doc = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise BenchError(f"{label} emitted invalid JSON: {exc}") from exc
        if not isinstance(doc, Mapping) or not doc:
            raise BenchError(f"{label} JSON output must be a non-empty object")
        parsed: dict[str, float] = {}
        for raw_key, raw_val in doc.items():
            if not isinstance(raw_key, str) or not raw_key.strip():
                raise BenchError(f"{label} JSON metric key must be a non-empty string: {raw_key!r}")
            key = raw_key.strip()
            parsed[key] = _validate_metric_value(key, raw_val)
        return parsed

    parsed = {}
    for lineno, line in enumerate(stdout.splitlines(), start=1):
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        match = _METRIC_LINE_RE.match(line)
        if not match:
            raise BenchError(
                f"{label}: line {lineno} does not match '<metric_name> <float> ms': {line!r}"
            )
        name = match.group(1)
        if name in parsed:
            raise BenchError(f"{label}: duplicate metric {name!r} on line {lineno}")
        parsed[name] = _validate_metric_value(name, float(match.group(2)))

    if not parsed:
        raise BenchError(f"{label} produced no metrics")
    return parsed


def _pct_delta(base_val: float, head_val: float) -> float:
    if base_val == 0.0:
        if head_val == 0.0:
            return 0.0
        return math.inf
    return ((head_val - base_val) / base_val) * 100.0


def evaluate_samples(
    base_by_metric: Mapping[str, Sequence[float]],
    head_by_metric: Mapping[str, Sequence[float]],
    *,
    limit_percent: float = 15.0,
    rounds: Optional[int] = None,
    schedule: Sequence[str] = (),
) -> BenchReport:
    """Compare collected BASE and HEAD samples using dual median+min gating."""
    if limit_percent < 0.0 or not math.isfinite(limit_percent):
        raise BenchError(f"limit_percent must be a finite number >= 0, got {limit_percent}")
    base_keys = set(base_by_metric)
    head_keys = set(head_by_metric)
    if not base_keys or base_keys != head_keys:
        raise BenchError(
            f"metric set mismatch between base ({sorted(base_keys)}) and head ({sorted(head_keys)})"
        )

    factor = 1.0 + (limit_percent / 100.0)
    faster_factor = 1.0 / factor if factor > 0.0 else 1.0
    comparisons: list[MetricComparison] = []
    inferred_rounds = rounds

    for name in sorted(base_keys):
        b_samples = tuple(float(v) for v in base_by_metric[name])
        h_samples = tuple(float(v) for v in head_by_metric[name])
        if not b_samples or len(b_samples) != len(h_samples):
            raise BenchError(
                f"metric {name!r} sample count mismatch: base={len(b_samples)} head={len(h_samples)}"
            )
        if inferred_rounds is None:
            inferred_rounds = len(b_samples)

        b_med = float(statistics.median(b_samples))
        h_med = float(statistics.median(h_samples))
        b_min = min(b_samples)
        h_min = min(h_samples)

        # Dual-threshold gate: flag slower ONLY when BOTH median AND min exceed limit.
        median_regressed = h_med > b_med * factor
        min_regressed = h_min > b_min * factor
        regressed = median_regressed and min_regressed

        if regressed:
            status = "SLOWER"
        elif h_med < b_med * faster_factor and h_min < b_min * faster_factor:
            status = "FASTER"
        else:
            status = "OK"

        comparisons.append(
            MetricComparison(
                name=name,
                base_samples_ms=b_samples,
                head_samples_ms=h_samples,
                base_median_ms=b_med,
                head_median_ms=h_med,
                median_delta_pct=_pct_delta(b_med, h_med),
                base_min_ms=b_min,
                head_min_ms=h_min,
                min_delta_pct=_pct_delta(b_min, h_min),
                median_regressed=median_regressed,
                min_regressed=min_regressed,
                regressed=regressed,
                status=status,
            )
        )

    final_rounds = inferred_rounds if inferred_rounds is not None else 0
    final_schedule = tuple(schedule) if schedule else tuple(build_schedule(final_rounds) if final_rounds > 0 else ())
    return BenchReport(
        ok=not any(item.regressed for item in comparisons),
        rounds=final_rounds,
        limit_percent=limit_percent,
        schedule=final_schedule,
        metrics=tuple(comparisons),
    )


def _run_command(
    command: CommandSpec,
    *,
    label: str,
    timeout: float,
    env: Optional[Mapping[str, str]] = None,
    cwd: Optional[Path] = None,
) -> dict[str, float]:
    use_shell = isinstance(command, str)
    proc = subprocess.run(
        command if use_shell else list(command),
        shell=use_shell,
        cwd=str(cwd) if cwd is not None else None,
        env=dict(env) if env is not None else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        if len(detail) > 400:
            detail = detail[-400:]
        raise BenchError(f"{label} exited with code {proc.returncode}: {detail or 'no output'}")
    return parse_metrics(proc.stdout, label=label)


def run_interleaved_comparison(
    base_cmd: CommandSpec,
    head_cmd: CommandSpec,
    *,
    rounds: int = 5,
    limit_percent: float = 15.0,
    timeout: float = 60.0,
    base_env: Optional[Mapping[str, str]] = None,
    head_env: Optional[Mapping[str, str]] = None,
    base_cwd: Optional[Path] = None,
    head_cwd: Optional[Path] = None,
) -> BenchReport:
    """Execute BASE and HEAD commands in interleaved ABBA order and evaluate regressions."""
    schedule = build_schedule(rounds)
    expected_keys: Optional[frozenset[str]] = None
    base_samples: dict[str, list[float]] = {}
    head_samples: dict[str, list[float]] = {}

    for step_idx, side in enumerate(schedule, start=1):
        label = f"{side} (step {step_idx}/{len(schedule)})"
        if side == "base":
            metrics = _run_command(base_cmd, label=label, timeout=timeout, env=base_env, cwd=base_cwd)
            target = base_samples
        else:
            metrics = _run_command(head_cmd, label=label, timeout=timeout, env=head_env, cwd=head_cwd)
            target = head_samples

        current_keys = frozenset(metrics.keys())
        if expected_keys is None:
            expected_keys = current_keys
            for key in expected_keys:
                base_samples[key] = []
                head_samples[key] = []
        elif current_keys != expected_keys:
            missing = sorted(expected_keys - current_keys)
            extra = sorted(current_keys - expected_keys)
            raise BenchError(
                f"{label} metric set diverged (missing={missing}, extra={extra})"
            )

        for key, value in metrics.items():
            target[key].append(value)

    return evaluate_samples(
        base_samples,
        head_samples,
        limit_percent=limit_percent,
        rounds=rounds,
        schedule=schedule,
    )


def _format_pct(value: float) -> str:
    if not math.isfinite(value):
        return "+inf%"
    return f"{value:+.2f}%"


def format_human_table(report: BenchReport) -> str:
    verdict = "PASS" if report.ok else "FAIL (regression detected)"
    header = (
        f"bench-compare: {verdict} "
        f"(rounds={report.rounds}, limit=+{report.limit_percent:.1f}%, "
        f"schedule={' '.join(s[0].upper() for s in report.schedule)})"
    )
    name_width = max([len("Metric")] + [len(m.name) for m in report.metrics])
    lines = [
        header,
        (
            f"{'Metric':<{name_width}}  "
            f"{'Base Med':>10}  {'Head Med':>10}  {'Med Delta':>10}  "
            f"{'Base Min':>10}  {'Head Min':>10}  {'Min Delta':>10}  {'Status':<8}"
        ),
        "-" * (name_width + 78),
    ]
    for m in report.metrics:
        lines.append(
            f"{m.name:<{name_width}}  "
            f"{m.base_median_ms:>8.3f}ms  {m.head_median_ms:>8.3f}ms  {_format_pct(m.median_delta_pct):>10}  "
            f"{m.base_min_ms:>8.3f}ms  {m.head_min_ms:>8.3f}ms  {_format_pct(m.min_delta_pct):>10}  "
            f"{m.status:<8}"
        )
    return "\n".join(lines) + "\n"


def format_markdown_summary(report: BenchReport) -> str:
    verdict = "PASS" if report.ok else "FAIL"
    order_preview = " ".join(side.upper() for side in report.schedule)
    lines = [
        "## Performance Regression Comparison",
        "",
        (
            f"- **Verdict:** `{verdict}` | **Rounds:** `{report.rounds}` "
            f"| **Limit:** `+{report.limit_percent:.1f}%` (requires both median AND min > limit)"
        ),
        f"- **Interleaved order:** `{order_preview}`",
        "",
        "| Metric | Base Median (ms) | Head Median (ms) | Median Delta | Base Min (ms) | Head Min (ms) | Min Delta | Status |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |",
    ]
    for m in report.metrics:
        lines.append(
            f"| `{m.name}` | {m.base_median_ms:.3f} | {m.head_median_ms:.3f} | "
            f"{_format_pct(m.median_delta_pct)} | {m.base_min_ms:.3f} | {m.head_min_ms:.3f} | "
            f"{_format_pct(m.min_delta_pct)} | **{m.status}** |"
        )
    lines.append("")
    return "\n".join(lines)


def run_builtin_micro(repo_root: Path = ROOT) -> dict[str, float]:
    """Run fast host-side Xenoid hot-path micro-benchmarks (no Docker required)."""
    src_dir = str(repo_root / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)

    from xenoid.archetypes import list_archetypes
    from xenoid.gates import catalog
    from xenoid.sensitive import scan_sensitive_bytes

    # Warm imports and pre-build deterministic 1 MiB benign payload outside timed sections.
    chunk = b"xenoid-host-micro-benchmark-record-0123456789-abcdefghijklmnopqrstuvwxyz\n"
    payload_1mb = (chunk * ((1024 * 1024 // len(chunk)) + 1))[: 1024 * 1024]

    t0 = time.perf_counter()
    for _ in range(5):
        items = list_archetypes(repo_root)
        if not items:
            raise BenchError("archetype_catalog_load returned empty catalog")
    archetype_ms = (time.perf_counter() - t0) * 1000.0

    t0 = time.perf_counter()
    for _ in range(200):
        gate_map = catalog()
        if not gate_map:
            raise BenchError("gate_catalog_build returned empty catalog")
    gate_ms = (time.perf_counter() - t0) * 1000.0

    t0 = time.perf_counter()
    findings = scan_sensitive_bytes(payload_1mb)
    scanner_ms = (time.perf_counter() - t0) * 1000.0
    if findings:
        raise BenchError(f"sensitive_scanner_1mb unexpected findings on benign payload: {findings}")

    return {
        "archetype_catalog_load": round(archetype_ms, 4),
        "gate_catalog_build": round(gate_ms, 4),
        "sensitive_scanner_1mb": round(scanner_ms, 4),
    }


def _env_with_pythonpath(src_path: Path) -> dict[str, str]:
    env = os.environ.copy()
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{src_path}{os.pathsep}{existing}" if existing else str(src_path)
    return env


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Run two benchmark commands in ABBA-interleaved order and gate regressions "
            "only when both median and min exceed the threshold."
        )
    )
    parser.add_argument("--base-cmd", default=None, help="Baseline benchmark command.")
    parser.add_argument("--head-cmd", default=None, help="Candidate benchmark command.")
    parser.add_argument(
        "--suite",
        choices=("host-micro",),
        default=None,
        help="Built-in benchmark suite (compares --base-dir vs --head-dir using --builtin-micro).",
    )
    parser.add_argument("--base-dir", default=str(ROOT), help="Baseline checkout root for --suite host-micro.")
    parser.add_argument("--head-dir", default=str(ROOT), help="Candidate checkout root for --suite host-micro.")
    parser.add_argument("--base-python", default=sys.executable, help="Python executable for baseline in --suite mode.")
    parser.add_argument("--head-python", default=sys.executable, help="Python executable for candidate in --suite mode.")
    parser.add_argument(
        "--builtin-micro",
        action="store_true",
        help="Run built-in host micro-benchmarks once and print '<metric> <ms> ms' lines (or JSON with --json).",
    )
    parser.add_argument(
        "--repo-root",
        default=str(ROOT),
        help="Repository root used by --builtin-micro.",
    )
    parser.add_argument("--rounds", type=int, default=5, help="Number of interleaved rounds (default: 5).")
    parser.add_argument(
        "--limit",
        type=float,
        default=15.0,
        help="Maximum allowed slowdown percentage for both median and min (default: 15.0).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=60.0,
        help="Per-invocation timeout in seconds (default: 60.0).",
    )
    parser.add_argument(
        "--summary",
        default=None,
        help="Write a Markdown summary table to this path (suitable for $GITHUB_STEP_SUMMARY).",
    )
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON to stdout.")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.builtin_micro:
            metrics = run_builtin_micro(Path(args.repo_root).resolve())
            if args.json:
                print(json.dumps(metrics, sort_keys=True))
            else:
                for key in sorted(metrics):
                    print(f"{key} {metrics[key]:.4f} ms")
            return 0

        if args.suite == "host-micro":
            if args.base_cmd or args.head_cmd:
                raise BenchError("cannot combine --suite with --base-cmd/--head-cmd")
            script_path = Path(__file__).resolve()
            base_dir = Path(args.base_dir).resolve()
            head_dir = Path(args.head_dir).resolve()
            base_cmd: CommandSpec = [
                args.base_python,
                str(script_path),
                "--builtin-micro",
                "--repo-root",
                str(base_dir),
            ]
            head_cmd: CommandSpec = [
                args.head_python,
                str(script_path),
                "--builtin-micro",
                "--repo-root",
                str(head_dir),
            ]
            report = run_interleaved_comparison(
                base_cmd,
                head_cmd,
                rounds=args.rounds,
                limit_percent=args.limit,
                timeout=args.timeout,
                base_env=_env_with_pythonpath(base_dir / "src"),
                head_env=_env_with_pythonpath(head_dir / "src"),
                base_cwd=base_dir,
                head_cwd=head_dir,
            )
        else:
            if not args.base_cmd or not args.head_cmd:
                raise BenchError("specify --base-cmd and --head-cmd, or --suite host-micro, or --builtin-micro")
            report = run_interleaved_comparison(
                args.base_cmd,
                args.head_cmd,
                rounds=args.rounds,
                limit_percent=args.limit,
                timeout=args.timeout,
            )

        if args.summary:
            summary_path = Path(args.summary)
            summary_path.parent.mkdir(parents=True, exist_ok=True)
            summary_path.write_text(format_markdown_summary(report), encoding="utf-8")

        if args.json:
            print(json.dumps(report.to_dict(), indent=2, sort_keys=True))
        else:
            sys.stdout.write(format_human_table(report))

        return 0 if report.ok else 1
    except (BenchError, OSError, subprocess.SubprocessError) as exc:
        print(f"bench-compare error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
