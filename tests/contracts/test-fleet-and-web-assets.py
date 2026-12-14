#!/usr/bin/env python3
"""Contract tests for Milestone 3 fleet orchestration and Web Console SPA assets."""

from __future__ import annotations

import ast
import json
import re
import struct
import subprocess
import sys
import tempfile
import threading
import time
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Mapping, Optional

ROOT = Path(__file__).resolve().parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "src"))

from xenoid.config import initialize_instance  # noqa: E402
from xenoid.fleet import (  # noqa: E402
    FLEET_SCHEMA,
    MAX_CONCURRENCY,
    MIN_ENGINE_AVAILABLE_MIB,
    FleetError,
    FleetOrchestrator,
)
from xenoid.location import LocationStateStore  # noqa: E402
from xenoid.sensitive import scan_sensitive_bytes  # noqa: E402


WEB_DIR = ROOT / "src" / "xenoid" / "web"
WEB_FILES = (
    WEB_DIR / "index.html",
    WEB_DIR / "app.js",
    WEB_DIR / "styles.css",
)
OWNED_FILES = (
    ROOT / "src" / "xenoid" / "fleet.py",
    *WEB_FILES,
    Path(__file__).resolve(),
)
CJK_RE = re.compile(r"[\u3400-\u9fff]")
EXTERNAL_URL_RE = re.compile(r"(?:https?|wss?)://|//cdn\.", re.IGNORECASE)


class _StrictCspHtmlAuditor(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.inline_scripts: list[str] = []
        self.style_tags: int = 0
        self.inline_style_attrs: list[str] = []
        self.inline_event_attrs: list[str] = []
        self.script_srcs: list[str] = []
        self.link_hrefs: list[str] = []
        self._in_script = False
        self._current_script_has_src = False
        self._current_script_chunks: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, Optional[str]]]) -> None:
        lower = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if lower == "style":
            self.style_tags += 1
        if "style" in attr_map:
            self.inline_style_attrs.append(f"<{lower} style=...>")
        for key in attr_map:
            if key.startswith("on"):
                self.inline_event_attrs.append(f"<{lower} {key}=...>")
        if lower == "script":
            self._in_script = True
            self._current_script_has_src = "src" in attr_map and bool(attr_map["src"].strip())
            self._current_script_chunks = []
            if self._current_script_has_src:
                self.script_srcs.append(attr_map["src"].strip())
        if lower == "link" and "href" in attr_map:
            self.link_hrefs.append(attr_map["href"].strip())

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self._current_script_chunks.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "script" and self._in_script:
            body = "".join(self._current_script_chunks).strip()
            if not self._current_script_has_src or body:
                self.inline_scripts.append(body or "<script without src>")
            self._in_script = False
            self._current_script_has_src = False
            self._current_script_chunks = []


class _FakeManager:
    def __init__(
        self,
        context: Any,
        config: Any,
        lease: Any,
        *,
        running: bool = False,
        fail_status: Optional[str] = None,
        raise_status: bool = False,
        delay_s: float = 0.0,
        tracker: Optional[dict[str, Any]] = None,
    ) -> None:
        self.context = context
        self.cfg = config
        self.lease = lease
        self.running = running
        self.fail_status = fail_status
        self.raise_status = raise_status
        self.delay_s = delay_s
        self.tracker = tracker
        self.operation_lock_held = False
        self.adb_calls: list[list[str]] = []
        self.snapshots: dict[str, dict[str, Any]] = {}

    def _track_enter(self) -> None:
        if self.tracker is None:
            return
        with self.tracker["lock"]:
            self.tracker["active"] += 1
            if self.tracker["active"] > self.tracker["peak"]:
                self.tracker["peak"] = self.tracker["active"]

    def _track_exit(self) -> None:
        if self.tracker is None:
            return
        with self.tracker["lock"]:
            self.tracker["active"] -= 1

    def observe_runtime_envelope(self) -> dict[str, Any]:
        return {"state": "running" if self.running else "stopped"}

    def status(self) -> dict[str, Any]:
        self._track_enter()
        try:
            if self.delay_s > 0:
                time.sleep(self.delay_s)
            if self.raise_status:
                raise RuntimeError("unexpected boom")
            if self.fail_status:
                return {"ok": False, "error": self.fail_status}
            return {
                "ok": True,
                "instance": self.context.instance_name,
                "runtime": {"state": "running" if self.running else "stopped"},
            }
        finally:
            self._track_exit()

    def stop(self) -> dict[str, Any]:
        assert self.operation_lock_held is True
        self.running = False
        return {"ok": True, "stopped": True}

    def adb(self, args: list[str]) -> dict[str, Any]:
        self.adb_calls.append(list(args))
        return {"ok": True, "stdout": ""}

    def snapshot_create(self, name: str, description: str = "") -> dict[str, Any]:
        assert self.operation_lock_held is True
        if name in self.snapshots:
            return {"ok": False, "error": "snapshot_already_exists"}
        rec = {"name": name, "description": description, "createdAt": "2026-12-06T00:00:00Z"}
        self.snapshots[name] = rec
        return {"ok": True, "snapshot": rec}

    def snapshot_list(self) -> dict[str, Any]:
        return {"ok": True, "snapshots": list(self.snapshots.values())}

    def snapshot_restore(self, name: str) -> dict[str, Any]:
        assert self.operation_lock_held is True
        if name not in self.snapshots:
            return {"ok": False, "error": "snapshot_not_found"}
        return {"ok": True, "restored": name}

    def snapshot_delete(self, name: str) -> dict[str, Any]:
        assert self.operation_lock_held is True
        self.snapshots.pop(name, None)
        return {"ok": True, "deleted": name}


class _FakeDaemon:
    def __init__(self, *, fail_install: bool = False) -> None:
        self.fail_install = fail_install
        self.installed: list[str] = []
        self.requests: list[tuple[str, str, Any]] = []
        self.jobs: list[tuple[str, str, int]] = []

    def automation_job_start(self, name: str, script: str, timeout_ms: int) -> dict[str, Any]:
        self.jobs.append((name, script, timeout_ms))
        return {"ok": True, "jobId": "1" * 32, "name": name, "status": "running"}

    def app_install(self, path: str) -> dict[str, Any]:
        self.installed.append(path)
        if self.fail_install:
            return {"ok": False, "error": "apk_install_rejected"}
        return {"ok": True, "installedPath": path}

    def request(
        self,
        method: str,
        path: str,
        body: Any = None,
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        self.requests.append((method, path, body))
        return {"ok": True, "path": path, "name": (body or {}).get("name")}


class _FakeExecutor:
    def __init__(self, manager: _FakeManager, calls: list[str]) -> None:
        self.manager = manager
        self.calls = calls

    def run(self, *, skip_build: bool = False, dry_run: bool = False) -> dict[str, Any]:
        assert self.manager.operation_lock_held is True
        self.calls.append(self.manager.context.instance_name)
        self.manager.running = True
        return {
            "ok": True,
            "schema": "dev.xenoid.convergence/v1",
            "skipBuild": skip_build,
            "dryRun": dry_run,
        }


def _init_project_instances(
    tmp: Path, names: list[str]
) -> tuple[Path, Path]:
    project_root = tmp / "project"
    state_home = tmp / "state"
    (project_root / "src" / "xenoid").mkdir(parents=True, exist_ok=True)
    state_home.mkdir(parents=True, exist_ok=True)
    for name in names:
        initialize_instance(name, project_root=project_root, state_home=state_home)
    return project_root, state_home


def _assert_fleet_schema(report: Mapping[str, Any], action: str, total: int) -> None:
    assert report["schema"] == FLEET_SCHEMA, report
    assert report["action"] == action, report
    assert set(report.keys()) == {"ok", "schema", "action", "summary", "results"}, report
    summary = report["summary"]
    assert summary["total"] == total
    assert summary["succeeded"] + summary["failed"] == total
    assert report["ok"] is (summary["failed"] == 0)
    results = report["results"]
    assert isinstance(results, list) and len(results) == total
    for item in results:
        assert isinstance(item["instance"], str) and item["instance"]
        assert isinstance(item["instanceId"], str) and item["instanceId"]
        assert isinstance(item["ok"], bool)
        assert isinstance(item["durationMs"], int) and item["durationMs"] >= 0
        if item["ok"]:
            assert "result" in item and "error" not in item
        else:
            assert "error" in item and isinstance(item["error"], str) and item["error"]
            assert "result" not in item


def test_fleet_target_resolution() -> None:
    with tempfile.TemporaryDirectory() as td:
        project_root, state_home = _init_project_instances(
            Path(td), ["charlie", "alpha", "bravo"]
        )
        orch = FleetOrchestrator(project_root, state_home=state_home)

        explicit_csv = orch.resolve_targets(instances="bravo, alpha")
        assert [t.instance_name for t in explicit_csv] == ["bravo", "alpha"]

        explicit_list = orch.resolve_targets(instances=["charlie", "alpha"])
        assert [t.instance_name for t in explicit_list] == ["charlie", "alpha"]

        all_targets = orch.resolve_targets(all_instances=True)
        assert [t.instance_name for t in all_targets] == ["alpha", "bravo", "charlie"]

        invalid_cases: list[tuple[dict[str, Any], str]] = [
            ({"instances": None, "all_instances": False}, "no_targets_selected"),
            ({"instances": "", "all_instances": False}, "no_targets_selected"),
            ({"instances": "   ", "all_instances": False}, "no_targets_selected"),
            ({"instances": [], "all_instances": False}, "no_targets_selected"),
            ({"instances": "alpha,,bravo"}, "invalid_instance_name"),
            ({"instances": "INVALID_NAME"}, "invalid_instance_name"),
            ({"instances": "alpha,alpha"}, "duplicate_instance_target"),
            ({"instances": ["alpha", "bravo", "alpha"]}, "duplicate_instance_target"),
            ({"instances": "ghost"}, "unknown_instance"),
            ({"instances": "alpha", "all_instances": True}, "ambiguous_targets"),
        ]
        for kwargs, expected_code in invalid_cases:
            try:
                orch.resolve_targets(**kwargs)
                raise AssertionError(f"Expected FleetError({expected_code}) for {kwargs}")
            except FleetError as exc:
                assert exc.code == expected_code, (kwargs, exc.code, expected_code)

    with tempfile.TemporaryDirectory() as td:
        empty_proj = Path(td) / "empty"
        empty_state = Path(td) / "state"
        (empty_proj / "src" / "xenoid").mkdir(parents=True, exist_ok=True)
        empty_state.mkdir()
        empty_orch = FleetOrchestrator(empty_proj, state_home=empty_state)
        try:
            empty_orch.resolve_targets(all_instances=True)
            raise AssertionError("Expected no_instances_initialized")
        except FleetError as exc:
            assert exc.code == "no_instances_initialized"


def test_fleet_concurrency_cap() -> None:
    with tempfile.TemporaryDirectory() as td:
        names = [f"node-{i:02d}" for i in range(12)]
        project_root, state_home = _init_project_instances(Path(td), names)

        assert FleetOrchestrator(project_root, state_home=state_home, concurrency=64).concurrency == MAX_CONCURRENCY
        assert FleetOrchestrator(project_root, state_home=state_home, concurrency=0).concurrency == 1
        try:
            FleetOrchestrator(project_root, state_home=state_home, concurrency=True)  # type: ignore[arg-type]
            raise AssertionError("Expected invalid_concurrency for bool")
        except FleetError as exc:
            assert exc.code == "invalid_concurrency"

        tracker = {"lock": threading.Lock(), "active": 0, "peak": 0}
        orch = FleetOrchestrator(
            project_root,
            state_home=state_home,
            concurrency=32,
            manager_factory=lambda ctx, cfg, lease: _FakeManager(
                ctx, cfg, lease, delay_s=0.04, tracker=tracker
            ),
        )
        assert orch.concurrency == 8
        res = orch.status(all_instances=True)
        _assert_fleet_schema(res, "status", 12)
        assert res["ok"] is True
        assert 1 <= tracker["peak"] <= MAX_CONCURRENCY, tracker


def test_fleet_memory_pressure_guard() -> None:
    with tempfile.TemporaryDirectory() as td:
        project_root, state_home = _init_project_instances(
            Path(td), ["running-a", "stopped-b", "stopped-c"]
        )
        managers: dict[str, _FakeManager] = {}
        up_calls: list[str] = []

        def make_mgr(ctx: Any, cfg: Any, lease: Any) -> _FakeManager:
            if ctx.instance_name not in managers:
                managers[ctx.instance_name] = _FakeManager(
                    ctx, cfg, lease, running=(ctx.instance_name == "running-a")
                )
            return managers[ctx.instance_name]

        # Test < 1024 MiB using RuntimeManager.runtime_memory_status() shape
        orch_low = FleetOrchestrator(
            project_root,
            state_home=state_home,
            manager_factory=make_mgr,
            executor_factory=lambda mgr: _FakeExecutor(mgr, up_calls),
            memory_checker=lambda _mgr: {
                "ok": True,
                "engineHost": {"availableBytes": (MIN_ENGINE_AVAILABLE_MIB - 1) * 1024 * 1024},
            },
        )
        res = orch_low.up(instances=["running-a", "stopped-b", "stopped-c"])
        _assert_fleet_schema(res, "up", 3)
        assert res["ok"] is False
        assert res["summary"] == {"total": 3, "succeeded": 1, "failed": 2}
        by_name = {row["instance"]: row for row in res["results"]}
        assert by_name["running-a"]["ok"] is True
        assert by_name["stopped-b"]["ok"] is False
        assert by_name["stopped-b"]["error"] == "engine_memory_pressure"
        assert by_name["stopped-c"]["ok"] is False
        assert by_name["stopped-c"]["error"] == "engine_memory_pressure"
        # Executor ran only for already-running sibling, never for unstarted targets
        assert up_calls == ["running-a"]

        # Test raw /proc/meminfo format below threshold (< 1024 MiB)
        up_calls.clear()
        orch_meminfo = FleetOrchestrator(
            project_root,
            state_home=state_home,
            manager_factory=make_mgr,
            executor_factory=lambda mgr: _FakeExecutor(mgr, up_calls),
            memory_checker=lambda _mgr: "MemTotal: 8388608 kB\nMemAvailable: 524288 kB\n",
        )
        res_mem = orch_meminfo.up(instances=["stopped-b"])
        assert res_mem["results"][0]["error"] == "engine_memory_pressure"
        assert up_calls == []

        # Test exact threshold (1024 MiB) succeeds for unstarted target
        orch_ok = FleetOrchestrator(
            project_root,
            state_home=state_home,
            manager_factory=make_mgr,
            executor_factory=lambda mgr: _FakeExecutor(mgr, up_calls),
            memory_checker=lambda _mgr: {"availableMiB": MIN_ENGINE_AVAILABLE_MIB},
        )
        res_ok = orch_ok.up(instances=["stopped-b"])
        _assert_fleet_schema(res_ok, "up", 1)
        assert res_ok["ok"] is True
        assert up_calls == ["stopped-b"]


def test_fleet_partial_failure_and_actions() -> None:
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        project_root, state_home = _init_project_instances(tmp, ["one", "two", "three"])
        managers: dict[str, _FakeManager] = {}
        daemons: dict[str, _FakeDaemon] = {}
        up_calls: list[str] = []

        def make_mgr(ctx: Any, cfg: Any, lease: Any) -> _FakeManager:
            if ctx.instance_name not in managers:
                managers[ctx.instance_name] = _FakeManager(
                    ctx,
                    cfg,
                    lease,
                    running=(ctx.instance_name == "one"),
                    fail_status="daemon_busy" if ctx.instance_name == "two" else None,
                    raise_status=(ctx.instance_name == "three"),
                )
            return managers[ctx.instance_name]

        def make_daemon(ctx: Any, _lease: Any, _mgr: Any) -> _FakeDaemon:
            if ctx.instance_name not in daemons:
                daemons[ctx.instance_name] = _FakeDaemon(
                    fail_install=(ctx.instance_name == "two")
                )
            return daemons[ctx.instance_name]

        orch = FleetOrchestrator(
            project_root,
            state_home=state_home,
            manager_factory=make_mgr,
            daemon_factory=make_daemon,
            executor_factory=lambda mgr: _FakeExecutor(mgr, up_calls),
            memory_checker=lambda _mgr: {"availableMiB": 4096},
        )

        # Partial failure isolation on status
        st = orch.status(instances=["one", "two", "three"])
        _assert_fleet_schema(st, "status", 3)
        assert st["ok"] is False
        assert st["summary"] == {"total": 3, "succeeded": 1, "failed": 2}
        assert [r["instance"] for r in st["results"]] == ["one", "two", "three"]
        assert st["results"][0]["ok"] is True
        assert st["results"][1]["error"] == "daemon_busy"
        assert st["results"][2]["error"] == "fleet_status_failed"

        # Stop action
        stopped = orch.stop(instances=["one", "two"])
        _assert_fleet_schema(stopped, "stop", 2)
        assert stopped["ok"] is True

        # Install host APK with unique staging path and guaranteed cleanup even on failure
        apk = tmp / "sample.apk"
        apk.write_bytes(b"PK\x03\x04fake-apk-bytes")
        inst_res = orch.install(apk, instances=["one", "two"])
        _assert_fleet_schema(inst_res, "install", 2)
        assert inst_res["summary"] == {"total": 2, "succeeded": 1, "failed": 1}
        assert inst_res["results"][1]["error"] == "apk_install_rejected"
        # Ensure random staging path pushed AND cleaned up on both targets
        for name in ("one", "two"):
            calls = managers[name].adb_calls
            assert len(calls) == 2
            assert calls[0][0] == "push" and calls[0][2].startswith("/data/local/tmp/.apk-fleet-")
            assert calls[1] == ["shell", "rm", "-f", calls[0][2]]
        assert managers["one"].adb_calls[0][2] != managers["two"].adb_calls[0][2]

        # Location switch: stopped instance records pending state; running converges
        managers["one"].running = True
        managers["two"].running = False
        loc_res = orch.location("JP", instances=["one", "two"])
        _assert_fleet_schema(loc_res, "location", 2)
        assert loc_res["ok"] is True
        assert loc_res["results"][0]["result"]["pending"] is False
        assert loc_res["results"][1]["result"]["pending"] is True
        for name in ("one", "two"):
            loaded = LocationStateStore(managers[name].context.state_root).load()
            assert loaded is not None and loaded["desiredCountry"] == "JP"

        # Inline JS run and script_path run use bounded automation_job_start (never /automation/run)
        run_inline = orch.run(
            script="export default async function task(x) { return { ok: true }; }\n",
            instances=["one", "two"],
        )
        _assert_fleet_schema(run_inline, "run", 2)
        assert run_inline["ok"] is True
        assert daemons["one"].jobs and not daemons["one"].requests

        script_file = tmp / "job.js"
        script_file.write_text(
            "export default async function task(x) { return { ok: true }; }\n",
            encoding="utf-8",
        )
        run_path = orch.run(script_path=script_file, instances=["one"])
        _assert_fleet_schema(run_path, "run", 1)
        assert run_path["ok"] is True
        assert daemons["one"].jobs[-1][0] == "job.js"

        # Snapshots: create, duplicate failure isolation, list, restore
        snap_create = orch.snapshot(
            "create", name="clean-01", description="baseline", instances=["one", "two"]
        )
        _assert_fleet_schema(snap_create, "snapshot", 2)
        assert snap_create["ok"] is True

        snap_list = orch.snapshot("list", instances=["one"])
        _assert_fleet_schema(snap_list, "snapshot", 1)
        assert snap_list["results"][0]["result"]["snapshots"][0]["name"] == "clean-01"

        snap_restore = orch.snapshot("restore", name="clean-01", instances=["one", "three"])
        _assert_fleet_schema(snap_restore, "snapshot", 2)
        assert snap_restore["summary"] == {"total": 2, "succeeded": 1, "failed": 1}
        assert snap_restore["results"][1]["error"] == "snapshot_not_found"


def test_fleet_mutation_guard() -> None:
    from xenoid.config import InstanceError
    from xenoid.operation_lock import operation_lock_is_held

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        project_root, state_home = _init_project_instances(tmp, ["blocked", "healthy"])
        apk = tmp / "guarded.apk"
        apk.write_bytes(b"PK\x03\x04")
        actions: list[tuple[str, dict[str, Any]]] = [
            ("stop", {}),
            ("install", {"apk_path": apk}),
            ("location", {"country_code": "JP"}),
            ("run", {"script": "export default async function task() { return {ok:true}; }"}),
            ("up", {}),
            ("snapshot", {"operation": "create", "name": "snap-guard"}),
            ("snapshot", {"operation": "restore", "name": "snap-guard"}),
            ("snapshot", {"operation": "delete", "name": "snap-guard"}),
        ]

        for action, kwargs in actions:
            for error_type in (InstanceError, FleetError):
                managers: dict[str, _FakeManager] = {}
                effects: list[tuple[str, str]] = []
                guard_calls: list[tuple[str, str]] = []

                class GuardedManager(_FakeManager):
                    def stop(self) -> dict[str, Any]:
                        effects.append((self.context.instance_name, "stop"))
                        return super().stop()

                    def set_location(self, country: str, *, converge: bool) -> dict[str, Any]:
                        effects.append((self.context.instance_name, "location"))
                        return {"ok": True, "country": country}

                    def snapshot_create(self, name: str, description: str = "") -> dict[str, Any]:
                        effects.append((self.context.instance_name, "snapshot_create"))
                        return super().snapshot_create(name, description=description)

                    def snapshot_restore(self, name: str) -> dict[str, Any]:
                        effects.append((self.context.instance_name, "snapshot_restore"))
                        self.snapshots.setdefault(name, {"name": name})
                        return super().snapshot_restore(name)

                    def snapshot_delete(self, name: str) -> dict[str, Any]:
                        effects.append((self.context.instance_name, "snapshot_delete"))
                        return super().snapshot_delete(name)
                def make_manager(ctx: Any, cfg: Any, lease: Any) -> _FakeManager:
                    manager = GuardedManager(ctx, cfg, lease)
                    managers[ctx.instance_name] = manager
                    return manager

                def make_daemon(ctx: Any, _lease: Any, _manager: Any) -> _FakeDaemon:
                    effects.append((ctx.instance_name, "daemon"))
                    return _FakeDaemon()

                def make_executor(manager: _FakeManager) -> _FakeExecutor:
                    effects.append((manager.context.instance_name, "executor"))
                    return _FakeExecutor(manager, [])

                def guard(target: Any, manager: Any, guarded_action: str) -> None:
                    assert operation_lock_is_held(target.instance_id)
                    assert manager.operation_lock_held is True
                    assert manager.context.instance_id == target.instance_id
                    guard_calls.append((target.instance_name, guarded_action))
                    if target.instance_name == "blocked":
                        raise error_type("snapshot_transaction_pending")

                orch = FleetOrchestrator(
                    project_root,
                    state_home=state_home,
                    manager_factory=make_manager,
                    daemon_factory=make_daemon,
                    executor_factory=make_executor,
                    memory_checker=lambda _manager: {"availableMiB": 4096},
                    mutation_guard=guard,
                )
                report = orch.run_action(action, instances=["blocked", "healthy"], **kwargs)
                _assert_fleet_schema(report, action, 2)
                assert report["summary"] == {"total": 2, "succeeded": 1, "failed": 1}
                assert report["results"][0]["error"] == "snapshot_transaction_pending"
                assert report["results"][1]["ok"] is True
                assert sorted(guard_calls) == [("blocked", action), ("healthy", action)]
                assert all(name == "healthy" for name, _effect in effects), effects
                assert managers["blocked"].adb_calls == []
                assert managers["blocked"].operation_lock_held is False
                assert managers["healthy"].operation_lock_held is False

        # Read-only status and snapshot list must bypass the mutating guard.
        bypass_calls: list[str] = []
        bypass_managers: dict[str, _FakeManager] = {}

        def bypass_manager(ctx: Any, cfg: Any, lease: Any) -> _FakeManager:
            if ctx.instance_name not in bypass_managers:
                bypass_managers[ctx.instance_name] = _FakeManager(ctx, cfg, lease)
            return bypass_managers[ctx.instance_name]

        def reject_guard(_target: Any, _manager: Any, action: str) -> None:
            bypass_calls.append(action)
            raise FleetError("snapshot_transaction_pending")

        bypass = FleetOrchestrator(
            project_root,
            state_home=state_home,
            manager_factory=bypass_manager,
            mutation_guard=reject_guard,
        )
        assert bypass.status(instances=["blocked"])["ok"] is True
        assert bypass.snapshot("list", instances=["blocked"])["ok"] is True
        assert bypass_calls == []


def test_fleet_mutation_guard_serialization() -> None:
    from concurrent.futures import ThreadPoolExecutor
    from xenoid.operation_lock import operation_lock_is_held

    with tempfile.TemporaryDirectory() as td:
        project_root, state_home = _init_project_instances(Path(td), ["serial"])
        ready = threading.Barrier(2)
        counts = {"active": 0, "peak": 0, "entered": 0}
        counter_lock = threading.Lock()

        def manager_factory(ctx: Any, cfg: Any, lease: Any) -> _FakeManager:
            manager = _FakeManager(ctx, cfg, lease)
            ready.wait(timeout=2)
            return manager

        def guard(target: Any, manager: Any, action: str) -> None:
            assert action == "stop"
            assert operation_lock_is_held(target.instance_id)
            assert manager.operation_lock_held is True
            with counter_lock:
                counts["active"] += 1
                counts["entered"] += 1
                counts["peak"] = max(counts["peak"], counts["active"])
            try:
                time.sleep(0.04)
                raise FleetError("snapshot_transaction_pending")
            finally:
                with counter_lock:
                    counts["active"] -= 1

        orch = FleetOrchestrator(
            project_root,
            state_home=state_home,
            manager_factory=manager_factory,
            mutation_guard=guard,
        )
        with ThreadPoolExecutor(max_workers=2) as pool:
            pending = [pool.submit(orch.stop, instances=["serial"]) for _ in range(2)]
            results = [future.result(timeout=3) for future in pending]
        assert counts == {"active": 0, "peak": 1, "entered": 2}, counts
        for report in results:
            assert report["results"][0]["error"] == "snapshot_transaction_pending"


def test_fleet_pinned_target_reverification_under_lock() -> None:
    import shutil
    from unittest import mock
    import xenoid.fleet as fleet_mod
    from xenoid.config import (
        delete_instance_record,
        merge_config,
        resolve_instance as real_resolve_instance,
        save_config,
    )
    from xenoid.operation_lock import operation_lock_is_held

    # 1. Verify deletion before lock acquisition blocks every mutating route without
    #    resurrecting state_root, running mutation_guard, or executing side effects.
    mutating_cases: list[tuple[str, dict[str, Any]]] = [
        ("up", {}),
        ("stop", {}),
        ("install", {"apk_path": ""}),
        ("location", {"country_code": "JP"}),
        ("run", {"script": "export default async function task() { return {ok:true}; }"}),
        ("snapshot", {"operation": "create", "name": "snap-1"}),
        ("snapshot", {"operation": "restore", "name": "snap-1"}),
        ("snapshot", {"operation": "delete", "name": "snap-1"}),
    ]
    for action, base_kwargs in mutating_cases:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            project_root, state_home = _init_project_instances(tmp, ["stale", "healthy"])
            kwargs = dict(base_kwargs)
            if action == "install":
                apk = tmp / "sample.apk"
                apk.write_bytes(b"PK\x03\x04")
                kwargs["apk_path"] = apk
            stale_effects: list[str] = []
            deleted_state_root: list[Path] = []

            class TrackingManager(_FakeManager):
                def stop(self) -> dict[str, Any]:
                    if self.context.instance_name == "stale":
                        stale_effects.append("stop")
                    return super().stop()

                def snapshot_create(self, name: str, description: str = "") -> dict[str, Any]:
                    if self.context.instance_name == "stale":
                        stale_effects.append("snapshot_create")
                    return super().snapshot_create(name, description=description)

                def snapshot_restore(self, name: str) -> dict[str, Any]:
                    if self.context.instance_name == "stale":
                        stale_effects.append("snapshot_restore")
                    self.snapshots.setdefault(name, {"name": name})
                    return super().snapshot_restore(name)

                def snapshot_delete(self, name: str) -> dict[str, Any]:
                    if self.context.instance_name == "stale":
                        stale_effects.append("snapshot_delete")
                    return super().snapshot_delete(name)

            def make_manager(ctx: Any, cfg: Any, lease: Any) -> TrackingManager:
                mgr = TrackingManager(ctx, cfg, lease)
                if ctx.instance_name == "stale":
                    shutil.rmtree(ctx.state_root)
                    shutil.rmtree(ctx.config_path.parent)
                    delete_instance_record(ctx)
                    deleted_state_root.append(ctx.state_root)
                return mgr

            def make_daemon(ctx: Any, _lease: Any, _mgr: Any) -> _FakeDaemon:
                if ctx.instance_name == "stale":
                    stale_effects.append("daemon")
                return _FakeDaemon()

            def make_executor(mgr: TrackingManager) -> _FakeExecutor:
                if mgr.context.instance_name == "stale":
                    stale_effects.append("executor")
                return _FakeExecutor(mgr, [])

            def guard(target: Any, _mgr: Any, _act: str) -> None:
                if target.instance_name == "stale":
                    stale_effects.append("guard")

            orch = FleetOrchestrator(
                project_root,
                state_home=state_home,
                manager_factory=make_manager,
                daemon_factory=make_daemon,
                executor_factory=make_executor,
                memory_checker=lambda _m: {"availableMiB": 4096},
                mutation_guard=guard,
            )
            report = orch.run_action(action, instances=["stale", "healthy"], **kwargs)
            _assert_fleet_schema(report, action, 2)
            assert report["summary"] == {"total": 2, "succeeded": 1, "failed": 1}, (action, report)
            assert report["results"][0]["error"] == "instance_not_available", (action, report)
            assert report["results"][1]["ok"] is True, (action, report)
            assert stale_effects == [], (action, stale_effects)
            assert deleted_state_root and not deleted_state_root[0].exists(), (action, deleted_state_root)

    # 2. Delete + rebind to a NEW UUID/lease before lock acquisition (both string targets
    #    and caller-pinned FleetTarget instances) must be rejected without mutating new lease.
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        project_root, state_home = _init_project_instances(tmp, ["rebound", "healthy"])
        base_orch = FleetOrchestrator(project_root, state_home=state_home)
        pinned_targets = base_orch.resolve_targets(instances=["rebound", "healthy"])
        old_rebound = pinned_targets[0]
        shutil.rmtree(old_rebound.context.state_root)
        shutil.rmtree(old_rebound.context.config_path.parent)
        delete_instance_record(old_rebound.context)
        new_ctx, _new_cfg, _new_lease = initialize_instance(
            "rebound", project_root=project_root, state_home=state_home
        )
        assert new_ctx.instance_id != old_rebound.instance_id

        rebound_effects: list[str] = []
        orch_pinned = FleetOrchestrator(
            project_root,
            state_home=state_home,
            manager_factory=lambda ctx, cfg, lease: _FakeManager(ctx, cfg, lease),
            mutation_guard=lambda target, _m, _a: rebound_effects.append(target.instance_name),
        )
        res_pinned = orch_pinned.stop(instances=pinned_targets)
        _assert_fleet_schema(res_pinned, "stop", 2)
        assert res_pinned["results"][0]["error"] == "instance_not_available"
        assert res_pinned["results"][1]["ok"] is True
        assert rebound_effects == ["healthy"]

        # Also test rebinding mid-flight between resolve_targets and lock acquisition
        mid_effects: list[str] = []
        rebound_done = False

        def rebind_in_factory(ctx: Any, cfg: Any, lease: Any) -> _FakeManager:
            nonlocal rebound_done
            if ctx.instance_name == "rebound" and not rebound_done:
                rebound_done = True
                shutil.rmtree(ctx.state_root)
                shutil.rmtree(ctx.config_path.parent)
                delete_instance_record(ctx)
                initialize_instance("rebound", project_root=project_root, state_home=state_home)
            return _FakeManager(ctx, cfg, lease)

        orch_mid = FleetOrchestrator(
            project_root,
            state_home=state_home,
            manager_factory=rebind_in_factory,
            mutation_guard=lambda target, _m, _a: mid_effects.append(target.instance_name),
        )
        res_mid = orch_mid.stop(instances=["rebound", "healthy"])
        _assert_fleet_schema(res_mid, "stop", 2)
        assert res_mid["results"][0]["error"] == "instance_not_available"
        assert res_mid["results"][1]["ok"] is True
        assert mid_effects == ["healthy"]

    # 3. Config mutation and lease mutation before lock acquisition must fail closed, and
    #    re-resolution must happen under operation lock with migrate_legacy=False.
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        project_root, state_home = _init_project_instances(tmp, ["cfgdrift", "leasedrift", "ok"])
        drift_effects: list[str] = []
        seen_re_resolves: list[tuple[str, bool, bool]] = []

        def mutate_before_lock(ctx: Any, cfg: Any, lease: Any) -> _FakeManager:
            if ctx.instance_name == "cfgdrift":
                updated = merge_config(ctx, {"memory_mb": cfg.memory_mb + 512})
                save_config(ctx, updated)
            elif ctx.instance_name == "leasedrift":
                alloc_path = ctx.state_root / "allocation.json"
                reg_path = ctx.registry_root / "registry.json"
                alloc = json.loads(alloc_path.read_text(encoding="utf-8"))
                reg = json.loads(reg_path.read_text(encoding="utf-8"))
                alloc["state"] = "pending"
                reg["leases"][ctx.instance_id]["state"] = "pending"
                alloc_path.write_text(json.dumps(alloc), encoding="utf-8")
                reg_path.write_text(json.dumps(reg), encoding="utf-8")
            return _FakeManager(ctx, cfg, lease)

        def spy_resolve(name: str, **kwargs: Any) -> Any:
            res = real_resolve_instance(name, **kwargs)
            ctx = res[0]
            if operation_lock_is_held(ctx.instance_id):
                seen_re_resolves.append(
                    (name, bool(kwargs.get("migrate_legacy")), operation_lock_is_held(ctx.instance_id))
                )
            return res

        with mock.patch.object(fleet_mod, "resolve_instance", side_effect=spy_resolve):
            orch_drift = FleetOrchestrator(
                project_root,
                state_home=state_home,
                manager_factory=mutate_before_lock,
                mutation_guard=lambda target, _m, _a: drift_effects.append(target.instance_name),
            )
            res_drift = orch_drift.stop(instances=["cfgdrift", "leasedrift", "ok"])
        _assert_fleet_schema(res_drift, "stop", 3)
        assert res_drift["summary"] == {"total": 3, "succeeded": 1, "failed": 2}, res_drift
        assert res_drift["results"][0]["error"] == "instance_not_available"
        assert res_drift["results"][1]["error"] == "instance_not_available"
        assert res_drift["results"][2]["ok"] is True
        assert drift_effects == ["ok"]
        assert sorted(seen_re_resolves) == [
            ("cfgdrift", False, True),
            ("leasedrift", False, True),
            ("ok", False, True),
        ], seen_re_resolves


def test_python_39_compat() -> None:
    for path in (ROOT / "src" / "xenoid" / "fleet.py", Path(__file__).resolve()):
        src = path.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(path), feature_version=(3, 9))
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef):
                for dec in node.decorator_list:
                    if isinstance(dec, ast.Call):
                        for kw in dec.keywords:
                            assert kw.arg not in ("slots", "kw_only"), (path, kw.arg)


def test_web_assets_csp_and_syntax() -> None:
    for path in WEB_FILES:
        assert path.is_file(), f"Missing web asset: {path}"
        text = path.read_text(encoding="utf-8")
        assert text.strip(), f"Empty web asset: {path}"
        assert CJK_RE.search(text) is None, f"Non-English CJK character in {path}"
        assert EXTERNAL_URL_RE.search(text) is None, f"External URL found in {path}"

    # Strict HTML CSP checks
    html_text = (WEB_DIR / "index.html").read_text(encoding="utf-8")
    auditor = _StrictCspHtmlAuditor()
    auditor.feed(html_text)
    assert auditor.inline_scripts == [], f"Inline scripts forbidden: {auditor.inline_scripts}"
    assert auditor.style_tags == 0, "Inline <style> tags forbidden"
    assert auditor.inline_style_attrs == [], f"Inline style= forbidden: {auditor.inline_style_attrs}"
    assert auditor.inline_event_attrs == [], f"Inline event handlers forbidden: {auditor.inline_event_attrs}"
    assert auditor.script_srcs == ["/app.js"], auditor.script_srcs
    assert auditor.link_hrefs == ["/styles.css"], auditor.link_hrefs

    # CSS checks: no @import or remote url()
    css_text = (WEB_DIR / "styles.css").read_text(encoding="utf-8")
    assert "@import" not in css_text
    assert re.search(r"url\s*\(", css_text, re.IGNORECASE) is None

    # JS checks: valid syntax and forbidden constructs absent
    js_path = WEB_DIR / "app.js"
    js_text = js_path.read_text(encoding="utf-8")
    for forbidden in (
        "eval(",
        "new Function",
        "localStorage",
        "document.write",
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "style.cssText",
        'setAttribute("style"',
        "setAttribute('style'",
    ):
        assert forbidden not in js_text, f"Forbidden pattern in app.js: {forbidden}"
    assert "sessionStorage" in js_text
    assert '"xenoid.v1"' in js_text and '"xenoid.token."' in js_text

    check = subprocess.run(
        ["node", "--check", str(js_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert check.returncode == 0, f"node --check failed: {check.stderr}"


def test_web_protocol_runtime_with_node() -> None:
    """Exercise XNDS 20-byte header offsets, DISPLAY_INFO, SPS codec, UI hit test, and scopes in Node."""
    # Build canonical binary test vectors directly from Python struct matching Step 6 (>4sBBHQI)
    display_payload = struct.pack(">III", 1080, 2340, 1)
    display_frame = struct.pack(">4sBBHQI", b"XNDS", 5, 0, 0, 123456789, len(display_payload)) + display_payload

    sps_pps = bytes([
        0x00, 0x00, 0x00, 0x01, 0x67, 0x64, 0x00, 0x2A, 0xAC, 0xD9,
        0x00, 0x00, 0x00, 0x01, 0x68, 0xEE, 0x3C, 0x80,
    ])
    cfg_frame = struct.pack(">4sBBHQI", b"XNDS", 1, 0, 0, 1000, len(sps_pps)) + sps_pps

    idr_payload = bytes([0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x01])
    key_frame = struct.pack(">4sBBHQI", b"XNDS", 2, 1, 0, 2000, len(idr_payload)) + idr_payload

    opus_payload = bytes([0xFC, 0xFF, 0xFE, 0x11, 0x22])
    audio_frame = struct.pack(">4sBBHQI", b"XNDS", 4, 0, 0, 3000, len(opus_payload)) + opus_payload

    hb_frame = struct.pack(">4sBBHQI", b"XNDS", 6, 0, 0, 4000, 0)

    bad_magic = struct.pack(">4sBBHQI", b"NOPE", 6, 0, 0, 0, 0)
    oversized = struct.pack(">4sBBHQI", b"XNDS", 2, 0, 0, 0, (4 * 1024 * 1024) + 1)

    vectors = {
        "combined": list(display_frame + cfg_frame + key_frame + audio_frame + hb_frame),
        "spsPps": list(sps_pps),
        "idr": list(idr_payload),
        "badMagic": list(bad_magic),
        "oversized": list(oversized),
    }

    node_script = """
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

const appCode = fs.readFileSync(process.argv[1], "utf8");
const vectors = JSON.parse(process.argv[2]);
vm.runInThisContext(appCode, { filename: "app.js" });

const X = globalThis.XenoidConsole;
assert.strictEqual(X.XNDS_HEADER_SIZE, 20);
assert.strictEqual(X.XNDS_MAGIC, 0x584e4453);
assert.deepStrictEqual(X.XNDS_FRAME, {
  AVC_CONFIG: 1,
  AVC_KEYFRAME: 2,
  AVC_DELTA: 3,
  OPUS_AUDIO: 4,
  DISPLAY_INFO: 5,
  HEARTBEAT: 6,
});

// Fragmented reassembly across 7-byte chunks verifies exact 20-byte offsets (0..4,4,5,6..8,8..16,16..20)
const acc = new X.XndsFrameAccumulator();
const allBytes = new Uint8Array(vectors.combined);
const frames = [];
for (let i = 0; i < allBytes.length; i += 7) {
  frames.push(...acc.push(allBytes.slice(i, i + 7)));
}
assert.strictEqual(frames.length, 5);

// Frame 0: DISPLAY_INFO (>III)
assert.strictEqual(frames[0].frameType, 5);
assert.strictEqual(frames[0].flags, 0);
assert.strictEqual(frames[0].reserved, 0);
assert.strictEqual(frames[0].ptsUs, 123456789);
assert.strictEqual(frames[0].payloadLen, 12);
assert.deepStrictEqual(X.parseDisplayInfoPayload(frames[0].payload), {
  width: 1080,
  height: 2340,
  rotation: 1,
});

// Frame 1: AVC_CONFIG + SPS codec extraction
assert.strictEqual(frames[1].frameType, 1);
assert.strictEqual(frames[1].ptsUs, 1000);
assert.strictEqual(X.extractAvcCodecFromAnnexB(frames[1].payload), "avc1.64002a");

// Frame 2: AVC_KEYFRAME + config prepending idempotence
assert.strictEqual(frames[2].frameType, 2);
assert.strictEqual(frames[2].flags, 1);
assert.strictEqual(frames[2].ptsUs, 2000);
const merged = X.concatAnnexBConfigAndFrame(frames[1].payload, frames[2].payload);
assert.strictEqual(merged.length, vectors.spsPps.length + vectors.idr.length);
const mergedTwice = X.concatAnnexBConfigAndFrame(frames[1].payload, merged);
assert.strictEqual(mergedTwice.length, merged.length);

// Frame 3: OPUS_AUDIO
assert.strictEqual(frames[3].frameType, 4);
assert.strictEqual(frames[3].ptsUs, 3000);
assert.strictEqual(frames[3].payloadLen, 5);

// Frame 4: HEARTBEAT
assert.strictEqual(frames[4].frameType, 6);
assert.strictEqual(frames[4].ptsUs, 4000);
assert.strictEqual(frames[4].payloadLen, 0);

// Reject bad magic and > 4 MiB payloadLen
assert.throws(() => X.parseXndsHeader(new Uint8Array(vectors.badMagic)), /xnds_bad_magic/);
assert.throws(() => X.parseXndsHeader(new Uint8Array(vectors.oversized)), /xnds_payload_too_large/);

// Coordinate normalization & letterbox-aware physical display mapping
const norm = X.normalizePointerCoords(720, 1560, 1440, 3120);
assert.deepStrictEqual(norm, { xNorm: 0.5, yNorm: 0.5 });
assert.deepStrictEqual(X.denormalizePointerCoords(norm.xNorm, norm.yNorm, 1080, 2340), {
  x: 540,
  y: 1170,
});
// 9:19.5 display inside a wider 400x400 box is pillarboxed horizontally
const box = X.computeContainedRect(400, 400, 1440, 3120);
assert(Math.abs(box.height - 400) < 0.01);
assert(Math.abs(box.width - (400 * 1440 / 3120)) < 0.01);
assert(box.left > 100);
// Bottom-right corner clamps strictly to [0..width-1, 0..height-1] for uinput valid_point
const br = X.mapClientPointToDevice(500, 500, { left: 10, top: 20, width: 400, height: 400 }, 1440, 3120);
assert.strictEqual(br.x, 1439);
assert.strictEqual(br.y, 3119);
const mid = X.mapClientPointToDevice(210, 220, { left: 10, top: 20, width: 400, height: 400 }, 1440, 3120);
assert(Math.abs(mid.x - 720) <= 1 && Math.abs(mid.y - 1560) <= 1);

// UI Hierarchy hit-test & selector priority
const tree = {
  class: "android.widget.FrameLayout",
  bounds: [0, 0, 1440, 3120],
  children: [
    {
      class: "android.widget.Button",
      id: "com.example:id/login",
      text: "Sign In",
      bounds: [100, 400, 500, 520],
      children: [],
    },
  ],
};
const hit = X.hitTestUiNode(tree, 250, 460);
assert.strictEqual(hit.id, "com.example:id/login");
assert.deepStrictEqual(X.buildUiSelector(hit), { id: "com.example:id/login" });

// Automation script generation
const generated = X.generateAutomationScript([
  { type: "ui.tap", selector: { id: "com.example:id/login" } },
  { type: "text", text: "hello" },
  { type: "key", name: "KEY_ENTER" },
  { type: "sleep", ms: 500 },
]);
assert(generated.includes("export default async function task(xenoid, ui, device)"));
assert(generated.includes('await ui.tap({"id":"com.example:id/login"});'));
assert(generated.includes('await device.text("hello");'));

// Scope inference
assert.deepStrictEqual(
  X.inferScopesFromTools([{ name: "xenoid_status" }]),
  ["read"]
);
assert.deepStrictEqual(
  X.inferScopesFromTools([
    { name: "xenoid_status" },
    { name: "xenoid_up" },
    { name: "xenoid_frida", inputSchema: { properties: { op: { enum: ["status", "start", "stop", "load_script"] } } } },
    { name: "xenoid_root_exec" },
  ]),
  ["control", "inspect", "read", "root"]
);
assert.deepStrictEqual(
  X.inferScopesFromTools([{ name: "xenoid_status" }], { scopes: ["admin"] }),
  ["admin", "control", "read"]
);
console.log("NODE_PROTOCOL_TESTS_OK");
"""
    proc = subprocess.run(
        ["node", "-e", node_script, str(WEB_DIR / "app.js"), json.dumps(vectors)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Node protocol test failed:\n{proc.stdout}\n{proc.stderr}"
    assert "NODE_PROTOCOL_TESTS_OK" in proc.stdout


def test_sensitive_data_clean() -> None:
    import importlib.util

    audit_path = ROOT / "scripts" / "audit-sensitive-data.py"
    spec = importlib.util.spec_from_file_location("audit_sensitive_data", audit_path)
    assert spec is not None and spec.loader is not None
    audit_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(audit_mod)
    for path in OWNED_FILES:
        relative = path.resolve().relative_to(ROOT).as_posix()
        for label, pattern in audit_mod.FORBIDDEN_NAMES:
            assert pattern.search(relative) is None, f"Forbidden filename in {relative}: {label}"
        raw = path.read_bytes()
        findings = scan_sensitive_bytes(raw)
        assert findings == (), f"Sensitive data finding in {relative}: {findings}"
        text = raw.decode("utf-8")
        for line_no, line in enumerate(text.splitlines(), 1):
            assert audit_mod.CJK.search(line) is None, f"CJK characters found in {relative}:{line_no}"

def main() -> int:
    test_fleet_target_resolution()
    test_fleet_concurrency_cap()
    test_fleet_memory_pressure_guard()
    test_fleet_partial_failure_and_actions()
    test_fleet_mutation_guard()
    test_fleet_mutation_guard_serialization()
    test_fleet_pinned_target_reverification_under_lock()
    test_python_39_compat()
    test_web_assets_csp_and_syntax()
    test_web_protocol_runtime_with_node()
    test_sensitive_data_clean()
    print(
        json.dumps(
            {
                "ok": True,
                "tests": [
                    "fleet_target_resolution",
                    "fleet_concurrency_cap",
                    "fleet_memory_pressure_guard",
                    "fleet_partial_failure_and_actions",
                    "fleet_mutation_guard",
                    "fleet_mutation_guard_serialization",
                    "fleet_pinned_target_reverification_under_lock",
                    "python_39_compat",
                    "web_assets_csp_and_syntax",
                    "web_protocol_runtime_with_node",
                    "sensitive_data_clean",
                ],
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
