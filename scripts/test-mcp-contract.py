#!/usr/bin/env python3
"""Runtime-free contract tests for the unified 24+1 standard stdio MCP server."""
from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import time
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from xenoid import cli, mcp_server  # noqa: E402
from xenoid.config import InstanceError, initialize_instance  # noqa: E402
from xenoid.util import command_timeout, run, validate_release_version  # noqa: E402

MICROG_PLAY_RELEASE = "microg-0.3.15.250932-phonesky-30.4.17-gsfproxy-0.1.0"

EXPECTED_TOOLS = {
    "xenoid_instances",
    "xenoid_up",
    "xenoid_stop",
    "xenoid_status",
    "xenoid_doctor",
    "xenoid_screenshot",
    "xenoid_ui_dump",
    "xenoid_logcat",
    "xenoid_ui_action",
    "xenoid_input",
    "xenoid_automation_job",
    "xenoid_app_query",
    "xenoid_app_control",
    "xenoid_device",
    "xenoid_location",
    "xenoid_proxy",
    "xenoid_camera",
    "xenoid_snapshot",
    "xenoid_fleet",
    "xenoid_network_shaping",
    "xenoid_google_services",
    "xenoid_inspect",
    "xenoid_frida",
    "xenoid_capture",
    "xenoid_root_exec",
}


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def decoded(result: dict[str, Any]) -> dict[str, Any]:
    return json.loads(result["content"][0]["text"])


def tool_catalog_is_cohesive_25_tools_without_leaks() -> None:
    catalog = mcp_server.tools()
    names = {entry["name"] for entry in catalog}
    require(names == EXPECTED_TOOLS, f"unexpected tool catalog diff: extra={names - EXPECTED_TOOLS} missing={EXPECTED_TOOLS - names}")
    serialized = json.dumps(catalog, sort_keys=True).lower()
    require("keybox" not in serialized, "keybox operation leaked into MCP catalog")
    for forbidden in (
        "xenoid_view",
        "xenoid_ota_make",
        "xenoid_ota_check",
        "xenoid_build_all",
        "xenoid_package_release",
        "xenoid_install_runtime",
        "xenoid_netctl_deploy",
        "xenoid_hide_deploy",
        "xenoid_automation_run",
        "xenoid_automation_plan",
    ):
        require(forbidden not in names, f"retired/internal tool leaked into MCP: {forbidden}")
    # Token budget check: compact catalog must stay well under 20 KB serialized
    require(len(serialized) < 20_000, f"MCP catalog schema bloated: {len(serialized)} bytes")
    by_name = {entry["name"]: entry for entry in catalog}
    ui_props = by_name["xenoid_ui_action"]["inputSchema"]["properties"]
    require("direction" in ui_props and "durationMs" in ui_props, f"missing ui_action scroll/longPress fields: {ui_props}")
    require(by_name["xenoid_ui_action"]["inputSchema"]["required"] == ["op"], "xenoid_ui_action required must be ['op']")
    require(
        mcp_server._validated_ui_request({"op": "scroll", "direction": "down"}) == {"op": "scroll", "direction": "down"},
        "scroll without selector failed validation",
    )
    require(
        mcp_server._validated_ui_request({"op": "longPress", "selector": {"text": "OK"}, "durationMs": 900})
        == {"op": "longPress", "selector": {"text": "OK"}, "durationMs": 900},
        "longPress with durationMs failed validation",
    )


def keybox_and_retired_tools_rejected() -> None:
    with tempfile.TemporaryDirectory(prefix="xenoid-mcp-reject-") as td:
        root = Path(td)
        (root / "src" / "xenoid").mkdir(parents=True)
        home = root / "home"
        with mock.patch.dict(os.environ, {"HOME": str(home), "XENOID_PROJECT": str(root)}):
            ctx, cfg, lease = initialize_instance("phone-a", project_root=root, state_home=home / ".xenoid")
            rt = mcp_server.MCPRuntime(ctx, cfg, lease, mock.Mock(), mock.Mock())
            for bad in ("xenoid_keybox_status", "xenoid_view", "xenoid_ota_check"):
                try:
                    mcp_server.call_tool(rt, bad, {})
                except ValueError as exc:
                    require(str(exc) == f"unknown tool: {bad}", f"unstable denial for {bad}: {exc}")
                else:
                    raise AssertionError(f"retired/forbidden tool was callable: {bad}")


def stdio_initialize_succeeds_before_any_instance_exists() -> None:
    """Lazy resolution: MCP initialize, ping, tools/list, and instances(list) work on an uninitialized workspace."""
    with tempfile.TemporaryDirectory(prefix="xenoid-mcp-lazy-") as td:
        root = Path(td)
        (root / "src" / "xenoid").mkdir(parents=True)
        home = root / "home"
        home.mkdir()
        requests = "\n".join([
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}}),
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
            json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}),
            json.dumps({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "xenoid_instances", "arguments": {"op": "list"}}}),
        ]) + "\n"
        env = {**os.environ, "HOME": str(home), "XENOID_PROJECT": str(root), "PYTHONPATH": str(ROOT / "src")}
        proc = subprocess.run(
            [sys.executable, "-m", "xenoid.mcp_server"],
            input=requests,
            text=True,
            capture_output=True,
            env=env,
            timeout=15,
            check=False,
        )
        require(proc.returncode == 0, f"stdio MCP crashed on uninitialized project: rc={proc.returncode} err={proc.stderr}")
        replies = {json.loads(line)["id"]: json.loads(line) for line in proc.stdout.splitlines() if line.strip()}
        require(replies[1]["result"]["protocolVersion"] == "2025-06-18", f"bad init reply: {replies[1]}")
        require(replies[2]["result"] == {}, f"bad ping reply: {replies[2]}")
        require(len(replies[3]["result"]["tools"]) == len(EXPECTED_TOOLS), "tools/list count mismatch")
        listed = decoded(replies[4]["result"])
        require(listed == {"ok": True, "instances": []}, f"unexpected instances list: {listed}")


def generated_mcp_config_has_real_paths_and_portable_mode() -> None:
    with tempfile.TemporaryDirectory(prefix="xenoid-mcp-cfg-") as td:
        root = Path(td).resolve()
        (root / "src" / "xenoid").mkdir(parents=True)
        (root / "xenoid").write_text("#!/bin/sh\n", encoding="utf-8")
        home = root / "home"
        with mock.patch.dict(os.environ, {"HOME": str(home), "XENOID_PROJECT": str(root)}):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli.main(["mcp", "config"])
            require(rc == 0, "mcp config failed")
            cfg = json.loads(buf.getvalue())["mcpServers"]["xenoid"]
            require(cfg["command"] == str(root / "xenoid"), f"expected real executable path: {cfg}")
            require(cfg["args"] == ["mcp", "serve"], f"expected mcp serve args: {cfg}")
            require(cfg["env"]["XENOID_PROJECT"] == str(root), f"missing XENOID_PROJECT: {cfg}")

            buf_p = io.StringIO()
            with contextlib.redirect_stdout(buf_p):
                rc_p = cli.main(["mcp", "config", "--portable"])
            require(rc_p == 0, "mcp config --portable failed")
            cfg_p = json.loads(buf_p.getvalue())["mcpServers"]["xenoid"]
            require(cfg_p["command"] == "xenoid-mcp" and str(root) not in json.dumps(cfg_p), f"portable config leaked path: {cfg_p}")


def stdio_mutations_use_shared_instance_lock() -> None:
    with tempfile.TemporaryDirectory(prefix="xenoid-mcp-lock-") as td:
        root = Path(td)
        (root / "src" / "xenoid").mkdir(parents=True)
        home = root / "home"
        with mock.patch.dict(os.environ, {"HOME": str(home), "XENOID_PROJECT": str(root)}):
            ctx, cfg, lease = initialize_instance("phone-a", project_root=root, state_home=home / ".xenoid")
            seen_locks: list[bool] = []

            def fake_call(rt: mcp_server.MCPRuntime, name: str, args: dict[str, Any]) -> dict[str, Any]:
                seen_locks.append(rt.operation_lock_held)
                return mcp_server.text_result({"ok": True})

            with mock.patch.object(mcp_server, "call_tool", side_effect=fake_call):
                # Read-only tool does not acquire mutation lock
                mcp_server._call_stdio_tool(None, "xenoid_status", {"instance": "phone-a"}, project_root=root)
                # Mutating tool acquires instance lock
                with mock.patch("xenoid.snapshots.SnapshotStore.assert_runtime_mutation_allowed"):
                    mcp_server._call_stdio_tool(None, "xenoid_stop", {"instance": "phone-a"}, project_root=root)
            require(seen_locks == [False, True], f"unexpected lock states: {seen_locks}")


def proxy_clear_and_google_services_schemas() -> None:
    catalog = {entry["name"]: entry for entry in mcp_server.tools()}
    proxy_props = catalog["xenoid_proxy"]["inputSchema"]["properties"]
    require("discardUnreadableState" in proxy_props, "missing proxy clear recovery flag")
    require("source" not in proxy_props and "url" not in proxy_props, "proxy secret leaked into MCP schema")

    gs_props = catalog["xenoid_google_services"]["inputSchema"]["properties"]
    require(set(gs_props["op"]["enum"]) == {"status", "enable", "disable", "rollback_store"}, f"bad google ops: {gs_props}")


def remote_command_deadline_bounds_unset_subprocesses() -> None:
    started = time.monotonic()
    with command_timeout(0.35):
        proc = run([sys.executable, "-c", "import time; time.sleep(5)"])
    require(proc.returncode != 0, "command_timeout did not terminate subprocess")
    require(time.monotonic() - started < 1.5, "command_timeout did not fail fast")


def versions_are_path_safe() -> None:
    for good in ("dev", "0.9.4", "1.0.0-rc.1"):
        require(validate_release_version(good) == good, f"rejected valid version: {good}")
    for bad in ("../evil", "a/b", "", "0.1.0\n"):
        try:
            validate_release_version(bad)
        except ValueError:
            pass
        else:
            raise AssertionError(f"accepted unsafe version: {bad}")


def main() -> int:
    cases = (
        tool_catalog_is_cohesive_25_tools_without_leaks,
        keybox_and_retired_tools_rejected,
        stdio_initialize_succeeds_before_any_instance_exists,
        generated_mcp_config_has_real_paths_and_portable_mode,
        stdio_mutations_use_shared_instance_lock,
        proxy_clear_and_google_services_schemas,
        remote_command_deadline_bounds_unset_subprocesses,
        versions_are_path_safe,
    )
    for fn in cases:
        fn()
    print(json.dumps({"ok": True, "suite": "test-mcp-contract", "cases": [c.__name__ for c in cases]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
