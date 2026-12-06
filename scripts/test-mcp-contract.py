#!/usr/bin/env python3
from __future__ import annotations

import contextlib
import io
import json
import subprocess
import sys
import time
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from xenoid import cli, mcp_server  # noqa: E402
from xenoid.backend import RuntimeManager  # noqa: E402
from xenoid.util import command_timeout, run, validate_release_version  # noqa: E402

MICROG_PLAY_RELEASE = (
    "microg-0.3.15.250932-phonesky-30.4.17-gsfproxy-0.1.0"
)


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def decoded(result: dict) -> dict:
    return json.loads(result["content"][0]["text"])


class FakeContext:
    project_root = ROOT
    instance_name = "phone-a"
    instance_id = "12345678"
    state_root = ROOT / ".xenoid" / "test-state"

    @staticmethod
    def public_dict() -> dict:
        return {
            "instanceName": "phone-a",
            "instanceId": "12345678",
            "resourceTag": "abcdef012345",
        }


class FakeManager:
    def __init__(self) -> None:
        self.context = FakeContext()
        self.calls: list[tuple] = []
        self.operation_lock_held = False

    def migrate_legacy_token_state(self) -> dict:
        self.calls.append(("legacy-token-migration",))
        return {"ok": True, "removed": 0}

    def ensure_engine_started(self) -> dict:
        self.calls.append(("engine-start",))
        return {"ok": True, "started": False}

    def deploy_netctl_helper(self, path: str, remote_path: str) -> dict:
        self.calls.append(("deploy", path, remote_path))
        return {"ok": True, "operation": "deploy"}

    def netctl_status(self, ifname: str) -> dict:
        self.calls.append(("status", ifname))
        return {"ok": True, "operation": "status"}

    def netctl_set_mac(self, mac: str, ifname: str) -> dict:
        self.calls.append(("set-mac", mac, ifname))
        return {"ok": True, "operation": "set-mac"}

    def runtime_image_input_record(self, base_image: str | None = None) -> dict:
        self.calls.append(("image-input", base_image))
        return {
            "schema": "dev.xenoid.runtime-image-input/v1",
            "inputSha256": "1" * 64,
            "bootInputSha256": "2" * 64,
            "derivedTag": "xenoid/redroid:xenoid-" + "1" * 32,
        }

    def ensure_runtime_image(self, base_image: str | None = None) -> dict:
        self.calls.append(("image-ensure", base_image))
        return {
            "ok": True,
            "schema": "dev.xenoid.runtime-image/v1",
            "inputSha256": "1" * 64,
            "bootInputSha256": "2" * 64,
            "derivedTag": "xenoid/redroid:xenoid-" + "1" * 32,
            "imageId": "sha256:" + "3" * 64,
            "reused": True,
        }


class FakeRuntime:
    def __init__(self) -> None:
        self.context = FakeContext()
        self.config = object()
        self.lease = object()
        self.manager = FakeManager()
        self.daemon = object()
        self.operation_lock_held = True

    @property
    def subprocess_env(self) -> dict[str, str]:
        return {
            "XENOID_PROJECT": str(ROOT),
            "XENOID_INSTANCE": self.context.instance_name,
        }


def keybox_is_trusted_local_cli_only() -> None:
    catalog = mcp_server.tools()
    serialized = json.dumps(catalog, sort_keys=True).lower()
    require("keybox" not in serialized, "keybox operation leaked into MCP catalog")
    runtime = SimpleNamespace(
        context=FakeContext(), config={}, manager=object(), daemon=object()
    )
    try:
        mcp_server.call_tool(runtime, "xenoid_keybox_status", {})
    except ValueError as exc:
        require(str(exc) == "unknown tool: xenoid_keybox_status", "unstable MCP denial")
    else:
        raise AssertionError("unregistered keybox MCP operation was callable")


def screenshot_replaces_blocking_viewer() -> None:
    catalog = {entry["name"] for entry in mcp_server.tools()}
    require("xenoid_screenshot" in catalog, "screenshot capture missing from MCP discovery")
    require("xenoid_view" not in catalog, "blocking viewer still advertised over MCP")
    with mock.patch.object(mcp_server, "_refresh_stdio_runtime") as resolve:
        try:
            mcp_server._call_stdio_tool(FakeRuntime(), "xenoid_view", {})
        except ValueError as exc:
            require(str(exc) == "unknown tool: xenoid_view", "removed viewer has an unexpected error")
        else:
            raise AssertionError("removed viewer was still callable")
    resolve.assert_not_called()


def google_services_enable_defaults_to_microg_release() -> None:
    catalog = {entry["name"]: entry for entry in mcp_server.tools()}
    enable = catalog["xenoid_google_services_enable"]
    require(
        enable["inputSchema"]
        == {
            "type": "object",
            "properties": {"release": {"type": "string"}},
        },
        "MCP Google enable schema drifted",
    )

    observed: list[str] = []

    def capture(arguments: Any) -> dict[str, Any]:
        observed.append(arguments.release)
        return {"ok": True, "release": arguments.release}

    runtime = FakeRuntime()
    with mock.patch.object(
        mcp_server,
        "_google_services_enable_result",
        side_effect=capture,
    ):
        defaulted = decoded(
            mcp_server.call_tool(
                runtime,
                "xenoid_google_services_enable",
                {},
            )
        )
        explicit = decoded(
            mcp_server.call_tool(
                runtime,
                "xenoid_google_services_enable",
                {"release": "operator-selected"},
            )
        )
    require(
        observed == [MICROG_PLAY_RELEASE, "operator-selected"],
        "MCP enable default or explicit release dispatch drifted",
    )
    require(
        defaulted.get("release") == MICROG_PLAY_RELEASE
        and explicit.get("release") == "operator-selected",
        "MCP enable result did not preserve the selected release",
    )


def proxy_unreadable_discard_is_explicit() -> None:
    catalog = {entry["name"]: entry for entry in mcp_server.tools()}
    clear_schema = catalog["xenoid_proxy_clear"]["inputSchema"]
    require(
        clear_schema.get("properties")
        == {"discardUnreadableState": {"type": "boolean"}},
        "proxy clear recovery boolean missing from MCP schema",
    )
    require(
        "required" not in clear_schema,
        "ordinary proxy clear must remain an explicit false default",
    )

    calls: list[bool] = []

    class Manager:
        @staticmethod
        def reconcile_bootstrap() -> dict:
            return {"ok": True, "transportReady": True, "controlReady": True}

    class Controller:
        def __init__(self, *_args: object) -> None:
            pass

        def clear(self, *, discard_unreadable_state: bool = False) -> dict:
            calls.append(discard_unreadable_state)
            return {"ok": True}

    runtime = mcp_server.MCPRuntime(
        FakeContext(),
        object(),
        object(),
        Manager(),
        object(),
    )
    with mock.patch.object(mcp_server, "ProxyController", Controller):
        require(
            decoded(mcp_server.call_tool(runtime, "xenoid_proxy_clear", {}))["ok"]
            is True,
            "ordinary MCP proxy clear failed",
        )
        require(
            decoded(
                mcp_server.call_tool(
                    runtime,
                    "xenoid_proxy_clear",
                    {"discardUnreadableState": True},
                )
            )["ok"]
            is True,
            "explicit MCP proxy recovery failed",
        )
    require(calls == [False, True], "MCP proxy clear recovery flag was not exact")


def netctl_dispatches_to_runtime_manager() -> None:
    runtime = FakeRuntime()
    result = decoded(mcp_server.call_tool(
        runtime,
        "xenoid_netctl_deploy",
        {"path": "/tmp/netctl", "remotePath": "/data/local/tmp/netctl-test"},
    ))
    require(result == {"ok": True, "operation": "deploy"}, "netctl deploy result")
    result = decoded(mcp_server.call_tool(runtime, "xenoid_netctl_status", {}))
    require(result == {"ok": True, "operation": "status"}, "netctl status result")
    result = decoded(mcp_server.call_tool(
        runtime,
        "xenoid_netctl_set_mac",
        {"mac": "02:00:00:00:00:01", "ifname": "rmnet_test0"},
    ))
    require(result == {"ok": True, "operation": "set-mac"}, "netctl set result")
    require(runtime.manager.calls == [
        ("deploy", "/tmp/netctl", "/data/local/tmp/netctl-test"),
        ("status", "rmnet_data0"),
        ("set-mac", "02:00:00:00:00:01", "rmnet_test0"),
    ], "netctl arguments were not propagated")


def up_tools_use_in_process_convergence() -> None:
    runtime = FakeRuntime()
    calls: list[tuple[str, Any]] = []
    result_payload = {
        "schema": "dev.xenoid.convergence/v1",
        "ok": True,
        "resumed": False,
        "dryRun": False,
        "plan": {"schema": "dev.xenoid.convergence-plan/v1", "planDigest": "1" * 64},
        "initialPlanDigest": "1" * 64,
        "resolvedPlanDigest": None,
        "followUpPlanDigest": None,
        "phases": [],
        "before": {},
        "after": {},
        "nextActions": [],
    }

    class FakeExecutor:
        def __init__(self, manager: object, **_kwargs: object) -> None:
            calls.append(("executor", manager))

        def run(self, **kwargs: object) -> dict[str, Any]:
            calls.append(("run", dict(kwargs)))
            return dict(result_payload)

    class FakePlan:
        def to_dict(self) -> dict[str, Any]:
            return {
                "schema": "dev.xenoid.convergence-plan/v1",
                "resolution": "complete",
                "planDigest": "2" * 64,
            }

    class FakePlanner:
        def __init__(self, manager: object, **_kwargs: object) -> None:
            calls.append(("planner", manager))

        def inspect(self, **kwargs: object) -> FakePlan:
            calls.append(("inspect", dict(kwargs)))
            return FakePlan()

    with mock.patch.object(mcp_server, "ConvergenceExecutor", FakeExecutor), \
         mock.patch.object(mcp_server, "ConvergencePlanner", FakePlanner):
        result = decoded(
            mcp_server.call_tool(runtime, "xenoid_up", {"skipBuild": True})
        )
        dry_plan = decoded(
            mcp_server.call_tool(runtime, "xenoid_up_plan", {})
        )

    require(result == result_payload, "xenoid_up changed the executor result")
    require(
        result.get("schema") == "dev.xenoid.convergence/v1",
        "normal xenoid_up result is not convergence/v1",
    )
    require(
        calls[0] == ("executor", runtime.manager)
        and calls[1][0] == "run"
        and calls[1][1].get("skip_build") is True,
        "xenoid_up did not call the shared executor directly",
    )
    require(
        calls[2] == ("planner", runtime.manager)
        and calls[3] == ("inspect", {"skip_build": False}),
        "xenoid_up_plan did not inspect through the shared planner",
    )
    require(
        dry_plan.get("schema") == "dev.xenoid.convergence-plan/v1"
        and dry_plan.get("planDigest") == "2" * 64,
        "xenoid_up_plan result is not the canonical plan",
    )

    regeneration = {
        "schema": "dev.xenoid.device-regenerate/v3",
        "transactionId": "3" * 32,
        "resumed": True,
        "phase": "committed",
        "runtimeOnly": True,
        "containerRecreated": False,
        "googleIdentity": {
            "ok": True,
            "provider": "microg",
            "rotated": True,
            "advertisingIdSha256": "4" * 64,
            "gsfAndroidIdSha256": "5" * 64,
        },
    }
    regeneration_payload = {
        **regeneration,
        "ok": True,
        "regeneration": dict(regeneration),
    }
    with mock.patch.object(mcp_server, "RegenerationJournal") as journal_type, \
         mock.patch.object(
             mcp_server,
             "_execute_device_regeneration",
             return_value=regeneration_payload,
         ) as resume, \
         mock.patch.object(
             mcp_server,
             "ConvergenceExecutor",
             side_effect=AssertionError("regeneration bypassed shared resume"),
         ):
        journal_type.return_value.load.return_value = {
            "schema": "dev.xenoid.device-regenerate/v3",
            "transactionId": "3" * 32,
        }
        regenerated = decoded(
            mcp_server.call_tool(runtime, "xenoid_up", {"skipBuild": True})
        )
    require(
        regenerated == regeneration_payload,
        "xenoid_up changed regeneration resume result",
    )
    require(
        regenerated.get("schema") == "dev.xenoid.device-regenerate/v3"
        and regenerated.get("runtimeOnly") is True
        and regenerated.get("containerRecreated") is False
        and regenerated.get("regeneration") == regeneration,
        "pending-regeneration xenoid_up result is not canonical device-regenerate/v3",
    )
    resume_args = resume.call_args.args[0]
    require(
        resume_args.context is runtime.context
        and resume_args.skip_build is True
        and resume_args._operation_lock_held is True,
        "xenoid_up did not pass the locked runtime into regeneration resume",
    )

    journal_state = {
        "schema": "dev.xenoid.device-regenerate/v3",
        "transactionId": "3" * 32,
        "phase": "radio_committed",
    }
    with mock.patch.object(mcp_server, "RegenerationJournal") as mcp_journal, \
         mock.patch.object(cli, "RegenerationJournal") as cli_journal, \
         mock.patch.object(
             mcp_server,
             "_execute_device_regeneration",
             side_effect=mcp_server.LocationError("location_state_invalid"),
         ):
        mcp_journal.return_value.load.return_value = journal_state
        cli_journal.return_value.load.return_value = journal_state
        failed_regeneration = decoded(
            mcp_server.call_tool(runtime, "xenoid_up", {"skipBuild": True})
        )
    require(
        failed_regeneration == {
            "schema": "dev.xenoid.device-regenerate/v3",
            "ok": False,
            "runtimeOnly": True,
            "containerRecreated": False,
            "error": "location_state_invalid",
            "resumed": True,
            "transactionId": "3" * 32,
            "phase": "radio_committed",
        },
        "xenoid_up degraded a regeneration failure outside the canonical v3 envelope",
    )

    invalid_journal = mcp_server.IdentityError(
        "device_regeneration_state_invalid",
        "invalid regeneration journal",
    )
    with mock.patch.object(mcp_server, "RegenerationJournal") as mcp_journal, \
         mock.patch.object(cli, "RegenerationJournal") as cli_journal:
        mcp_journal.return_value.load.side_effect = invalid_journal
        cli_journal.return_value.load.side_effect = invalid_journal
        malformed_regeneration = decoded(
            mcp_server.call_tool(runtime, "xenoid_up", {"skipBuild": True})
        )
    require(
        malformed_regeneration == {
            "schema": "dev.xenoid.device-regenerate/v3",
            "ok": False,
            "runtimeOnly": True,
            "containerRecreated": False,
            "error": "device_regeneration_state_invalid",
            "resumed": False,
            "phase": "preflight",
        },
        "xenoid_up degraded a corrupt journal outside the canonical v3 envelope",
    )


    failed_payload = {
        **result_payload,
        "ok": False,
        "error": "convergence_state_conflict",
        "nextActions": ["resume"],
    }

    class FailingExecutor(FakeExecutor):
        def run(self, **kwargs: object) -> dict[str, Any]:
            calls.append(("failed-run", dict(kwargs)))
            return dict(failed_payload)

    with mock.patch.object(mcp_server, "ConvergenceExecutor", FailingExecutor):
        failed = decoded(mcp_server.call_tool(runtime, "xenoid_up", {}))
    require(failed == failed_payload, "xenoid_up hid the convergence failure")
    require("private/operator" not in json.dumps(failed), "xenoid_up leaked private output")

    with mock.patch.object(mcp_server, "ConvergenceExecutor", FakeExecutor):
        before = len(calls)
        invalid_type = decoded(
            mcp_server.call_tool(runtime, "xenoid_up", {"skipBuild": "false"})
        )
        removed_alias = decoded(
            mcp_server.call_tool(runtime, "xenoid_up", {"reuseRuntime": True})
        )
    require(
        invalid_type.get("code") == "invalid_request_schema",
        "xenoid_up skipBuild type validation",
    )
    require(
        removed_alias.get("code") == "invalid_request_schema",
        "removed reuseRuntime accepted",
    )
    require(len(calls) == before, "invalid xenoid_up request reached the executor")


def generated_mcp_config_is_checkout_runnable() -> None:
    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        rc = cli.cmd_mcp_config(SimpleNamespace(context=FakeContext()))
    require(rc == 0, "mcp-config return code")
    server = json.loads(output.getvalue())["mcpServers"]["xenoid"]
    require(server["command"] == "xenoid-mcp", "path-independent wrapper not selected")
    require(server["args"] == [], "wrapper received module arguments")
    require(
        server["env"] == {"XENOID_INSTANCE": "phone-a"},
        "mcp-config instance binding",
    )
    require(str(ROOT) not in json.dumps(server), "mcp-config leaked checkout path")


def stdio_mutations_use_shared_instance_lock() -> None:
    runtime = mcp_server.MCPRuntime(
        FakeContext(),
        object(),
        object(),
        FakeManager(),
        object(),
    )
    locked: list[Path] = []

    @contextlib.contextmanager
    def fake_lock(path: Path):
        locked.append(path)
        yield

    with mock.patch.object(
        mcp_server,
        "_refresh_stdio_runtime",
        side_effect=[runtime, runtime],
    ), mock.patch.object(
        mcp_server,
        "instance_operation_lock",
        side_effect=fake_lock,
    ), mock.patch.object(
        mcp_server,
        "call_tool",
        return_value={"ok": True},
    ) as call_mock:
        result = mcp_server._call_stdio_tool(
            runtime,
            "xenoid_input_tap",
            {"x": 1, "y": 2},
        )
    require(result == {"ok": True}, "stdio mutation result")
    require(locked == [FakeContext.state_root], "stdio mutation lock missing")
    locked_runtime = call_mock.call_args.args[0]
    require(locked_runtime.operation_lock_held is True, "nested lock marker missing")
    require(
        ("legacy-token-migration",) in runtime.manager.calls,
        "stdio mutator did not migrate legacy token state under the lock",
    )
    with mock.patch.object(
        mcp_server,
        "_refresh_stdio_runtime",
        side_effect=[runtime, runtime],
    ), mock.patch.object(
        mcp_server,
        "instance_operation_lock",
        side_effect=fake_lock,
    ), mock.patch.object(
        mcp_server,
        "RegenerationJournal",
    ) as journal_type, mock.patch.object(
        mcp_server,
        "call_tool",
        return_value={"ok": True},
    ) as blocked_call:
        journal_type.return_value.load.return_value = {
            "phase": "storage_pending",
            "transactionId": "4" * 32,
        }
        blocked = decoded(
            mcp_server._call_stdio_tool(
                runtime,
                "xenoid_proxy_off",
                {},
            )
        )
    require(
        blocked.get("error") == "device_regeneration_pending",
        "stdio mutator bypassed regeneration guard",
    )
    blocked_call.assert_not_called()

    for direct_name, direct_arguments in (
        ("xenoid_up", {"skipBuild": True}),
        ("xenoid_google_services_enable", {}),
        ("xenoid_google_services_disable", {}),
        ("xenoid_location_set", {"countryCode": "US"}),
    ):
        locked.clear()
        with mock.patch.object(
            mcp_server,
            "_refresh_stdio_runtime",
            side_effect=[runtime, runtime],
        ), mock.patch.object(
            mcp_server,
            "instance_operation_lock",
            side_effect=fake_lock,
        ), mock.patch.object(
            mcp_server,
            "call_tool",
            return_value={"ok": True},
        ) as direct_call:
            mcp_server._call_stdio_tool(
                runtime,
                direct_name,
                direct_arguments,
            )
        require(
            locked == [FakeContext.state_root],
            f"stdio {direct_name} operation lock missing",
        )
        require(
            direct_call.call_args.args[0].operation_lock_held is True,
            f"stdio {direct_name} did not retain the shared operation lock",
        )

    with mock.patch.object(
        mcp_server,
        "_refresh_stdio_runtime",
        return_value=runtime,
    ), mock.patch.object(
        mcp_server,
        "instance_operation_lock",
    ) as lock_mock, mock.patch.object(
        mcp_server,
        "call_tool",
        return_value={"ok": True},
    ):
        mcp_server._call_stdio_tool(runtime, "xenoid_status", {})
    lock_mock.assert_not_called()



    rebound_context = SimpleNamespace(
        project_root=ROOT,
        instance_name="phone-a",
        instance_id="87654321",
        state_root=FakeContext.state_root,
    )
    rebound = replace(runtime, context=rebound_context)
    with mock.patch.object(
        mcp_server,
        "_refresh_stdio_runtime",
        side_effect=[runtime, rebound],
    ), mock.patch.object(
        mcp_server,
        "instance_operation_lock",
        side_effect=fake_lock,
    ), mock.patch.object(mcp_server, "call_tool") as call_mock:
        try:
            mcp_server._call_stdio_tool(runtime, "xenoid_stop", {})
        except Exception as exc:
            require(
                getattr(exc, "code", None) == "instance_identity_mismatch",
                "stdio UUID rebind error",
            )
        else:
            raise AssertionError("stdio mutation accepted rebound instance")
    call_mock.assert_not_called()


def remote_command_deadline_bounds_unset_subprocesses() -> None:
    started = time.monotonic()
    with command_timeout(0.05):
        bounded = run([sys.executable, "-c", "import time; time.sleep(5)"])
    require(bounded.returncode != 0, "request command deadline was not enforced")
    require(time.monotonic() - started < 1.0, "command deadline did not fail fast")

    manager = object.__new__(RuntimeManager)
    started = time.monotonic()
    try:
        with command_timeout(0.05):
            manager._proxy_process(
                [sys.executable, "-c", "import time; time.sleep(5)"],
                timeout=120,
            )
    except Exception as exc:
        require(
            getattr(exc, "code", None) == "engine_unavailable",
            "proxy process deadline error",
        )
    else:
        raise AssertionError("proxy process ignored request command deadline")
    require(time.monotonic() - started < 1.0, "proxy process deadline did not fail fast")


def versions_are_path_safe_before_side_effects() -> None:
    valid = ("dev", "0.1.0", "release_1-rc.2", "A" * 64)
    invalid = (
        "",
        ".",
        "..",
        "../outside",
        "a/../../../../outside",
        "a\\outside",
        " leading",
        "trailing ",
        "line\nbreak",
        "\u7248\u672c1",
        "A" * 65,
        None,
        1,
    )
    for value in valid:
        require(validate_release_version(value) == value, f"valid version rejected: {value!r}")
    for value in invalid:
        try:
            validate_release_version(value)
        except ValueError as exc:
            require(str(exc) == "release_version_invalid", "unstable version error")
        else:
            raise AssertionError(f"invalid version accepted: {value!r}")

    with mock.patch.object(cli, "run_bounded") as run_mock:
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            rc = cli.cmd_package_release(SimpleNamespace(version="a/../../outside"))
    require(rc == 2, "CLI invalid version return code")
    require(json.loads(output.getvalue())["code"] == "release_version_invalid", "CLI invalid version result")
    run_mock.assert_not_called()

    ota = RuntimeManager.make_ota_bundle(object(), "a/../../outside")
    require(ota.get("code") == "release_version_invalid", "OTA Python validation")

    runtime = FakeRuntime()
    with mock.patch.object(mcp_server, "run_bounded") as run_mock:
        result = decoded(mcp_server.call_tool(
            runtime,
            "xenoid_package_release",
            {"version": "a/../../outside"},
        ))
    require(result.get("code") == "release_version_invalid", "MCP release validation")
    run_mock.assert_not_called()

    package_proc = SimpleNamespace(
        ok=False,
        state="failed",
        error_code="process_failed",
        stdout_tail="",
        stderr_tail="",
        returncode=1,
    )
    with mock.patch.object(
        mcp_server,
        "run_bounded",
        return_value=package_proc,
    ) as run_mock:
        decoded(mcp_server.call_tool(runtime, "xenoid_package_release", {}))
    command = run_mock.call_args.args[0]
    require(
        command[-1] == mcp_server.__version__,
        "MCP release default drifted from package version",
    )

    for relative in ("scripts/package-release.sh", "scripts/make-ota-bundle.sh"):
        proc = subprocess.run(
            [str(ROOT / relative), "a/../../../../outside"],
            text=True,
            capture_output=True,
            cwd=ROOT,
        )
        require(proc.returncode == 64, f"{relative} invalid version return code")
        require(proc.stderr.strip() == "release_version_invalid", f"{relative} unstable error")


def runtime_image_tool_uses_content_addressed_builder() -> None:
    runtime = FakeRuntime()
    dry_run = decoded(
        mcp_server.call_tool(
            runtime,
            "xenoid_runtime_build_image",
            {"image": "example/base:observed", "dryRun": True},
        )
    )
    ensured = decoded(
        mcp_server.call_tool(
            runtime,
            "xenoid_runtime_build_image",
            {"image": "example/base:observed", "dryRun": False},
        )
    )
    require(dry_run["dryRun"] is True, "runtime image MCP dry-run schema")
    require(dry_run["schema"] == "dev.xenoid.runtime-image-input/v1", "runtime input schema")
    require(ensured["schema"] == "dev.xenoid.runtime-image/v1", "runtime ensure schema")
    require(runtime.manager.calls == [
        ("image-input", "example/base:observed"),
        ("image-ensure", "example/base:observed"),
    ], "runtime image MCP did not dispatch to shared builder APIs")


def m4_research_tools_enforce_schemas_locks_and_redaction() -> None:
    from xenoid import remote_service

    catalog = {entry["name"]: entry for entry in mcp_server.tools()}
    expected_read = {
        "xenoid_app_list",
        "xenoid_app_info",
        "xenoid_logcat",
        "xenoid_port_list",
        "xenoid_jdwp_list",
        "xenoid_network_status",
        "xenoid_capture_status",
        "xenoid_inspect_status",
    }
    expected_mutate = {
        "xenoid_app_stop",
        "xenoid_app_clear",
        "xenoid_app_grant",
        "xenoid_app_revoke",
        "xenoid_port_forward",
        "xenoid_port_reverse",
        "xenoid_port_remove",
        "xenoid_port_clear",
        "xenoid_port_reconcile",
        "xenoid_jdwp_set",
        "xenoid_jdwp_clear",
        "xenoid_jdwp_attach",
        "xenoid_jdwp_detach",
        "xenoid_network_profile",
        "xenoid_network_clear",
        "xenoid_capture_start",
        "xenoid_capture_stop",
        "xenoid_inspect_cleanup",
    }
    for name in sorted(expected_read | expected_mutate):
        require(name in catalog, f"missing M4 MCP tool: {name}")
    require(
        expected_read <= mcp_server._STDIO_READ_ONLY_TOOLS,
        "read-only M4 tools missing from _STDIO_READ_ONLY_TOOLS",
    )
    require(
        not (expected_mutate & mcp_server._STDIO_READ_ONLY_TOOLS),
        "mutating M4 tools must not be in _STDIO_READ_ONLY_TOOLS",
    )
    logcat_schema = catalog["xenoid_logcat"]["inputSchema"]["properties"]
    require(logcat_schema["lines"]["maximum"] == 2000, "xenoid_logcat lines cap must be 2000")
    require("follow" not in logcat_schema, "xenoid_logcat MCP must not expose follow")
    require(
        "outPath" not in catalog["xenoid_capture_stop"]["inputSchema"]["properties"],
        "xenoid_capture_stop MCP must not accept raw host outPath",
    )
    require("xenoid_inspect_ca_install" not in catalog, "host-path CA install must remain CLI-only")

    policies = remote_service._active_remote_tool_policies(catalog)
    for name, expected_scope in (
        ("xenoid_app_list", "read"),
        ("xenoid_app_info", "read"),
        ("xenoid_app_stop", "control"),
        ("xenoid_app_clear", "control"),
        ("xenoid_app_grant", "control"),
        ("xenoid_app_revoke", "control"),
        ("xenoid_logcat", "read"),
        ("xenoid_inspect_status", "inspect"),
        ("xenoid_inspect_cleanup", "inspect"),
        ("xenoid_capture_status", "inspect"),
        ("xenoid_capture_start", "inspect"),
        ("xenoid_capture_stop", "inspect"),
    ):
        require(name in policies, f"M4 tool {name} not activated in remote policies")
        require(policies[name].scope == expected_scope, f"unexpected remote scope for {name}")
        filtered = remote_service._filtered_schema(catalog[name], policies[name])
        require(filtered["additionalProperties"] is False, f"remote schema open for {name}")

    runtime = mcp_server.MCPRuntime(
        FakeContext(),
        object(),
        object(),
        FakeManager(),
        object(),
    )
    locked: list[Path] = []

    @contextlib.contextmanager
    def fake_lock(path: Path):
        locked.append(path)
        yield

    for read_name in ("xenoid_app_list", "xenoid_logcat", "xenoid_port_list", "xenoid_inspect_status"):
        locked.clear()
        with mock.patch.object(mcp_server, "_refresh_stdio_runtime", return_value=runtime), \
             mock.patch.object(mcp_server, "instance_operation_lock", side_effect=fake_lock), \
             mock.patch.object(mcp_server, "call_tool", return_value={"ok": True}):
            mcp_server._call_stdio_tool(runtime, read_name, {})
        require(not locked, f"read-only M4 tool {read_name} acquired mutation lock")

    for mutate_name, mutate_args in (
        ("xenoid_app_clear", {"package": "com.example.app"}),
        ("xenoid_port_forward", {"localPort": 9090, "remote": "tcp:9090"}),
        ("xenoid_network_profile", {"profile": "3g"}),
        ("xenoid_capture_start", {"filter": "tcp port 443"}),
        ("xenoid_inspect_cleanup", {}),
    ):
        locked.clear()
        with mock.patch.object(mcp_server, "_refresh_stdio_runtime", side_effect=[runtime, runtime]), \
             mock.patch.object(mcp_server, "instance_operation_lock", side_effect=fake_lock), \
             mock.patch.object(mcp_server, "call_tool", return_value={"ok": True}):
            mcp_server._call_stdio_tool(runtime, mutate_name, mutate_args)
        require(locked == [FakeContext.state_root], f"mutating M4 tool {mutate_name} missed lock")

    for bad_args in ({"lines": 2001}, {"lines": True}, {"follow": True}):
        try:
            mcp_server.call_tool(runtime, "xenoid_logcat", bad_args)
        except Exception as exc:
            require(getattr(exc, "code", None) == "invalid_request_schema", f"unexpected error for {bad_args}")
        else:
            raise AssertionError(f"xenoid_logcat accepted invalid args: {bad_args}")

def main() -> int:
    cases = (
        keybox_is_trusted_local_cli_only,
        screenshot_replaces_blocking_viewer,
        google_services_enable_defaults_to_microg_release,
        proxy_unreadable_discard_is_explicit,
        netctl_dispatches_to_runtime_manager,
        up_tools_use_in_process_convergence,
        generated_mcp_config_is_checkout_runnable,
        stdio_mutations_use_shared_instance_lock,
        remote_command_deadline_bounds_unset_subprocesses,
        versions_are_path_safe_before_side_effects,
        runtime_image_tool_uses_content_addressed_builder,
        m4_research_tools_enforce_schemas_locks_and_redaction,
    )
    completed = []
    for case in cases:
        case()
        completed.append(case.__name__)
    print(json.dumps({"ok": True, "checks": completed}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
