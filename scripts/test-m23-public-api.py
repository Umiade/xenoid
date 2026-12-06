#!/usr/bin/env python3
"""Runtime-free contracts for public screen, UI, snapshot, and fleet surfaces."""
from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import json
import os
import re
import stat
import sys
import tempfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from xenoid import cli, mcp_server, remote_service  # noqa: E402
from xenoid.backend import RuntimeManager  # noqa: E402
from xenoid.config import InstanceError, initialize_instance  # noqa: E402
from xenoid.daemon_client import DaemonClient  # noqa: E402
from xenoid.operation_lock import operation_lock_is_held  # noqa: E402
from xenoid.snapshots import SNAPSHOT_SCHEMA, SnapshotStore  # noqa: E402

PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+a6QAAAABJRU5ErkJggg=="
)


@contextlib.contextmanager
def project(*names: str):
    with tempfile.TemporaryDirectory(prefix="xenoid-m23-") as directory:
        root = Path(directory)
        (root / "src" / "xenoid").mkdir(parents=True)
        home = root / "operator"
        state_home = home / ".xenoid"
        with mock.patch.dict(os.environ, {"HOME": str(home), "XENOID_PROJECT": str(root),
                                          "XENOID_EXPECT_INSTANCE_ID": ""}):
            rows = {
                name: initialize_instance(name, project_root=root, state_home=state_home)
                for name in names
            }
            yield root, state_home, rows


def invoke(*arguments: str) -> tuple[int, dict]:
    stream = io.StringIO()
    with contextlib.redirect_stdout(stream):
        code = cli.main(list(arguments))
    return code, json.loads(stream.getvalue())


def decoded(result: dict) -> dict:
    return json.loads(result["content"][0]["text"])


def screenshot_atomic_and_private() -> None:
    with project("phone-a") as (root, _, _):
        output = root / "image.png"
        output.write_bytes(b"old bytes")
        victim = root / "unrelated.png"
        victim.write_bytes(b"untouched")
        link = root / "link.png"
        link.symlink_to(victim)
        with mock.patch.object(cli, "transport_client") as transport:
            transport.return_value.screenshot.return_value = PNG
            code, payload = invoke("--instance", "phone-a", "screenshot", "--out", str(output))
            assert code == 0 and payload == {
                "ok": True, "bytes": len(PNG), "format": "png", "sha256": hashlib.sha256(PNG).hexdigest(),
            }
            assert output.read_bytes() == PNG
            assert stat.S_IMODE(output.stat().st_mode) == 0o600
            code, payload = invoke("--instance", "phone-a", "screenshot", "--out", str(link))
            assert code == 1 and payload["error"] == "screenshot_target_invalid"
            assert link.is_symlink() and victim.read_bytes() == b"untouched"
            assert not list(root.glob(".*.tmp-*")), "an unpublished screenshot leaked"


def screenshot_mcp_uses_image_blocks() -> None:
    with project("phone-a") as (_, _, rows):
        context, config, lease = rows["phone-a"]
        manager = mock.Mock(spec=RuntimeManager)
        manager.forward_daemon_port.return_value = {"ok": True}
        client = mock.Mock(spec=DaemonClient)
        client.transport.return_value = {"transportReady": True}
        client.screenshot.return_value = PNG
        runtime = mcp_server.MCPRuntime(context, config, lease, manager, client)
        result = mcp_server.call_tool(runtime, "xenoid_screenshot", {})
        image, = result["content"]
        assert image["type"] == "image" and image["mimeType"] == "image/png"
        assert base64.b64decode(image["data"], validate=True) == PNG
        manager.reconcile_bootstrap.assert_not_called()
        client.screenshot.return_value = PNG + b"x" * (3 * 1024 * 1024)
        try:
            mcp_server.call_tool(runtime, "xenoid_screenshot", {})
        except InstanceError as exc:
            assert exc.code == "screenshot_too_large"
        else:
            raise AssertionError("MCP accepted a screenshot whose encoded size exceeds 4 MiB")


def guest_controls_use_read_only_transport_or_serialized_mutation() -> None:
    with project("phone-a") as (_, _, rows):
        context = rows["phone-a"][0]
        sent = {}

        def action(request):
            assert operation_lock_is_held(context.instance_id) is (request["op"] == "inputText")
            sent.update(request)
            if request["op"] == "waitFor":
                return {"ok": True, "node": None}
            return {"ok": True, "stdout": "secret echo", "command": "secret echo"}

        with mock.patch.object(cli, "transport_client") as read, mock.patch.object(cli, "bootstrap_client") as write:
            read.return_value.ui_action.side_effect = action
            write.return_value.ui_action.side_effect = action
            code, response = invoke("--instance", "phone-a", "ui", "wait", "--id", "app:id/save", "--timeout-ms", "0")
            assert code == 1 and response == {"ok": False, "error": "ui_node_not_found"}
            assert sent == {"op": "waitFor", "selector": {"id": "app:id/save"}, "timeoutMs": 0}
            write.assert_not_called()
            sent.clear()
            code, response = invoke("--instance", "phone-a", "ui", "text", "private text", "--text-contains", "Account")
            assert code == 0 and "private text" not in json.dumps(response) and "secret echo" not in json.dumps(response)
            assert sent == {"op": "inputText", "selector": {"textContains": "Account"}, "text": "private text"}


def automation_start_and_snapshot_requirements() -> None:
    with project("phone-a") as (root, _, rows):
        context, config, lease = rows["phone-a"]
        script = root / "actions.js"
        script.write_text("await device.home();\n", encoding="utf-8")
        identifier = "1" * 32
        with mock.patch.object(cli, "bootstrap_client") as control, mock.patch.object(cli, "transport_client") as read:
            control.return_value.automation_job_start.return_value = {"ok": True, "jobId": identifier, "status": "running"}
            read.return_value.automation_job_status.return_value = {"ok": True, "jobId": identifier, "status": "succeeded"}
            code, started = invoke("--instance", "phone-a", "automation", "job", "start", str(script), "--timeout-ms", "1500")
            assert code == 0 and re.fullmatch(r"[0-9a-f]{32}", started["jobId"])
            control.return_value.automation_job_start.assert_called_once_with("actions.js", script.read_text(), 1500)
            code, final = invoke("--instance", "phone-a", "automation", "job", "status", identifier)
            assert code == 0 and final["status"] == "succeeded"
            script.write_bytes(b"x" * (512 * 1024 + 1))
            code, rejected = invoke("--instance", "phone-a", "automation", "job", "start", str(script))
            assert code == 1 and rejected["error"] == "script_too_large"
            assert control.return_value.automation_job_start.call_count == 1
        runtime = mcp_server.MCPRuntime(context, config, lease, RuntimeManager(context, config, lease), mock.Mock())
        code, listed = invoke("--instance", "phone-a", "snapshot", "list")
        assert code == 0 and listed["schema"] == SNAPSHOT_SCHEMA and listed["snapshots"] == []
        assert decoded(mcp_server.call_tool(runtime, "xenoid_snapshot_list", {})) == listed
        code, rejected = invoke("--instance", "phone-a", "snapshot", "create", "../outside")
        assert code == 1 and rejected["error"] == "invalid_snapshot_name"
        code, rejected = invoke("--instance", "clone-a", "init", "--keep-device-identity")
        assert code == 1 and rejected["error"] == "invalid_snapshot_clone_request"
        assert not (root / ".xenoid" / "instances" / "clone-a" / "config.json").exists()


def clone_first_up_owns_the_existing_v3_transaction() -> None:
    with project("clone-a") as (_, _, rows):
        context, _, _ = rows["clone-a"]
        pinned = "2" * 32
        result = {"ok": True, "schema": "dev.xenoid.device-regenerate/v3", "transactionId": pinned, "phase": "committed"}

        def complete(_store, converge, regenerate):
            assert operation_lock_is_held(context.instance_id)
            assert converge()["ok"] is True
            return regenerate(pinned)

        def execute(args):
            assert operation_lock_is_held(context.instance_id)
            assert args.operation_id == pinned
            return result

        with mock.patch.object(RuntimeManager, "ensure_engine_started", return_value={"ok": True}), \
             mock.patch.object(SnapshotStore, "has_clone_identity_intent", return_value=True), \
             mock.patch.object(SnapshotStore, "complete_clone_identity", autospec=True, side_effect=complete), \
             mock.patch.object(cli, "_prepare_google_assets_for_up", return_value={"ok": True}), \
             mock.patch.object(cli, "_execute_convergence", return_value={"ok": True}), \
             mock.patch.object(RuntimeManager, "daemon_client") as daemon, \
             mock.patch.object(cli, "_execute_device_regeneration", side_effect=execute):
            daemon.return_value.google_identity_status.return_value = {"ok": True}
            assert invoke("--instance", "clone-a", "up") == (0, result)


def fleet_rejects_unbound_uuid_and_privileged_automation() -> None:
    with project("phone-a", "phone-b") as (root, state_home, rows):
        allowed = rows["phone-a"][0]
        options = {"project_root": root, "state_home": state_home,
                   "permits_instance": lambda ctx: ctx.instance_id == allowed.instance_id}
        with mock.patch.object(RuntimeManager, "status") as status:
            refused = decoded(mcp_server.call_fleet_tool("xenoid_fleet_status", {
                "instances": ["phone-a", "phone-b"],
            }, **options))
            assert refused == {"ok": False, "schema": "dev.xenoid.fleet/v1", "error": "instance_not_available"}
            status.assert_not_called()
        with mock.patch.object(mcp_server, "_fleet_daemon_client") as client:
            client.return_value.automation_job_start.return_value = {"ok": True, "jobId": "4" * 32}
            report = decoded(mcp_server.call_fleet_tool("xenoid_fleet_run", {
                "action": "run", "instances": ["phone-a"], "script": "await device.home();", "timeoutMs": 2000,
            }, **options))
            client.return_value.request.assert_not_called()
            assert report["schema"] == "dev.xenoid.fleet/v1" and report["summary"] == {"succeeded": 1, "failed": 0, "total": 1}
            assert report["results"][0]["instanceId"] == allowed.instance_id
            assert "jobId" in report["results"][0]["result"]
        with mock.patch.object(RuntimeManager, "snapshot_delete") as delete:
            refused = decoded(mcp_server.call_fleet_tool("xenoid_fleet_run", {
                "action": "snapshot", "instances": ["phone-a"], "operation": "delete", "snapshotName": "before",
            }, **options))
            assert refused["error"] == "invalid_snapshot_operation"
            delete.assert_not_called()
        with mock.patch.object(RuntimeManager, "status", side_effect=[
            {"ok": True, "running": True}, {"ok": False, "error": "unavailable: /private/path"},
        ]):
            code, mixed = invoke("fleet", "status", "--all", "--concurrency", "1")
        assert code == 1 and mixed["summary"]["failed"] == 1
        assert "/private/path" not in json.dumps(mixed)


def console_without_any_default_instance() -> None:
    with project() as (root, state_home, _):
        with mock.patch.object(cli.webbrowser, "open", return_value=True) as opened:
            code, result = invoke("view", "--web", "--port", "9876")
            assert code == 0 and result["url"] == "http://127.0.0.1:9876/"
            opened.assert_called_once_with(result["url"])
        captured: dict = {}

        class FakeServer:
            def __init__(self, address: tuple[str, int]) -> None:
                self.server_address = address
                self.closed = False

            def serve_forever(self, poll_interval: float = 0.5) -> None:
                captured["poll_interval"] = poll_interval
                raise KeyboardInterrupt

            def server_close(self) -> None:
                self.closed = True

        def fake_create_server(application, **kwargs):
            captured["application"] = application
            captured["kwargs"] = kwargs
            server = FakeServer((kwargs["bind"], kwargs["port"]))
            captured["server"] = server
            return server

        with mock.patch.object(remote_service, "create_server", side_effect=fake_create_server), \
             mock.patch.object(remote_service.webbrowser, "open", return_value=True) as opened:
            code, startup = invoke("console", "--bind", "127.0.0.1", "--port", "9876", "--open-browser")
        assert code == 0
        assert startup["ok"] is True
        assert startup["url"] == "http://127.0.0.1:9876/"
        assert startup["listen"] == "http://127.0.0.1:9876/mcp"
        assert startup["token"].startswith("xnd_")
        assert startup["token"] not in startup["url"]
        assert captured["kwargs"]["enable_web_ui"] is True
        assert "http://127.0.0.1:9876" in captured["kwargs"]["allowed_origins"]
        assert captured["application"].access.authenticate_token(startup["token"]) is not None
        assert not (state_home / "service" / "access.json").exists(), "ephemeral console token persisted to disk"
        assert captured["server"].closed is True
        opened.assert_called_once_with("http://127.0.0.1:9876/")


def input_and_ota_cli_and_mcp_contracts() -> None:
    with project("phone-a") as (root, _, rows):
        context, config, lease = rows["phone-a"]
        key_target = root / "real-key.pem"
        key_target.write_text("dummy", encoding="utf-8")
        key_link = root / "key-link.pem"
        key_link.symlink_to(key_target)

        with mock.patch.object(cli, "transport_client") as control:
            control.return_value.longpress.return_value = {"ok": True, "driverLayer": True, "fallback": False, "stdout": "raw"}
            control.return_value.pinch.return_value = {"ok": True, "driverLayer": True, "fallback": False}
            control.return_value.input_key.return_value = {"ok": True, "driverLayer": True, "fallback": False}
            control.return_value.input_text.return_value = {"ok": True, "driverLayer": True, "fallback": False, "text": "secret-pass"}

            code, out = invoke("--instance", "phone-a", "input", "longpress", "100", "200", "900")
            assert code == 0 and out == {"ok": True, "driverLayer": True, "fallback": False}
            control.return_value.longpress.assert_called_once_with(100, 200, 900)

            code, out = invoke("--instance", "phone-a", "input", "pinch", "500", "600", "100", "300", "450")
            assert code == 0 and out["ok"] is True
            control.return_value.pinch.assert_called_once_with(500, 600, 100, 300, 450)

            code, out = invoke("--instance", "phone-a", "input", "key", "home")
            assert code == 0 and out["ok"] is True
            control.return_value.input_key.assert_called_once_with(172)

            code, out = invoke("--instance", "phone-a", "input", "text", "secret-pass")
            assert code == 0 and "secret-pass" not in json.dumps(out)
            control.return_value.input_text.assert_called_once_with("secret-pass")

            code, out = invoke("--instance", "phone-a", "input", "longpress", "10", "20", "50")
            assert code == 1 and out["error"] == "invalid_request"

        with mock.patch.object(RuntimeManager, "make_ota_bundle", return_value={"ok": True, "version": cli.__version__}) as make_ota, \
             mock.patch.object(RuntimeManager, "apply_ota_bundle", return_value={"ok": True}) as apply_ota:
            code, out = invoke(
                "--instance", "phone-a", "ota", "make",
                "--channel", "beta", "--min-runtime-schema", "3",
                "--signing-key-file", str(key_link),
            )
            assert code == 0 and out["ok"] is True
            make_ota.assert_called_once_with(
                cli.__version__,
                channel="beta",
                min_runtime_schema=3,
                signing_key=str(key_link.absolute()),
            )
            code, out = invoke(
                "--instance", "phone-a", "ota", "install-bundle", "/tmp/bundle.tar.gz",
                "--pubkey", "AAAA", "--require-signature",
            )
            assert code == 0 and out["ok"] is True
            apply_ota.assert_called_once_with(
                "/tmp/bundle.tar.gz",
                pubkey_b64="AAAA",
                require_signature=True,
            )

        manager = mock.Mock(spec=RuntimeManager)
        manager.reconcile_bootstrap.return_value = {"transportReady": True, "controlReady": True}
        manager.forward_daemon_port.return_value = {"ok": True}
        client = mock.Mock(spec=DaemonClient)
        client.transport.return_value = {"transportReady": True}
        client.ui_hierarchy.return_value = {"ok": True, "schema": "dev.xenoid.ui-hierarchy/v1", "root": {}}
        client.input_key.return_value = {"ok": True, "driverLayer": True, "fallback": False}
        runtime = mcp_server.MCPRuntime(context, config, lease, manager, client)
        assert decoded(mcp_server.call_tool(runtime, "xenoid_ui_dump", {}))["schema"] == "dev.xenoid.ui-hierarchy/v1"
        assert decoded(mcp_server.call_tool(runtime, "xenoid_input_key", {"keyCode": 158})) == {
            "ok": True, "driverLayer": True, "fallback": False,
        }
        try:
            mcp_server.call_tool(runtime, "xenoid_input_pinch", {
                "cx": 100, "cy": 100, "startRadius": 50, "endRadius": 50,
            })
        except InstanceError as exc:
            assert exc.code == "invalid_request_schema"
        else:
            raise AssertionError("degenerate pinch radius accepted")

        with mock.patch.object(SnapshotStore, "prune_backups", return_value={"ok": True, "reclaimedAllocatedBytes": 4096}):
            code, pruned = invoke("--instance", "phone-a", "storage", "prune-backups")
            assert code == 0 and pruned["reclaimedAllocatedBytes"] == 4096


def main() -> int:
    checks = (
        screenshot_atomic_and_private, screenshot_mcp_uses_image_blocks,
        guest_controls_use_read_only_transport_or_serialized_mutation,
        automation_start_and_snapshot_requirements, clone_first_up_owns_the_existing_v3_transaction,
        fleet_rejects_unbound_uuid_and_privileged_automation, console_without_any_default_instance,
        input_and_ota_cli_and_mcp_contracts,
    )
    for check in checks:
        if len(sys.argv) == 1 or check.__name__ in sys.argv[1:]:
            check()
    print(json.dumps({"ok": True, "checks": [
        check.__name__ for check in checks if len(sys.argv) == 1 or check.__name__ in sys.argv[1:]
    ]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
