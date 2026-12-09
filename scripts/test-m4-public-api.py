#!/usr/bin/env python3
"""Runtime-free contract tests for M4 public CLI and MCP APIs."""
from __future__ import annotations

import base64
import contextlib
import io
import json
import os
import socket
import stat
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import Any, Mapping, Optional
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from xenoid import cli, instrumentation, mcp_server, mock_daemon  # noqa: E402
from xenoid.backend import RuntimeManager  # noqa: E402
from xenoid.config import InstanceError, initialize_instance  # noqa: E402
from xenoid.daemon_client import DaemonClient, INSPECTION_STATUS_SCHEMA  # noqa: E402
from xenoid.operation_lock import instance_operation_lock, operation_lock_is_held  # noqa: E402
from xenoid.research import (  # noqa: E402
    APP_SCHEMA,
    CAPTURE_SCHEMA,
    FRIDA_PORT_MAX,
    FRIDA_PORT_MIN,
    FRIDA_SESSION_SCHEMA,
    INSPECTION_CLEANUP_SCHEMA,
    JDWP_SCHEMA,
    LOGCAT_SCHEMA,
    NETWORK_SHAPING_SCHEMA,
    PORT_FORWARD_SCHEMA,
    PROTECTED_CONTROL_PACKAGE,
    SYSTEM_CA_SCHEMA,
    InspectedApk,
    ResearchController,
)
from xenoid.snapshots import SnapshotStore  # noqa: E402

PNG = bytes.fromhex(
    "89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c489"
    "0000000d4944415408d763f8cfc0f01f00050001ff89993d1d0000000049454e44ae426082"
)
PCAP_SAMPLE = b"\xd4\xc3\xb2\xa1" + b"\x02\x00\x04\x00" + b"\x00" * 16 + b"\x11\x22\x33\x44"
RUNNER = "com.example.app.test/androidx.test.runner.AndroidJUnitRunner"


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


@contextlib.contextmanager
def project(*names: str):
    with tempfile.TemporaryDirectory(prefix="xenoid-m4-") as directory:
        root = Path(directory)
        (root / "src" / "xenoid").mkdir(parents=True)
        home = root / "operator"
        state_home = home / ".xenoid"
        with mock.patch.dict(
            os.environ,
            {
                "HOME": str(home),
                "XENOID_PROJECT": str(root),
                "XENOID_EXPECT_INSTANCE_ID": "",
            },
        ):
            rows = {
                name: initialize_instance(name, project_root=root, state_home=state_home)
                for name in names
            }
            yield root, state_home, rows


def invoke(*arguments: str) -> tuple[int, dict[str, Any]]:
    stream = io.StringIO()
    with contextlib.redirect_stdout(stream):
        code = cli.main(list(arguments))
    return code, json.loads(stream.getvalue())


def invoke_raw(*arguments: str) -> tuple[int, str]:
    stream = io.StringIO()
    with contextlib.redirect_stdout(stream):
        code = cli.main(list(arguments))
    return code, stream.getvalue()


def decoded(result: dict[str, Any]) -> dict[str, Any]:
    return json.loads(result["content"][0]["text"])


def make_apk(path: Path, marker: bytes = b"dex") -> Path:
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("AndroidManifest.xml", marker)
    return path

def make_public_ca_pem(path: Path) -> Path:
    def tlv(tag: int, body: bytes) -> bytes:
        length = bytes([len(body)]) if len(body) < 0x80 else bytes([0x80 | ((len(body).bit_length() + 7) // 8)]) + len(body).to_bytes((len(body).bit_length() + 7) // 8, "big")
        return bytes([tag]) + length + body
    def seq(*parts: bytes) -> bytes:
        return tlv(0x30, b"".join(parts))
    subject = seq(tlv(0x31, seq(tlv(0x06, b"\x55\x04\x03"), tlv(0x0C, b"Xenoid M4 Test CA"))))
    alg = seq(tlv(0x06, b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b"), tlv(0x05, b""))
    validity = seq(tlv(0x17, b"260101000000Z"), tlv(0x17, b"360101000000Z"))
    spki = seq(alg, tlv(0x03, b"\x00" + b"\x01\x02\x03\x04" * 8))
    tbs = seq(tlv(0xA0, tlv(0x02, b"\x02")), tlv(0x02, b"\x2a"), alg, subject, validity, subject, spki)
    der = seq(tbs, alg, tlv(0x03, b"\x00" + b"\xaa\xbb\xcc\xdd" * 8))
    b64 = base64.b64encode(der).decode("ascii")
    body = "\n".join(b64[i : i + 64] for i in range(0, len(b64), 64))
    path.write_text("-----" + "BEGIN CERTIFICATE-----\n" + body + "\n-----" + "END CERTIFICATE-----\n", encoding="utf-8")
    return path


class FakeDaemon:
    def __init__(self) -> None:
        self.calls: list[tuple[str, Any]] = []
        self.root_outputs: dict[str, dict[str, Any]] = {}
        self.frida_running = False
        self.ca_overlay = False
        self.artifacts_present = False
        self.restart_required = False
        self.screenshot_bytes = PNG

    def transport(self, timeout: Optional[float] = None) -> dict[str, Any]:
        return {"transportReady": True}

    def app_install(self, path: str, timeout: Optional[float] = None) -> dict[str, Any]:
        self.calls.append(("app_install", path))
        return {"ok": True, "stdout": "Success"}

    def app_uninstall(self, package: str) -> dict[str, Any]:
        self.calls.append(("app_uninstall", package))
        return {"ok": True, "stdout": "Success"}

    def app_launch(self, component: str) -> dict[str, Any]:
        self.calls.append(("app_launch", component))
        return {"ok": True, "stdout": "Starting: Intent"}

    def screenshot(self, max_size: int = 1080, fmt: str = "png", quality: int = 85) -> bytes:
        self.calls.append(("screenshot", (max_size, fmt, quality)))
        return self.screenshot_bytes

    def frida_start(self, port: int = 27042) -> dict[str, Any]:
        self.calls.append(("frida_start", port))
        self.frida_running = True
        self.artifacts_present = True
        self.restart_required = True
        return {"ok": True, "port": port, "pid": 4321}

    def frida_stop(self) -> dict[str, Any]:
        self.calls.append(("frida_stop", None))
        self.frida_running = False
        self.artifacts_present = False
        self.ca_overlay = False
        return {"ok": True, "stopped": True}

    def frida_status(self) -> dict[str, Any]:
        self.calls.append(("frida_status", None))
        if self.frida_running:
            return {"ok": True, "rootdReachable": True, "exit": 0, "stdout": "4321\n"}
        return {"ok": False, "rootdReachable": True, "exit": 1, "stdout": ""}

    def inspection_status(self, timeout: Optional[float] = None) -> dict[str, Any]:
        clean = not (
            self.frida_running or self.artifacts_present or self.ca_overlay or self.restart_required
        )
        return {
            "ok": True,
            "schema": INSPECTION_STATUS_SCHEMA,
            "inspectionClean": clean,
            "processesActive": self.frida_running,
            "artifactsPresent": self.artifacts_present,
            "caOverlayPresent": self.ca_overlay,
            "restartRequired": self.restart_required,
        }

    def root_exec(self, command: str, timeout: Optional[float] = None) -> dict[str, Any]:
        self.calls.append(("root_exec", command))
        for prefix, reply in self.root_outputs.items():
            if prefix in command:
                return dict(reply)
        if command.startswith("pm install-write -S "):
            return {"ok": True, "stdout": f"Success: streamed {command.split()[3]} bytes\n"}
        if command.startswith("pm list packages -U"):
            return {
                "ok": True,
                "stdout": (
                    "package:com.example.app uid:10123\n"
                    f"package:{PROTECTED_CONTROL_PACKAGE} uid:10099\n"
                    "---DISABLED---\n"
                    "---VERSIONS---\n"
                    "com.example.app|42|1.2.3\n"
                ),
            }
        if "dumpsys package " in command:
            return {
                "ok": True,
                "stdout": (
                    "package:/data/app/~~abc/com.example.app/base.apk\n"
                    "---DUMPSYS---\n"
                    "Package [com.example.app] (1234):\n"
                    "  userId=10123\n"
                    "  versionCode=42 minSdk=26 targetSdk=33\n"
                    "  versionName=1.2.3\n"
                    "  codePath=/data/app/~~abc/com.example.app\n"
                    "  dataDir=/data/user/0/com.example.app\n"
                ),
            }
        if command.startswith("pm clear "):
            return {"ok": True, "stdout": "Success\n"}
        if command.startswith("am force-stop "):
            return {"ok": True, "stdout": ""}
        if command.startswith("pidof "):
            return {"ok": True, "stdout": ""}
        if command.startswith("pm grant ") or command.startswith("pm revoke "):
            return {"ok": True, "stdout": ""}
        if command.startswith("cmd package resolve-activity "):
            return {"ok": True, "stdout": "priority=0\ncom.example.app/.MainActivity\n"}
        if command.startswith("ps -A -o PID,UID,NAME"):
            return {
                "ok": True,
                "stdout": (
                    "PID UID NAME\n"
                    "2222 10123 com.example.app\n"
                    f"3333 10099 {PROTECTED_CONTROL_PACKAGE}\n"
                ),
            }
        if command.startswith("am set-debug-app") or command.startswith("am clear-debug-app"):
            return {"ok": True, "stdout": ""}
        if "stat -c %s" in command or "chmod 0644" in command or "rm -f" in command:
            return {"ok": True, "stdout": ""}
        return {"ok": True, "stdout": ""}


class FakeRuntime:
    def __init__(self, context: Any, config: Any, lease: Any, daemon: FakeDaemon) -> None:
        self.context = context
        self.cfg = config
        self.lease = lease
        self._daemon = daemon
        self.operation_lock_held = False
        self.adb_calls: list[list[str]] = []
        self.restarted = 0

    @property
    def adb_target(self) -> str:
        return f"127.0.0.1:{self.lease.host_adb_port}"

    def ensure_instance_lease(self) -> Any:
        return self.lease

    def instance_operation_lock(self, timeout_seconds: Optional[float] = None):
        return instance_operation_lock(self.context.state_root, timeout_seconds=timeout_seconds)

    def daemon_client(self, timeout: float = 10.0) -> FakeDaemon:
        return self._daemon

    def forward_daemon_port(self, timeout: float = 5.0) -> dict[str, Any]:
        return {"ok": True}

    def reconcile_bootstrap(self) -> dict[str, Any]:
        return {"transportReady": True, "controlReady": True}

    def migrate_legacy_token_state(self) -> dict[str, Any]:
        return {"ok": True}

    def adb(self, args: list[str], timeout: Optional[float] = None, output_limit: Optional[int] = None) -> dict[str, Any]:
        self.adb_calls.append(list(args))
        if args == ["forward", "--list"]:
            return {"ok": True, "stdout": f"{self.adb_target} tcp:9090 tcp:9090\n"}
        if args == ["reverse", "--list"]:
            return {"ok": True, "stdout": "(reverse) tcp:8081 tcp:8080\n"}
        if args == ["jdwp"]:
            return {"ok": True, "stdout": "2222\n3333\n"}
        if args and args[0] == "logcat":
            return {
                "ok": True,
                "stdout": (
                    "12-06 10:00:00.001  2222  2222 I MyTag   : hello X-Xenoid-Token: "
                    + "a" * 32
                    + f" from {self.context.state_root}/secret.txt\n"
                ),
            }
        return {"ok": True, "stdout": ""}

    def docker_exec(self, args: list[str], timeout: float = 15) -> dict[str, Any]:
        return {"ok": True, "stdout": ""}

    def docker_endpoint_host(self) -> str:
        return "127.0.0.1"

    def should_use_colima(self) -> bool:
        return False

    def observe_runtime_envelope(self) -> dict[str, Any]:
        return {
            "state": "running",
            "containerId": "a" * 64,
            "ownershipValid": True,
            "integrationIdentityValid": True,
            "storageValid": True,
        }

    def quiesce_owned_container(self, expected_container_id: Optional[str] = None) -> dict[str, Any]:
        return {"ok": True, "containerId": "a" * 64}

    def start_owned_container(
        self, expected_container_id: Optional[str] = None, wait: bool = True
    ) -> dict[str, Any]:
        self.restarted += 1
        self._daemon.restart_required = False
        self._daemon.frida_running = False
        self._daemon.artifacts_present = False
        self._daemon.ca_overlay = False
        return {"ok": True}

    def reconcile_control_plane(self, expected_container_id: Optional[str] = None) -> dict[str, Any]:
        return {"ok": True}


def parser_paths_cover_all_m4_commands() -> None:
    parser = cli.build_parser()
    samples = (
        ["app", "list"],
        ["app", "list", "--third-party"],
        ["app", "list", "--system"],
        ["app", "info", "com.example.app"],
        ["app", "clear", "com.example.app"],
        ["app", "stop", "com.example.app"],
        ["app", "grant", "com.example.app", "android.permission.CAMERA"],
        ["app", "revoke", "com.example.app", "android.permission.CAMERA"],
        ["app", "install", "/tmp/a.apk", "--no-replace", "--grant-permissions"],
        ["app", "uninstall", "com.example.app", "--keep-data"],
        ["app", "launch", "com.example.app/.MainActivity", "--wait", "--debug"],
        ["app", "start", "com.example.app"],
        ["logcat", "--package", "com.example.app", "--tag", "MyTag", "--level", "W", "--lines", "50", "--follow", "--json"],
        ["port", "forward", "9090", "tcp:8080", "--rebind"],
        ["port", "reverse", "8081", "8080", "--rebind"],
        ["port", "remove", "forward", "9090"],
        ["port", "list"],
        ["port", "clear", "--forwards-only"],
        ["port", "clear", "--reverse-only"],
        ["port", "reconcile"],
        ["jdwp", "list"],
        ["jdwp", "set", "com.example.app", "--no-wait", "--persistent"],
        ["jdwp", "set-debug-app", "com.example.app"],
        ["jdwp", "clear"],
        ["jdwp", "clear-debug-app"],
        ["jdwp", "attach", "com.example.app", "--local-port", "8700", "--wait"],
        ["jdwp", "detach", "--local-port", "8700", "--keep-debug-app"],
        ["network", "profile", "lte-poor"],
        ["network", "profile", "custom", "--delay-ms", "120", "--jitter-ms", "15", "--loss-pct", "1.5", "--rate-kbps", "2000"],
        ["network", "status"],
        ["network", "clear"],
        ["network", "reconcile"],
        ["test", "instrument", "app.apk", "test.apk", "--runner", RUNNER, "--arg", "k=v", "--snapshot", "base", "--junit-out", "out.xml", "--artifacts-dir", "art"],
        ["capture", "start", "--bpf", "tcp port 443", "--duration-sec", "30", "--max-mb", "16"],
        ["capture", "stop", "--out", "cap.pcap"],
        ["capture", "status"],
        ["capture", "purge"],
        ["inspect", "status"],
        ["inspect", "ca-install", "cert.pem"],
        ["inspect", "ca-list"],
        ["inspect", "ca-clear", "--restart"],
        ["inspect", "cleanup"],
        ["frida", "start", "--random-port"],
        ["frida", "stop", "--restart"],
        ["frida", "status"],
    )
    for argv in samples:
        parsed = parser.parse_args(argv)
        require(callable(getattr(parsed, "func", None)), f"missing handler for {argv}")


def app_commands_exclude_daemon_and_enforce_locks() -> None:
    with project("phone-a") as (root, _, rows):
        context, config, lease = rows["phone-a"]
        fake_daemon = FakeDaemon()
        fake_runtime = FakeRuntime(context, config, lease, fake_daemon)
        apk_meta: dict[str, InspectedApk] = {}
        def _inspect_apk(staged: Path, _deadline: float) -> InspectedApk:
            import hashlib
            return apk_meta[hashlib.sha256(staged.read_bytes()).hexdigest()]
        ctrl = ResearchController(
            fake_runtime,
            daemon_factory=lambda _t=15.0: fake_daemon,
            apk_inspector=_inspect_apk,
        )
        lock_observations: list[tuple[str, bool]] = []

        orig_list = ctrl.app_list
        orig_info = ctrl.app_info
        orig_stop = ctrl.app_stop

        def track(name: str, fn: Any):
            def wrapped(*a: Any, **kw: Any):
                lock_observations.append((name, operation_lock_is_held(context.instance_id)))
                return fn(*a, **kw)
            return wrapped

        ctrl.app_list = track("app_list", orig_list)  # type: ignore[method-assign]
        ctrl.app_info = track("app_info", orig_info)  # type: ignore[method-assign]
        ctrl.app_stop = track("app_stop", orig_stop)  # type: ignore[method-assign]

        with mock.patch.object(cli, "_research", return_value=ctrl), \
             mock.patch.object(cli, "runtime", return_value=fake_runtime):
            code, listed = invoke("--instance", "phone-a", "app", "list", "--third-party")
            require(code == 0 and listed["ok"] is True and listed["scope"] == "third-party", f"app list: {listed}")
            pkgs = [row["package"] for row in listed["packages"]]
            require(pkgs == ["com.example.app"], f"daemon leaked or missing pkg: {pkgs}")

            code, info = invoke("--instance", "phone-a", "app", "info", "com.example.app")
            require(code == 0 and info["package"] == "com.example.app", f"app info: {info}")
            require(info["dataDir"] == "/data/user/0/com.example.app", "guest dataDir missing")

            code, stopped = invoke("--instance", "phone-a", "app", "stop", "com.example.app")
            require(code == 0 and stopped["stopped"] is True, f"app stop: {stopped}")

            code, cleared = invoke("--instance", "phone-a", "app", "clear", "com.example.app")
            require(code == 0 and cleared["cleared"] is True, f"app clear: {cleared}")

            code, granted = invoke("--instance", "phone-a", "app", "grant", "com.example.app", "android.permission.CAMERA")
            require(code == 0 and granted["action"] == "grant", f"app grant: {granted}")

            code, revoked = invoke("--instance", "phone-a", "app", "revoke", "com.example.app", "android.permission.CAMERA")
            require(code == 0 and revoked["action"] == "revoke", f"app revoke: {revoked}")

            code, started = invoke("--instance", "phone-a", "app", "start", "com.example.app")
            require(code == 0 and started["component"] == "com.example.app/.MainActivity", f"app start: {started}")

            for blocked_argv in (
                ["app", "info", PROTECTED_CONTROL_PACKAGE],
                ["app", "clear", PROTECTED_CONTROL_PACKAGE],
                ["app", "stop", PROTECTED_CONTROL_PACKAGE],
                ["app", "grant", PROTECTED_CONTROL_PACKAGE, "android.permission.CAMERA"],
                ["app", "revoke", PROTECTED_CONTROL_PACKAGE, "android.permission.CAMERA"],
                ["app", "uninstall", PROTECTED_CONTROL_PACKAGE],
                ["app", "launch", f"{PROTECTED_CONTROL_PACKAGE}/.MainActivity"],
                ["app", "start", PROTECTED_CONTROL_PACKAGE],
            ):
                code, denied = invoke("--instance", "phone-a", *blocked_argv)
                require(code == 1 and denied.get("error") == "protected_package", f"daemon allowed for {blocked_argv}: {denied}")

            import hashlib
            signer = "c" * 64
            apk = make_apk(root / "sample-secret-dir.apk")
            apk_sha = hashlib.sha256(apk.read_bytes()).hexdigest()
            apk_meta[apk_sha] = InspectedApk(
                package_name="com.example.app",
                version_code=42,
                split_name="",
                min_sdk=30,
                signers_sha256=(signer,),
            )
            code, installed = invoke("--instance", "phone-a", "app", "install", str(apk))
            require(code == 0 and installed["ok"] is True, f"app install failed: {installed}")
            serialized = json.dumps(installed)
            require(str(root) not in serialized and ".apk-upload-" not in serialized, f"raw path leaked: {serialized}")

            split1 = make_apk(root / "split_abi.apk", b"abi")
            split1_sha = hashlib.sha256(split1.read_bytes()).hexdigest()
            apk_meta[split1_sha] = InspectedApk(
                package_name="com.example.app",
                version_code=42,
                split_name="config.arm64_v8a",
                min_sdk=30,
                signers_sha256=(signer,),
            )
            total_sz = apk.stat().st_size + split1.stat().st_size
            fake_daemon.root_outputs["pm path --user 0"] = {"ok": True, "stdout": "---NOT_INSTALLED---\n"}
            for flag, session, install_flags in (("-r", 7, "0x22"), ("-R", 8, "0x20")):
                fake_daemon.root_outputs[f"pm install-create --user 0 {flag} -S {total_sz} --pkg com.example.app"] = {
                    "ok": True, "stdout": f"Success: created install session [{session}]\n",
                }
                fake_daemon.root_outputs[f"awk -v id={session} '"] = {
                    "ok": True,
                    "stdout": (
                        f"  Active Session {session}:\n"
                        "    userId=0 mOriginalInstallerUid=0 mInstallerUid=0 createdMillis=1700000000000\n"
                        f"    mode=1 installFlags={install_flags} sizeBytes={total_sz} appPackageName=com.example.app\n"
                        "    isMultiPackage=false isStaged=false mSealed=false mCommitted=false mDestroyed=false\n"
                        "---ACTIVE-END---\n"
                    ),
                }
            fake_daemon.root_outputs["pm install-commit "] = {"ok": True, "stdout": "Success\n"}
            code, split_installed = invoke("--instance", "phone-a", "app", "install", str(apk), "--split", str(split1))
            require(
                code == 0
                and split_installed["ok"] is True
                and split_installed["schema"] == APP_SCHEMA
                and split_installed["packageName"] == "com.example.app"
                and split_installed["versionCode"] == 42
                and split_installed["splitCount"] == 1
                and len(split_installed.get("setSha256", "")) == 64,
                f"CLI split app install failed: {split_installed}",
            )
            require(str(root) not in json.dumps(split_installed) and ".apk-set-" not in json.dumps(split_installed), "CLI split path leaked")

            # --no-replace passes explicit -R, and explicit --split forbids guest-only single-path shortcut
            code_nr, split_nr = invoke("--instance", "phone-a", "app", "install", str(apk), "--split", str(split1), "--no-replace")
            require(code_nr == 0 and split_nr["ok"] is True and split_nr["replace"] is False, f"CLI --no-replace failed: {split_nr}")
            guest_shortcut_calls_before = sum(1 for kind, _ in fake_daemon.calls if kind == "app_install")
            code_gs, denied_gs = invoke("--instance", "phone-a", "app", "install", "/data/local/tmp/nonexistent.apk", "--split", str(split1))
            require(code_gs == 1 and denied_gs.get("error") == "apk_set_invalid", f"guest-only shortcut with --split must fail closed: {denied_gs}")
            require(sum(1 for kind, _ in fake_daemon.calls if kind == "app_install") == guest_shortcut_calls_before, "explicit --split must never use guest-only single-path shortcut")
        require(
            lock_observations == [
                ("app_list", False),
                ("app_info", False),
                ("app_stop", True),
                ("app_info", False),
                ("app_stop", True),
            ],
            f"unexpected lock coverage: {lock_observations}",
        )

        # MCP app tools reject protected package and respect filter/thirdParty/system
        mcp_rt = mcp_server.MCPRuntime(context, config, lease, fake_runtime, fake_daemon)  # type: ignore[arg-type]
        res = decoded(mcp_server.call_tool(mcp_rt, "xenoid_app_list", {"filter": "third-party"}))
        require(res["ok"] is True and res["scope"] == "third-party", f"mcp app list: {res}")
        denied_mcp = decoded(mcp_server.call_tool(mcp_rt, "xenoid_app_launch", {"component": PROTECTED_CONTROL_PACKAGE}))
        require(denied_mcp["ok"] is False and denied_mcp["error"] == "protected_package", f"mcp daemon launch: {denied_mcp}")


def logcat_bounded_read_and_actual_cli_follow() -> None:
    with project("phone-a") as (root, state_home, rows):
        context, config, lease = rows["phone-a"]
        fake_daemon = FakeDaemon()
        fake_daemon.root_outputs["pidof com.example.app"] = {"ok": True, "stdout": "2222 2223\n"}
        fake_runtime = FakeRuntime(context, config, lease, fake_daemon)
        ctrl = ResearchController(fake_runtime, daemon_factory=lambda _t=15.0: fake_daemon)

        with mock.patch.object(cli, "_research", return_value=ctrl):
            # Bounded read rejects > 2000 lines
            code, bad = invoke("--instance", "phone-a", "logcat", "--lines", "2001")
            require(code == 1 and bad["error"] == "logcat_bounds_invalid", f"accepted >2000 lines: {bad}")

            # Protected daemon package rejected
            code, bad_pkg = invoke("--instance", "phone-a", "logcat", "--package", PROTECTED_CONTROL_PACKAGE)
            require(code == 1 and bad_pkg["error"] == "protected_package", f"daemon logcat allowed: {bad_pkg}")

            # Non-follow bounded read redacts token & host path and does not acquire lock
            code, read_res = invoke("--instance", "phone-a", "logcat", "--package", "com.example.app", "--tag", "MyTag", "--level", "I", "--lines", "10")
            require(code == 0 and read_res["ok"] is True and read_res["count"] == 1, f"logcat read failed: {read_res}")
            raw_json = json.dumps(read_res)
            require("a" * 32 not in raw_json and str(state_home) not in raw_json, f"secret/path leaked in logcat: {raw_json}")

            # Actual CLI --follow streams line-by-line via Popen with PID/tag/level filters,
            # oversized-line bounding, secret redaction, and no memory accumulation.
            huge_line = ("12-06 10:00:00.005  2222  2222 E MyTag   : " + ("Z" * 100000) + "\n").encode("utf-8")
            stream_payload = b"".join([
                b"--------- beginning of main\n",
                b"12-06 10:00:00.001  9999  9999 E MyTag   : wrong pid\n",
                b"12-06 10:00:00.002  2222  2222 D MyTag   : below level\n",
                b"12-06 10:00:00.003  2222  2222 W Other   : wrong tag\n",
                (f"12-06 10:00:00.004  2223  2223 W MyTag   : token=X-Xenoid-Token: {'b' * 32} path={root}/secret.key\n").encode("utf-8"),
                huge_line,
                b"12-06 10:00:00.006  2222  2222 E MyTag   : final matching line\n",
            ])

            class FakeProc:
                def __init__(self, data: bytes, interrupt_after: Optional[int] = None) -> None:
                    self._stream = io.BytesIO(data)
                    self.stdout = self._stream
                    self.stderr = io.BytesIO(b"")
                    self.terminated = False
                    self._interrupt_after = interrupt_after
                    self._reads = 0
                    if interrupt_after is not None:
                        orig_readline = self._stream.readline

                        def interrupting_readline(limit: int = -1) -> bytes:
                            self._reads += 1
                            if self._reads > interrupt_after:
                                raise KeyboardInterrupt()
                            return orig_readline(limit)

                        self.stdout = mock.Mock()
                        self.stdout.readline.side_effect = interrupting_readline
                        self.stdout.close = self._stream.close

                def poll(self) -> Optional[int]:
                    return 0 if self.terminated else None

                def wait(self, timeout: Optional[float] = None) -> int:
                    self.terminated = True
                    return 0

                def terminate(self) -> None:
                    self.terminated = True

                def kill(self) -> None:
                    self.terminated = True

            spawned_cmds: list[list[str]] = []

            def fake_popen(cmd: list[str], **_kwargs: Any) -> FakeProc:
                spawned_cmds.append(list(cmd))
                return FakeProc(stream_payload)

            with mock.patch.object(cli, "which", return_value="/usr/bin/adb"), \
                 mock.patch.object(cli.subprocess, "Popen", side_effect=fake_popen):
                code, raw_out = invoke_raw(
                    "--instance", "phone-a", "logcat",
                    "--package", "com.example.app",
                    "--tag", "MyTag",
                    "--level", "W",
                    "--lines", "50",
                    "--follow",
                )
            require(code == 0, f"follow failed with code {code}: {raw_out}")
            emitted_lines = raw_out.splitlines()
            require(len(emitted_lines) == 3, f"expected 3 filtered lines, got {len(emitted_lines)}: {emitted_lines}")
            require("wrong pid" not in raw_out and "below level" not in raw_out and "wrong tag" not in raw_out, "filters bypassed")
            require("b" * 32 not in raw_out and str(root) not in raw_out, "secret or host path leaked in follow stream")
            require(len(emitted_lines[1].encode("utf-8")) <= cli._MAX_LOGCAT_FOLLOW_LINE_BYTES, "oversized follow line not bounded")
            require(emitted_lines[2].endswith("final matching line"), f"last line corrupted: {emitted_lines[2]}")
            require(spawned_cmds and spawned_cmds[0][:5] == ["/usr/bin/adb", "-s", fake_runtime.adb_target, "logcat", "-v"], f"bad adb cmd: {spawned_cmds}")

            # --follow --json emits NDJSON records and handles KeyboardInterrupt cleanly
            interrupt_proc = FakeProc(stream_payload, interrupt_after=5)
            with mock.patch.object(cli, "which", return_value="/usr/bin/adb"), \
                 mock.patch.object(cli.subprocess, "Popen", return_value=interrupt_proc):
                code, ndjson_out = invoke_raw(
                    "--instance", "phone-a", "logcat",
                    "--package", "com.example.app",
                    "--tag", "MyTag",
                    "--level", "W",
                    "--follow",
                    "--json",
                )
            require(code == 0 and interrupt_proc.terminated is True, "KeyboardInterrupt did not cleanly terminate follow")
            records = [json.loads(line) for line in ndjson_out.splitlines()]
            require(len(records) == 1 and records[0]["pid"] == 2223 and records[0]["tag"] == "MyTag", f"unexpected NDJSON: {records}")
            require("b" * 32 not in json.dumps(records), "secret leaked in NDJSON follow")


def port_jdwp_and_network_profiles() -> None:
    with project("phone-a") as (_, _, rows):
        context, config, lease = rows["phone-a"]
        fake_daemon = FakeDaemon()
        fake_runtime = FakeRuntime(context, config, lease, fake_daemon)
        engine_calls: list[list[str]] = []

        def fake_engine(argv: Any, _stdin: Any, _timeout: float, _binary: bool) -> subprocess.CompletedProcess:
            # Extract subcommand after helper script arguments (`--tag`, etc.)
            cmd_list = list(argv)
            engine_calls.append(cmd_list)
            if "shape-apply" in cmd_list:
                idx = cmd_list.index("--profile")
                prof = cmd_list[idx + 1]
                payload = {
                    "ok": True,
                    "schema": NETWORK_SHAPING_SCHEMA,
                    "interface": f"xph{lease.resource_tag}",
                    "interfaceKind": "veth",
                    "profile": {"name": prof},
                    "qdiscs": ["netem"] if prof != "normal" else [],
                }
            elif "shape-clear" in cmd_list:
                payload = {
                    "ok": True,
                    "schema": NETWORK_SHAPING_SCHEMA,
                    "interface": f"xph{lease.resource_tag}",
                    "interfaceKind": "veth",
                    "cleared": True,
                }
            else:
                payload = {
                    "ok": True,
                    "schema": NETWORK_SHAPING_SCHEMA,
                    "interface": f"xph{lease.resource_tag}",
                    "interfaceKind": "veth",
                    "active": True,
                    "profileName": "lte-poor",
                }
            return subprocess.CompletedProcess(cmd_list, 0, stdout=json.dumps(payload), stderr="")

        ctrl = ResearchController(
            fake_runtime,
            daemon_factory=lambda _t=15.0: fake_daemon,
            engine_runner=fake_engine,
            host_platform="Linux",
            helper_script=ROOT / "scripts" / "xenoid-research-helper.sh",
        )

        with mock.patch.object(cli, "_research", return_value=ctrl), \
             mock.patch.object(cli, "runtime", return_value=fake_runtime):
            # Port forward, collision check, reverse, list, reconcile, clear
            code, added = invoke("--instance", "phone-a", "port", "forward", "9090", "8080")
            require(code == 0 and added["ok"] is True and added["rule"]["remoteSpec"] == "tcp:8080", f"port forward: {added}")

            code, collide = invoke("--instance", "phone-a", "port", "forward", str(lease.host_adb_port), "8080")
            require(code == 1 and collide["error"] == "port_collision", f"host adb port collision missed: {collide}")

            code, rev = invoke("--instance", "phone-a", "port", "reverse", "8081", "8080")
            require(code == 0 and rev["ok"] is True and rev["rule"]["guestPort"] == 8081, f"port reverse: {rev}")

            code, listed = invoke("--instance", "phone-a", "port", "list")
            require(code == 0 and len(listed["persisted"]) == 1 and len(listed["persistedReverse"]) == 1, f"port list: {listed}")

            code, reconciled = invoke("--instance", "phone-a", "port", "reconcile")
            require(code == 0 and reconciled["appliedCount"] == 2, f"port reconcile: {reconciled}")

            code, cleared = invoke("--instance", "phone-a", "port", "clear")
            require(code == 0 and cleared["removedCount"] == 2, f"port clear: {cleared}")

            # JDWP list excludes daemon, set/attach/detach/clear
            code, jlist = invoke("--instance", "phone-a", "jdwp", "list")
            require(code == 0 and [p["package"] for p in jlist["processes"]] == ["com.example.app"], f"jdwp list: {jlist}")

            code, jset = invoke("--instance", "phone-a", "jdwp", "set", "com.example.app", "--persistent")
            require(code == 0 and jset["package"] == "com.example.app", f"jdwp set: {jset}")

            code, jatt = invoke("--instance", "phone-a", "jdwp", "attach", "com.example.app", "--local-port", "8700")
            require(code == 0 and jatt["pid"] == 2222 and jatt["localPort"] == 8700, f"jdwp attach: {jatt}")

            code, jdet = invoke("--instance", "phone-a", "jdwp", "detach", "--local-port", "8700")
            require(code == 0 and jdet["detachedCount"] == 1, f"jdwp detach: {jdet}")

            code, jclr = invoke("--instance", "phone-a", "jdwp", "clear")
            require(code == 0 and jclr["cleared"] is True, f"jdwp clear: {jclr}")

            # Network profiles: preset, rejected override on preset, custom, status, clear
            code, nbad = invoke("--instance", "phone-a", "network", "profile", "5g", "--delay-ms", "100")
            require(code == 1 and nbad["error"] == "network_profile_custom_flags_only", f"preset override allowed: {nbad}")

            code, nlte = invoke("--instance", "phone-a", "network", "profile", "lte-poor")
            require(code == 0 and nlte["ok"] is True, f"network profile lte-poor: {nlte}")

            code, ncust = invoke(
                "--instance", "phone-a", "network", "profile", "custom",
                "--delay-ms", "90", "--jitter-ms", "12", "--loss-pct", "2.5", "--rate-kbps", "2500",
            )
            require(code == 0 and ncust["ok"] is True, f"network profile custom: {ncust}")

            code, nstat = invoke("--instance", "phone-a", "network", "status")
            require(code == 0 and nstat["persistedProfile"]["delayMs"] == 90, f"network status: {nstat}")

            code, nclr = invoke("--instance", "phone-a", "network", "clear")
            require(code == 0 and nclr["ok"] is True, f"network clear: {nclr}")

        # Verify MCP dispatch for port, jdwp, and network tools
        mcp_rt = mcp_server.MCPRuntime(context, config, lease, fake_runtime, fake_daemon)  # type: ignore[arg-type]
        with mock.patch.object(mcp_server, "ResearchController", return_value=ctrl):
            pf = decoded(mcp_server.call_tool(mcp_rt, "xenoid_port_forward", {"localPort": 9191, "remote": "tcp:8080"}))
            require(pf["ok"] is True and pf["rule"]["localPort"] == 9191, f"mcp port forward: {pf}")
            pr = decoded(mcp_server.call_tool(mcp_rt, "xenoid_port_reverse", {"guestPort": 8181, "hostPort": 8080}))
            require(pr["ok"] is True and pr["rule"]["guestPort"] == 8181, f"mcp port reverse: {pr}")
            pl = decoded(mcp_server.call_tool(mcp_rt, "xenoid_port_list", {}))
            require(pl["ok"] is True and len(pl["persisted"]) == 1 and len(pl["persistedReverse"]) == 1, f"mcp port list: {pl}")
            pc = decoded(mcp_server.call_tool(mcp_rt, "xenoid_port_clear", {"includeReverse": True}))
            require(pc["ok"] is True and pc["removedCount"] == 2, f"mcp port clear: {pc}")
            jl = decoded(mcp_server.call_tool(mcp_rt, "xenoid_jdwp_list", {}))
            require(jl["ok"] is True and [p["package"] for p in jl["processes"]] == ["com.example.app"], f"mcp jdwp list: {jl}")
            ja = decoded(mcp_server.call_tool(mcp_rt, "xenoid_jdwp_attach", {"target": "com.example.app", "localPort": 8701}))
            require(ja["ok"] is True and ja["localPort"] == 8701, f"mcp jdwp attach: {ja}")
            jd = decoded(mcp_server.call_tool(mcp_rt, "xenoid_jdwp_detach", {"localPort": 8701}))
            require(jd["ok"] is True and jd["detachedCount"] == 1, f"mcp jdwp detach: {jd}")
            np = decoded(mcp_server.call_tool(mcp_rt, "xenoid_network_profile", {"profile": "custom", "delayMs": 50, "lossPct": 1.0}))
            require(np["ok"] is True, f"mcp network profile: {np}")
            ns = decoded(mcp_server.call_tool(mcp_rt, "xenoid_network_status", {}))
            require(ns["ok"] is True, f"mcp network status: {ns}")
            nc = decoded(mcp_server.call_tool(mcp_rt, "xenoid_network_clear", {}))
            require(nc["ok"] is True, f"mcp network clear: {nc}")


def test_instrument_holds_lock_wires_runner_and_exit_codes() -> None:
    with project("phone-a") as (root, _, rows):
        context, config, lease = rows["phone-a"]
        app_apk = make_apk(root / "app.apk", b"app")
        test_apk = make_apk(root / "test.apk", b"test")
        junit_path = root / "report.xml"
        artifacts_dir = root / "artifacts"

        lock_events: list[tuple[str, bool]] = []
        mode = {"outcome": "pass"}

        class InstrumentRuntime:
            def __init__(self) -> None:
                self.context = context
                self.cfg = config
                self.lease = lease
                self.operation_lock_held = False

            def migrate_legacy_token_state(self) -> dict[str, Any]:
                return {"ok": True}

            def reconcile_bootstrap(self) -> dict[str, Any]:
                lock_events.append(("bootstrap", operation_lock_is_held(context.instance_id)))
                return {"transportReady": True, "controlReady": True}

            def docker_base_cmd(self) -> list[str]:
                return ["docker"]

            def adb(self, argv: list[str], timeout: Optional[float] = None, output_limit: Optional[int] = None) -> dict[str, Any]:
                lock_events.append((f"adb:{argv[0]}", operation_lock_is_held(context.instance_id)))
                if argv[0] == "push" or argv[:3] == ["shell", "rm", "-f"]:
                    return {"ok": True, "returncode": 0, "stdout": "", "stderr": ""}
                if argv[:2] == ["shell", "pidof"]:
                    return {"ok": True, "returncode": 0, "stdout": "4444\n", "stderr": ""}
                if argv[:2] == ["shell", "logcat"]:
                    return {
                        "ok": True,
                        "returncode": 0,
                        "stdout": "12-06 10:00:00.001  4444  4444 E TestRunner: failed assertion\n",
                        "stderr": "",
                    }
                if argv[:3] == ["shell", "am", "instrument"]:
                    if mode["outcome"] == "pass":
                        out = (
                            "INSTRUMENTATION_STATUS: class=com.example.AppTest\n"
                            "INSTRUMENTATION_STATUS: test=passes\n"
                            "INSTRUMENTATION_STATUS: numtests=1\n"
                            "INSTRUMENTATION_STATUS_CODE: 0\n"
                            "INSTRUMENTATION_RESULT: stream=\nTime: 0.012\n\nOK (1 test)\n"
                            "INSTRUMENTATION_CODE: -1\n"
                        )
                        return {"ok": True, "returncode": 0, "stdout": out, "stderr": ""}
                    if mode["outcome"] == "fail":
                        out = (
                            "INSTRUMENTATION_STATUS: class=com.example.AppTest\n"
                            "INSTRUMENTATION_STATUS: test=fails\n"
                            "INSTRUMENTATION_STATUS: stack=AssertionError: boom\n"
                            "INSTRUMENTATION_STATUS: numtests=1\n"
                            "INSTRUMENTATION_STATUS_CODE: -2\n"
                            "INSTRUMENTATION_RESULT: stream=\nTime: 0.020\n\nFAILURES!!!\n"
                            "INSTRUMENTATION_CODE: -1\n"
                        )
                        return {"ok": True, "returncode": 0, "stdout": out, "stderr": ""}
                    return {"ok": False, "timedOut": True, "returncode": 124, "stdout": "", "stderr": ""}
                raise AssertionError(f"unexpected adb call: {argv}")

        class InstrumentDaemon:
            def app_install(self, path: str) -> dict[str, Any]:
                lock_events.append(("daemon:install", operation_lock_is_held(context.instance_id)))
                return {"ok": True, "package": "com.example.app"}

            def screenshot(self, *_a: Any) -> bytes:
                lock_events.append(("daemon:screenshot", operation_lock_is_held(context.instance_id)))
                return PNG

        rt = InstrumentRuntime()
        dm = InstrumentDaemon()

        def fake_restore(self_store: Any, name: str) -> dict[str, Any]:
            lock_events.append((f"snapshot:{name}", operation_lock_is_held(context.instance_id)))
            return {"ok": True, "name": name}

        with mock.patch.object(cli, "runtime", return_value=rt), \
             mock.patch.object(cli, "daemon", return_value=dm), \
             mock.patch.object(SnapshotStore, "restore", fake_restore), \
             mock.patch.object(SnapshotStore, "assert_runtime_mutation_allowed", return_value=None):
            # 1. Passing run with snapshot restore + JUnit output -> exit 0
            code, passed = invoke(
                "--instance", "phone-a", "test", "instrument",
                str(app_apk), str(test_apk),
                "--runner", RUNNER,
                "--arg", "env=ci",
                "--snapshot", "clean-base",
                "--junit-out", str(junit_path),
            )
            require(code == 0 and passed["ok"] is True and passed["exitCode"] == 0, f"pass run failed: {passed}")
            require(passed["schema"] == instrumentation.INSTRUMENTATION_SCHEMA, "wrong schema")
            require(junit_path.is_file() and "<testsuites" in junit_path.read_text(encoding="utf-8"), "JUnit missing")
            require(
                lock_events and all(held for _, held in lock_events),
                f"operation lock dropped during instrumentation: {lock_events}",
            )
            require(any(stage == "snapshot:clean-base" for stage, _ in lock_events), "snapshot restore not called")

            # 2. Failing test run writes failure.png + logcat.txt -> exit 1
            mode["outcome"] = "fail"
            lock_events.clear()
            code, failed = invoke(
                "--instance", "phone-a", "test", "instrument",
                str(app_apk), str(test_apk),
                "--runner", RUNNER,
                "--artifacts-dir", str(artifacts_dir),
            )
            require(code == 1 and failed["ok"] is False and failed["exitCode"] == 1, f"fail run: {failed}")
            require((artifacts_dir / "failure.png").read_bytes() == PNG, "failure.png missing")
            require((artifacts_dir / "logcat.txt").is_file(), "logcat.txt missing")
            require(all(held for _, held in lock_events), f"lock dropped on fail artifacts: {lock_events}")

            # 3. Timeout -> exit 124
            mode["outcome"] = "timeout"
            code, timed_out = invoke(
                "--instance", "phone-a", "test", "instrument",
                str(app_apk), str(test_apk),
                "--runner", RUNNER,
            )
            require(code == 124 and timed_out["timedOut"] is True and timed_out["exitCode"] == 124, f"timeout run: {timed_out}")

            # 4. Input/setup error prints safe JSON, fails exit 1, NO fabricated test report
            code, bad = invoke(
                "--instance", "phone-a", "test", "instrument",
                str(app_apk), str(app_apk),
                "--runner", RUNNER,
            )
            require(code == 1 and bad["ok"] is False and bad["error"] == "apk_paths_identical", f"bad input: {bad}")
            require("summary" not in bad and "suites" not in bad, f"fabricated test report on input error: {bad}")


def capture_and_inspect_ca_frida_and_no_secret_leaks() -> None:
    with project("phone-a") as (root, state_home, rows):
        context, config, lease = rows["phone-a"]
        fake_daemon = FakeDaemon()
        fake_runtime = FakeRuntime(context, config, lease, fake_daemon)
        pcap_sha = __import__("hashlib").sha256(PCAP_SAMPLE).hexdigest()
        purged_ids: list[str] = []

        def fake_engine(argv: Any, _stdin: Any, _timeout: float, binary: bool) -> subprocess.CompletedProcess:
            cmd = list(argv)
            if "capture-start" in cmd:
                cid = cmd[cmd.index("--capture-id") + 1]
                return subprocess.CompletedProcess(
                    cmd,
                    0,
                    stdout=json.dumps({
                        "ok": True,
                        "schema": CAPTURE_SCHEMA,
                        "state": "running",
                        "running": True,
                        "captureId": cid,
                        "interface": f"xph{lease.resource_tag}",
                        "interfaceKind": "veth",
                        "maxMb": 16,
                        "durationSec": 30,
                        "enginePath": f"/var/run/xenoid/pcap/{lease.resource_tag}.pcap",
                    }),
                    stderr="",
                )
            if "capture-status" in cmd:
                return subprocess.CompletedProcess(
                    cmd,
                    0,
                    stdout=json.dumps({
                        "ok": True,
                        "schema": CAPTURE_SCHEMA,
                        "state": "running",
                        "running": True,
                        "captureId": "1" * 32,
                        "bytes": len(PCAP_SAMPLE),
                        "enginePath": f"/var/run/xenoid/pcap/{lease.resource_tag}.pcap",
                    }),
                    stderr="",
                )
            if "capture-stop" in cmd:
                return subprocess.CompletedProcess(
                    cmd,
                    0,
                    stdout=json.dumps({
                        "ok": True,
                        "schema": CAPTURE_SCHEMA,
                        "state": "stopped",
                        "stopped": True,
                        "captureId": "1" * 32,
                        "bytes": len(PCAP_SAMPLE),
                        "sha256": pcap_sha,
                        "maxMb": 16,
                        "durationSec": 30,
                        "enginePath": f"/var/run/xenoid/pcap/{lease.resource_tag}.pcap",
                    }),
                    stderr="",
                )
            if "capture-stream" in cmd:
                return subprocess.CompletedProcess(cmd, 0, stdout=PCAP_SAMPLE if binary else "", stderr=b"" if binary else "")
            if "capture-purge" in cmd:
                purged_ids.append(cmd[cmd.index("--capture-id") + 1] if "--capture-id" in cmd else "all")
                return subprocess.CompletedProcess(
                    cmd, 0, stdout=json.dumps({"ok": True, "schema": CAPTURE_SCHEMA, "purged": True}), stderr=""
                )
            raise AssertionError(f"unexpected engine command: {cmd}")

        ctrl = ResearchController(
            fake_runtime,
            daemon_factory=lambda _t=15.0: fake_daemon,
            engine_runner=fake_engine,
            host_platform="Linux",
            helper_script=ROOT / "scripts" / "xenoid-research-helper.sh",
        )
        # Prepare a private state dir for research files
        ctrl.research_state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)

        with mock.patch.object(cli, "_research", return_value=ctrl), \
             mock.patch.object(cli, "runtime", return_value=fake_runtime), \
             mock.patch.object(cli, "transport_client", return_value=fake_daemon), \
             mock.patch.object(ctrl, "verify_private_modes", return_value={"ok": True}):
            # 1. Capture start, status, stop --out FILE.pcap (atomic download + delete, no raw paths!)
            code, cstart = invoke("--instance", "phone-a", "capture", "start", "--bpf", "tcp port 443", "--duration-sec", "30", "--max-mb", "16")
            require(code == 0 and cstart["ok"] is True, f"capture start: {cstart}")
            require("/var/run/xenoid" not in json.dumps(cstart) and "enginePath" not in cstart, f"enginePath leaked: {cstart}")

            code, cstat = invoke("--instance", "phone-a", "capture", "status")
            require(code == 0 and cstat["running"] is True, f"capture status: {cstat}")
            require("/var/run/xenoid" not in json.dumps(cstat), f"enginePath leaked in status: {cstat}")

            victim = root / "victim.pcap"
            victim.write_bytes(b"keep")
            sym = root / "sym.pcap"
            sym.symlink_to(victim)
            code, sym_err = invoke("--instance", "phone-a", "capture", "stop", "--out", str(sym))
            require(code == 1 and sym_err["error"] == "capture_output_unsafe", f"symlink accepted: {sym_err}")
            require(victim.read_bytes() == b"keep", "symlink target overwritten")

            out_pcap = root / "downloaded.pcap"
            code, cstop = invoke("--instance", "phone-a", "capture", "stop", "--out", str(out_pcap))
            require(code == 0 and cstop["ok"] is True and cstop["purged"] is True, f"capture stop: {cstop}")
            require(out_pcap.read_bytes() == PCAP_SAMPLE, "PCAP content mismatch")
            require(stat.S_IMODE(out_pcap.stat().st_mode) == 0o600, "PCAP file not mode 0600")
            require(purged_ids == ["1" * 32], f"engine PCAP not deleted after download: {purged_ids}")
            cstop_json = json.dumps(cstop)
            require(
                str(root) not in cstop_json and "/var/run/xenoid" not in cstop_json
                and "localPath" not in cstop_json and "enginePath" not in cstop_json,
                f"raw path leaked in capture stop: {cstop_json}",
            )

            # 2. Inspect CA rejects private keys
            key_file = root / "leak.pem"
            key_file.write_text(
                "-----BEGIN " + "PRIVATE KEY-----\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8wggE7AgEAAkEA\n"
                "-----END " + "PRIVATE KEY-----\n",
                encoding="utf-8",
            )
            code, key_err = invoke("--instance", "phone-a", "inspect", "ca-install", str(key_file))
            require(code == 1 and key_err["error"] == "ca_private_key_rejected", f"private key accepted: {key_err}")
            require(str(root) not in json.dumps(key_err), "host path leaked on CA error")

            # 2b. Inspect CA install public PEM -> ca-list -> ca-clear rollback
            cert_file = make_public_ca_pem(root / "public-ca.pem")
            manifest_sha = "c" * 64
            fake_daemon.root_outputs["xenoid-inspection-ca"] = {
                "ok": True,
                "stdout": f"OK|/apex/com.android.conscrypt/cacerts|120|{manifest_sha}|deadbeef.0|1\n",
            }
            code, ca_ins = invoke("--instance", "phone-a", "inspect", "ca-install", str(cert_file))
            require(code == 0 and ca_ins["ok"] is True and ca_ins["overlayMounted"] is True, f"ca-install failed: {ca_ins}")
            require(str(root) not in json.dumps(ca_ins), f"host path leaked in ca-install: {ca_ins}")
            fake_daemon.ca_overlay = True
            fake_daemon.restart_required = True
            code, ca_lst = invoke("--instance", "phone-a", "inspect", "ca-list")
            require(code == 0 and ca_lst["overlayMounted"] is True and len(ca_lst["installedCerts"]) == 1, f"ca-list: {ca_lst}")

            fake_daemon.root_outputs["xenoid-inspection-ca"] = {
                "ok": True,
                "stdout": f"OK|/apex/com.android.conscrypt/cacerts|2|{manifest_sha}|{manifest_sha}\n",
            }
            fake_daemon.ca_overlay = False
            code, ca_clr = invoke("--instance", "phone-a", "inspect", "ca-clear")
            require(code == 0 and ca_clr["ok"] is True and ca_clr["snapshotVerified"] is True, f"ca-clear failed: {ca_clr}")
            fake_daemon.root_outputs.pop("xenoid-inspection-ca", None)
            fake_daemon.restart_required = False

            # 3. Frida start --random-port (20000..45000 loopback + managed forward) & frida stop
            code, fconflict = invoke("--instance", "phone-a", "frida", "start", "--port", "27042", "--random-port")
            require(code == 1 and fconflict["error"] == "frida_port_conflict", f"port conflict missed: {fconflict}")

            code, fstart = invoke("--instance", "phone-a", "frida", "start", "--random-port")
            require(code == 0 and fstart["ok"] is True, f"frida start: {fstart}")
            port = fstart["port"]
            require(FRIDA_PORT_MIN <= port <= FRIDA_PORT_MAX, f"random port out of range: {port}")
            require(fstart["hostForwardPort"] == port, "managed forward port missing")
            require(["forward", "--no-rebind", f"tcp:{port}", f"tcp:{port}"] in fake_runtime.adb_calls, "adb forward not created")

            code, fstatus = invoke("--instance", "phone-a", "frida", "status")
            require(code == 0 and fstatus["rootdReachable"] is True, f"frida status contract broken: {fstatus}")

            code, istat_dirty = invoke("--instance", "phone-a", "inspect", "status")
            require(code == 0 and istat_dirty["inspectionClean"] is False and istat_dirty["active"] is True, f"inspect status dirty: {istat_dirty}")
            dirty_json = json.dumps(istat_dirty)
            require(
                "hostGeneratedFiles" not in dirty_json and "guestArtifacts" not in dirty_json
                and "/data/system/.core" not in dirty_json and "/data/local/tmp/.fs64" not in dirty_json,
                f"internal inspection paths leaked: {dirty_json}",
            )

            code, fstop = invoke("--instance", "phone-a", "frida", "stop")
            require(code == 0 and fstop["ok"] is True and fstop["removedForwardPort"] == port, f"frida stop: {fstop}")
            require(["forward", "--remove", f"tcp:{port}"] in fake_runtime.adb_calls, "managed forward not removed on frida stop")
            session_file = ctrl.research_state_dir / "frida-session.json"
            require(stat.S_IMODE(session_file.stat().st_mode) == 0o600, "frida-session.json mode changed")
            saved_session = json.loads(session_file.read_text(encoding="utf-8"))
            require(saved_session["state"] == "stopped" and saved_session["cleanupRequired"] is True, f"bad session state: {saved_session}")

            # 4. Inspect cleanup stops Frida, removes artifacts/CA, restarts complete runtime, verifies inspectionClean
            code, cleaned = invoke("--instance", "phone-a", "inspect", "cleanup")
            require(code == 0 and cleaned["ok"] is True and cleaned["inspectionClean"] is True, f"inspect cleanup: {cleaned}")
            require(fake_runtime.restarted == 1, f"complete runtime was not restarted: {fake_runtime.restarted}")

            code, istat_clean = invoke("--instance", "phone-a", "inspect", "status")
            require(code == 0 and istat_clean["ok"] is True and istat_clean["inspectionClean"] is True, f"inspect status not clean: {istat_clean}")



        # Verify MCP capture/inspect/frida tools redact raw engine/host/internal paths
        mcp_rt = mcp_server.MCPRuntime(context, config, lease, fake_runtime, fake_daemon)  # type: ignore[arg-type]
        with mock.patch.object(mcp_server, "ResearchController", return_value=ctrl), \
             mock.patch.object(ctrl, "verify_private_modes", return_value={"ok": True}):
            mcs = decoded(mcp_server.call_tool(mcp_rt, "xenoid_capture_start", {"filter": "tcp port 443", "maxMb": 16}))
            require(mcs["ok"] is True and "enginePath" not in mcs, f"mcp capture start: {mcs}")
            mcst = decoded(mcp_server.call_tool(mcp_rt, "xenoid_capture_status", {}))
            require(mcst["ok"] is True and "enginePath" not in mcst, f"mcp capture status: {mcst}")
            mcsp = decoded(mcp_server.call_tool(mcp_rt, "xenoid_capture_stop", {}))
            require(mcsp["ok"] is True and "enginePath" not in json.dumps(mcsp) and "/var/run/xenoid" not in json.dumps(mcsp), f"mcp capture stop: {mcsp}")
            mfs = decoded(mcp_server.call_tool(mcp_rt, "xenoid_frida_start", {"randomPort": True}))
            require(mfs["ok"] is True and FRIDA_PORT_MIN <= mfs["port"] <= FRIDA_PORT_MAX, f"mcp frida start: {mfs}")
            mis = decoded(mcp_server.call_tool(mcp_rt, "xenoid_inspect_status", {}))
            require(mis["ok"] is True and mis["inspectionClean"] is False and "guestArtifacts" not in json.dumps(mis), f"mcp inspect status: {mis}")
            mfstop = decoded(mcp_server.call_tool(mcp_rt, "xenoid_frida_stop", {}))
            require(mfstop["ok"] is True and mfstop["removedForwardPort"] == mfs["port"], f"mcp frida stop: {mfstop}")
            mic = decoded(mcp_server.call_tool(mcp_rt, "xenoid_inspect_cleanup", {}))
            require(mic["ok"] is True and mic["inspectionClean"] is True, f"mcp inspect cleanup: {mic}")


def device_apply_validates_before_rotating_identity() -> None:
    from xenoid.device_identity import DeviceIdentityStore

    with project("phone-a") as (root, _, rows):
        context, _, lease = rows["phone-a"]
        store = DeviceIdentityStore(context)
        store.initialize()
        before = store.path.read_bytes()
        canonical = json.loads((ROOT / "examples/fingerprints/pixel-raven-android13.json").read_text(encoding="utf-8"))
        state = mock_daemon.STATE["fingerprint"]
        bad_profile = root / "bad-profile.json"

        # Verify DaemonClient.validate_fingerprint invokes /fingerprint/apply with validateOnly=True, regenerateUnique=False
        recorded_requests: list[tuple[str, str, Any, Any]] = []
        class _ProbeClient(DaemonClient):
            def __init__(self) -> None:
                pass
            def request(self, method: str, path: str, body: Any = None, timeout: Any = None) -> dict[str, Any]:
                recorded_requests.append((method, path, body, timeout))
                return mock_daemon.response(path, method, body)

        probe = _ProbeClient()
        validated = probe.validate_fingerprint(canonical, timeout=15.0)
        require(validated.get("validated") is True, f"valid candidate rejected: {validated}")
        require(recorded_requests == [(
            "POST", "/fingerprint/apply",
            {"profile": canonical, "regenerateUnique": False, "validateOnly": True}, 15.0,
        )], "validate-only request changed")

        manager = mock.Mock(context=context)
        with mock.patch.object(cli, "runtime", return_value=manager), mock.patch.object(cli, "daemon", return_value=probe):
            for flags, field, bad_value in (
                ((), "width", "1440x3120"), (("--keep-unique",), "height", 479), ((), "densityDpi", 50),
            ):
                invalid = {**canonical, "display": {**canonical["display"], field: bad_value}}
                bad_profile.write_text(json.dumps(invalid), encoding="utf-8")
                code, result = invoke("--instance", "phone-a", "device", "apply", str(bad_profile), *flags)
                require(code == 1 and result.get("accepted") is False, f"invalid display.{field} accepted: {result}")
        manager.reconcile_bootstrap.assert_not_called()
        manager.location_runtime_container_id.assert_not_called()
        require(all(body.get("validateOnly") is True for _, _, body, _ in recorded_requests),
                "invalid explicit apply sent a mutating daemon request")
        require(store.path.read_bytes() == before, "invalid explicit apply changed durable identity")
        require(mock_daemon.STATE["fingerprint"] is state, "pure validation replaced mock fingerprint")


def daemon_install_timeout_precedence() -> None:
    with project("phone-a") as (_, _, rows):
        context, _, lease = rows["phone-a"]
        req_calls: list[tuple[str, str, Any, Any]] = []

        class _RecordingClient(DaemonClient):
            def request(self, method: str, path: str, body: Any = None, timeout: Any = None) -> dict[str, Any]:
                req_calls.append((method, path, body, timeout))
                return {"ok": True, "stdout": "Success\n"}

        explicit_client = _RecordingClient(context, lease, ["docker"], timeout=4.25)
        explicit_client.root_exec("id")
        explicit_client.app_install("/data/local/tmp/a.apk")
        explicit_client.root_exec("id", timeout=1.5)
        explicit_client.app_install("/data/local/tmp/a.apk", timeout=2.5)

        default_client = _RecordingClient(context, lease, ["docker"])
        default_client.root_exec("id")
        default_client.app_install("/data/local/tmp/a.apk")

        require(
            [c[3] for c in req_calls] == [4.25, 4.25, 1.5, 2.5, 60.0, 120.0],
            f"DaemonClient timeout precedence violated: {req_calls}",
        )

        def exchange(method: str, reply: bytes, *, expire_during_headers: bool = False) -> tuple[dict[str, Any], bytes]:
            clock = [10.0]
            received = 0

            class ResponseSocket(socket.socket):
                def recv_into(self, buffer: Any) -> int:
                    nonlocal received
                    count = super().recv_into(buffer, min(8, len(buffer)) if expire_during_headers else len(buffer))
                    received += count
                    if expire_during_headers:
                        clock[0] = 11.5
                    return count

            upstream, peer = socket.socketpair()
            with ResponseSocket(fileno=upstream.detach()) as connection, peer:
                client = DaemonClient(context, lease, ["docker"], timeout=4.25)

                def token(**_kwargs: Any) -> None:
                    clock[0] += 0.5

                def connect(_address: Any, timeout: float) -> socket.socket:
                    require(timeout == 1.0, f"connect budget did not subtract token lookup: {timeout}")
                    clock[0] += 0.25
                    return connection

                peer.sendall(reply)
                peer.shutdown(socket.SHUT_WR)
                with mock.patch.object(client, "_get_token", side_effect=token), mock.patch(
                    "xenoid.daemon_client.time.monotonic", side_effect=lambda: clock[0],
                ), mock.patch("xenoid.daemon_client.socket.create_connection", side_effect=connect) as transport:
                    result = getattr(client, method)("test", timeout=1.5)
                wire = peer.recv(4096)
                require(transport.call_count == 1, "ambiguous mutating request replayed")
                require(b"X-Xenoid-Timeout-Ms: 750\r\n" in wire,
                        "Android wire budget did not subtract token and connect time")
                if expire_during_headers:
                    require(received == 8, "transport continued reading after the absolute deadline")
                return result, wire

        interrupted, wire = exchange("root_exec", b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n{\"ok\":true}")
        require(wire.startswith(b"POST /root/exec ") and interrupted.get("error") == "daemon_unreachable",
                f"truncated commit reply not surfaced: {interrupted}")
        success_reply = b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n{\"ok\":true}"
        installed, wire = exchange("app_install", success_reply)
        require(wire.startswith(b"POST /app/install ") and installed == {"ok": True},
                f"timed install failed: {installed}")
        late, _ = exchange("root_exec", success_reply, expire_during_headers=True)
        require(late.get("error") == "daemon_unreachable", f"accepted a response after the deadline: {late}")


def main() -> int:
    checks = (
        parser_paths_cover_all_m4_commands,
        app_commands_exclude_daemon_and_enforce_locks,
        device_apply_validates_before_rotating_identity,
        daemon_install_timeout_precedence,
        logcat_bounded_read_and_actual_cli_follow,
        port_jdwp_and_network_profiles,
        test_instrument_holds_lock_wires_runner_and_exit_codes,
        capture_and_inspect_ca_frida_and_no_secret_leaks,
    )
    for check in checks:
        if len(sys.argv) == 1 or check.__name__ in sys.argv[1:]:
            check()
    print(json.dumps({
        "ok": True,
        "checks": [c.__name__ for c in checks if len(sys.argv) == 1 or c.__name__ in sys.argv[1:]],
    }))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
