from __future__ import annotations

import base64
from concurrent.futures import Future, ThreadPoolExecutor
import json
import os
import re
import sys
import time
from dataclasses import dataclass, replace
from pathlib import Path
from threading import Event, Lock
from types import SimpleNamespace
from typing import Any, Callable, Iterable, Mapping, Optional, Sequence, Union

from . import __version__
from .backend import RuntimeManager
from .cellular import CellularError
from .convergence import ConvergenceExecutor, ConvergencePlanner
from .config import (
    InstanceContext,
    InstanceError,
    InstanceLease,
    XenoidConfig,
    resolve_instance,
)
from .cli import (
    _FleetUpExecutor,
    _MAX_LOGCAT_READ_LINES,
    _NETWORK_PROFILE_CHOICES,
    _INPUT_KEY_CODES,
    _UI_READ_ACTIONS,
    _UI_SELECTOR_FIELDS,
    _complete_clone_identity_for_up,
    _fleet_daemon_client,
    _guard_fleet_mutation,
    _location_set_coords_result,
    _check_not_protected_app_target,
    _frida_stop_with_research,
    _inspect_cleanup,
    _inspect_status,
    _public_fleet_result,
    _public_input_result,
    _sanitize_camera_result,
    _sanitize_research_result,
    _start_camera_self_test,
    _execute_device_regeneration,
    _regeneration_dry_run_result,
    _regeneration_exception_result,
    _google_services_disable_result,
    _google_services_enable_result,
    _location_converge,
    _location_failure,
)
from .daemon_client import DaemonClient
from .fleet import (
    DEFAULT_CONCURRENCY,
    MAX_CONCURRENCY,
    MAX_INLINE_SCRIPT_BYTES,
    FleetError,
    FleetOrchestrator,
    FleetTarget,
)
from .ota import DEFAULT_MIN_RUNTIME_SCHEMA, DEFAULT_OTA_CHANNEL
from .snapshots import SnapshotStore
from .doctor import build_doctor_report
from .device_identity import (
    IdentityError,
    GOOGLE_IDENTITY_MODES,
    RegenerationJournal,
    DeviceIdentityStore,
    converge_instance_identity,
    identity_field_key,
    public_identity_state,
    validate_identity_value,
)
from .process import run_bounded
from .google_services import MICROG_PLAY_RELEASE
from .location import (
    DEFAULT_COUNTRY,
    LocationError,
    LocationStateStore,
    location_runtime_epoch,
    masked_android_status,
    normalize_country,
    public_summary,
    supported_countries,
)
from .proxy_controller import ProxyController
from .research import (
    MAX_CAPTURE_DURATION_SECONDS,
    MAX_CAPTURE_MB,
    ResearchController,
    _LOGCAT_LEVELS,
)
from .operation_lock import (
    EXPECTED_INSTANCE_ID_ENV,
    OPERATION_LOCK_TIMEOUT_ENV,
    instance_operation_lock,
)
from .storage import StorageError
from .util import bounded_timeout, command_timeout, read_json_file, validate_release_version


UP_TIMEOUT_SECONDS = 7200
_RESPONSE_LOCK = Lock()
_MAX_FLEET_TARGETS = 32
_MAX_IMAGE_CONTENT_BYTES = 4 * 1024 * 1024
_FLEET_TOOLS = frozenset({"xenoid_fleet_status", "xenoid_fleet_run"})
_SNAPSHOT_MUTATORS = frozenset({
    "xenoid_snapshot_create", "xenoid_snapshot_restore", "xenoid_snapshot_delete",
    "xenoid_storage_prune_backups",
})
_INPUT_TOOLS = {
    "xenoid_input_tap": ("tap", ("x", "y"), {}),
    "xenoid_input_swipe": ("swipe", ("x1", "y1", "x2", "y2"), {"durationMs": 300}),
    "xenoid_input_longpress": ("longpress", ("x", "y"), {"durationMs": 800}),
    "xenoid_input_pinch": ("pinch", ("cx", "cy", "startRadius", "endRadius"), {"durationMs": 400}),
    "xenoid_input_key": ("input_key", ("keyCode",), {}),
    "xenoid_input_text": ("input_text", ("text",), {}),
}
_UI_ACTIONS = _UI_READ_ACTIONS | {"tap", "longPress", "inputText", "scroll"}
_UI_SELECTOR_KEYS = frozenset(_UI_SELECTOR_FIELDS.values())
_FLEET_ACTION_KEYS = {
    "status": frozenset(),
    "up": frozenset({"skipBuild"}),
    "stop": frozenset(),
    "location": frozenset({"countryCode"}),
    "run": frozenset({"script", "name", "timeoutMs"}),
    "snapshot": frozenset({"operation", "snapshotName", "description"}),
}
_FLEET_TARGET_KEYS = frozenset({"instances", "allInstances", "concurrency"})


@dataclass(frozen=True)
class MCPRuntime:
    context: InstanceContext
    config: XenoidConfig
    lease: InstanceLease
    manager: RuntimeManager
    daemon: DaemonClient
    operation_lock_held: bool = False
    operation_lock_timeout_seconds: Optional[float] = None

    @classmethod
    def resolve(cls) -> "MCPRuntime":
        context, config, lease = resolve_instance()
        manager = RuntimeManager(context, config, lease)
        daemon = DaemonClient(context, lease, manager.docker_base_cmd())
        return cls(context, config, lease, manager, daemon)

    @property
    def subprocess_env(self) -> dict[str, str]:
        environment = {
            **os.environ,
            "XENOID_PROJECT": str(self.context.project_root),
            "XENOID_INSTANCE": self.context.instance_name,
            EXPECTED_INSTANCE_ID_ENV: self.context.instance_id,
        }
        environment.pop("XENOID_OPERATION_LOCK_HELD", None)
        if self.operation_lock_timeout_seconds is None:
            environment.pop(OPERATION_LOCK_TIMEOUT_ENV, None)
        else:
            environment[OPERATION_LOCK_TIMEOUT_ENV] = str(
                self.operation_lock_timeout_seconds
            )
        return environment




def respond(id_: Any, result: Any = None, error: Any = None) -> None:
    msg = {"jsonrpc": "2.0", "id": id_}
    if error is not None:
        msg["error"] = error
    else:
        msg["result"] = result
    with _RESPONSE_LOCK:
        sys.stdout.write(json.dumps(msg, ensure_ascii=False) + "\n")
        sys.stdout.flush()


def tool(name: str, description: str, properties: Optional[dict[str, Any]] = None, required: Optional[list[str]] = None) -> dict[str, Any]:
    schema: dict[str, Any] = {"type": "object", "properties": properties or {}}
    if required:
        schema["required"] = required
    return {"name": name, "description": description, "inputSchema": schema}

def _input_tool_catalog() -> list[dict[str, Any]]:
    entries = []
    for name, (operation, required, defaults) in _INPUT_TOOLS.items():
        properties = {key: {"type": "integer"} for key in (*required, *defaults)}
        if operation == "input_text":
            properties["text"] = {"type": "string", "maxLength": 2048}
        elif operation == "input_key":
            properties["keyCode"]["enum"] = sorted(_INPUT_KEY_CODES.values())
        entries.append(tool(
            name, f"{name.removeprefix('xenoid_input_').capitalize()} through the Android daemon input API",
            properties, list(required),
        ))
    return entries


def _fleet_tool_catalog() -> list[dict[str, Any]]:
    targets = {
        "instances": {"type": "array", "items": {"type": "string"}, "maxItems": _MAX_FLEET_TARGETS},
        "allInstances": {"type": "boolean"},
        "concurrency": {"type": "integer", "minimum": 1, "maximum": MAX_CONCURRENCY},
    }
    return [
        tool("xenoid_fleet_status", "Observe authorized members of the fleet", targets),
        tool("xenoid_fleet_run", "Perform an authorized fleet action; inline scripts start restricted guest jobs", {
            **targets,
            "action": {"type": "string", "enum": sorted(_FLEET_ACTION_KEYS)},
            "countryCode": {"type": "string"},
            "skipBuild": {"type": "boolean"},
            "name": {"type": "string", "maxLength": 128},
            "script": {"type": "string", "maxLength": MAX_INLINE_SCRIPT_BYTES},
            "timeoutMs": {"type": "integer", "minimum": 1000, "maximum": 1800000},
            "operation": {"type": "string", "enum": ["create"]},
            "snapshotName": {"type": "string", "pattern": r"^[a-z0-9][a-z0-9._-]{0,62}$"},
            "description": {"type": "string", "maxLength": 512},
        }, ["action"]),
    ]



def tools() -> list[dict[str, Any]]:
    return [
        tool(
            "xenoid_doctor",
            "Check installation, host dependencies, and the live runtime",
            {"full": {"type": "boolean"}, "requireRuntime": {"type": "boolean"}},
        ),
        tool("xenoid_verify_release", "Verify a Xenoid release bundle", {"archive": {"type": "string"}}, ["archive"]),
        tool("xenoid_package_release", "Package transferable Xenoid release bundle", {"version": {"type": "string"}}),
        tool("xenoid_runtime_context", "Create custom redroid Docker build context with Xenoid payloads", {"image": {"type": "string"}}),
        tool("xenoid_linux_binderfs", "Run/dry-run Linux binderfs setup", {"dryRun": {"type": "boolean"}}),
        tool("xenoid_runtime_build_image", "Ensure or inspect the configured content-addressed runtime image", {"image": {"type": "string"}, "dryRun": {"type": "boolean"}}),
        tool("xenoid_config_show", "Show Xenoid config"),
        tool(
            "xenoid_google_services_status",
            "Show pinned Google services configuration, binding, image, rootfs, and live capability state",
            {"requireRuntime": {"type": "boolean"}},
        ),
        tool(
            "xenoid_google_services_enable",
            "Enable the pinned microG production Google services release on a fresh selected instance",
            {"release": {"type": "string"}},
        ),
        tool(
            "xenoid_google_services_disable",
            "Disable Google services on a fresh selected instance",
        ),
        tool("xenoid_install_runtime_plan", "Dry-run macOS runtime dependency install plan"),
        tool("xenoid_up_plan", "Dry-run full Xenoid startup plan"),
        tool(
            "xenoid_up",
            "Converge the complete selected Xenoid runtime and validate readiness",
            {
                "skipBuild": {"type": "boolean"},
            },
        ),
        tool("xenoid_start", "Start the low-level Android runtime without full Xenoid state convergence", {"dryRun": {"type": "boolean"}, "startColima": {"type": "boolean"}, "installDaemonApk": {"type": "string"}, "adbRoot": {"type": "boolean"}, "recreate": {"type": "boolean"}}),
        tool("xenoid_stop", "Stop Xenoid Android runtime"),
        tool("xenoid_logs", "Collect Docker/ADB runtime logs", {"outDir": {"type": "string"}}),
        tool("xenoid_screenshot", "Capture one screen image without opening a viewer", {
            "maxSize": {"type": "integer", "minimum": 64, "maximum": 3120, "default": 1080},
            "format": {"type": "string", "enum": ["png", "jpeg"], "default": "png"},
            "quality": {"type": "integer", "minimum": 1, "maximum": 100, "default": 85},
        }),
        *_fleet_tool_catalog(),
        tool("xenoid_snapshot_list", "List committed Android data checkpoints"),
        tool("xenoid_snapshot_create", "Save a crash-safe checkpoint of Android data", {
            "name": {"type": "string"}, "description": {"type": "string", "maxLength": 512},
        }, ["name"]),
        tool("xenoid_snapshot_restore", "Replace Android data with a saved checkpoint", {
            "name": {"type": "string"},
        }, ["name"]),
        tool("xenoid_snapshot_delete", "Permanently delete a saved checkpoint", {
            "name": {"type": "string"},
        }, ["name"]),
        tool("xenoid_storage_prune_backups", "Reclaim the verified legacy migration backup"),
        tool("xenoid_status", "Get runtime status"),
        tool("xenoid_daemon_health", "Check Android daemon health"),
        tool("xenoid_daemon_ensure", "Ensure Android daemon API is reachable"),
        tool("xenoid_daemon_install", "Install and start daemon APK", {"apk": {"type": "string"}}, ["apk"]),
        tool("xenoid_proxy_status", "Show redacted proxy status for the fixed instance"),
        tool("xenoid_proxy_check", "Run a fresh instance/runtime-bound proxy check"),
        tool("xenoid_proxy_on", "Enable the fixed instance configured proxy source"),
        tool("xenoid_proxy_off", "Disable proxying while preserving the fixed instance source"),
        tool(
            "xenoid_proxy_clear",
            "Disable and clear the fixed instance proxy source; explicit unreadable-state discard preserves evidence before source-less recovery",
            {"discardUnreadableState": {"type": "boolean"}},
        ),
        tool(
            "xenoid_proxy_select",
            "Select a proxy node for the fixed instance",
            {"name": {"type": "string"}},
            ["name"],
        ),
        tool("xenoid_location_list", "List supported device location countries without contacting the runtime"),
        tool("xenoid_location_status", "Show masked host and Android location identity state", {"check": {"type": "boolean"}}),
        tool(
            "xenoid_location_set",
            "Select the device location country and converge SIM, carrier, LTE cell, locale, and timezone",
            {"countryCode": {"type": "string"}},
            ["countryCode"],
        ),
        tool("xenoid_location_set_coords", "Persist and publish GNSS coordinates", {
            "latitude": {"type": "number"}, "longitude": {"type": "number"},
            "altitudeM": {"type": "number"}, "accuracyM": {"type": "number"},
        }, ["latitude", "longitude"]),
        tool("xenoid_camera_status", "Show the virtual camera source and self-test status"),
        tool("xenoid_camera_settings", "Select the virtual camera rendering mode", {
            "mode": {"type": "string", "enum": ["naturalized", "faithful"]},
        }, ["mode"]),
        tool("xenoid_camera_self_test_start", "Start a fresh camera capture self-test"),
        tool("xenoid_camera_clear", "Clear a stored camera source", {
            "kind": {"type": "string", "enum": ["photo", "video", "all"]},
        }, ["kind"]),
        tool("xenoid_root_status", "Check daemon root/su helper status"),
        tool("xenoid_root_exec", "Run command through daemon root helper", {"command": {"type": "string"}}, ["command"]),
        tool("xenoid_frida_install", "Download and deploy frida-server", {"version": {"type": "string"}, "arch": {"type": "string"}, "outDir": {"type": "string"}, "remotePath": {"type": "string"}}),
        tool("xenoid_frida_fetch", "Download frida-server release asset", {"version": {"type": "string"}, "arch": {"type": "string"}, "outDir": {"type": "string"}}),
        tool("xenoid_frida_deploy", "Deploy frida-server to Android", {"path": {"type": "string"}, "remotePath": {"type": "string"}}, ["path"]),
        tool("xenoid_frida_deploy_scripts", "Deploy Xenoid Frida JS scripts to Android", {"scriptsDir": {"type": "string"}, "remoteDir": {"type": "string"}}),
        tool("xenoid_frida_load_script", "Load a Frida JS script into a package/process", {"package": {"type": "string"}, "script": {"type": "string"}, "spawn": {"type": "boolean"}}, ["package", "script"]),
        tool("xenoid_frida_start", "Start opt-in stealth frida-server on loopback with managed forward", {
            "port": {"type": "integer", "minimum": 1024, "maximum": 65535},
            "randomPort": {"type": "boolean"},
        }),
        tool("xenoid_frida_stop", "Stop frida-server through daemon and clean managed forward", {
            "restart": {"type": "boolean"},
        }),
        tool("xenoid_frida_status", "Check frida-server status through daemon"),
        tool("xenoid_input_deploy", "Deploy native /dev/uinput helper", {"path": {"type": "string"}, "remotePath": {"type": "string"}}, ["path"]),
        *_input_tool_catalog(),
        tool("xenoid_ui_dump", "Inspect the bounded active-window UI hierarchy"),
        tool("xenoid_ui_action", "Find, wait for, or interact with a UI node by selector", {
            "op": {"type": "string", "enum": sorted(_UI_ACTIONS)},
            "selector": {
                "type": "object", "minProperties": 1, "additionalProperties": False,
                "properties": {
                    key: {"type": "integer", "minimum": 0} if key == "index" else {"type": "string"}
                    for key in sorted(_UI_SELECTOR_KEYS)
                },
            },
            "text": {"type": "string", "maxLength": 2048},
            "durationMs": {"type": "integer", "minimum": 200, "maximum": 15000},
            "direction": {"type": "string", "enum": ["up", "down", "left", "right"]},
            "timeoutMs": {"type": "integer", "minimum": 0, "maximum": 30000},
        }, ["op"]),
        tool("xenoid_profile_deploy_helper", "Deploy native xenoid-profile helper", {"path": {"type": "string"}, "remotePath": {"type": "string"}}, ["path"]),
        tool("xenoid_profile_helper_status", "Query native profile helper status through daemon"),
        tool("xenoid_profile_helper_env", "Query native profile helper env summary through daemon"),
        tool("xenoid_profile_helper_dump", "Dump staged effective profile through daemon"),
        tool("xenoid_device_collect", "Collect Android device fingerprint through daemon"),
        tool("xenoid_device_apply", "Apply device fingerprint profile through daemon", {"profilePath": {"type": "string"}, "regenerateUnique": {"type": "boolean"}}, ["profilePath"]),
        tool("xenoid_device_generate_frida", "Generate Frida profile spoof script from fingerprint profile", {"profilePath": {"type": "string"}, "out": {"type": "string"}, "keepUnique": {"type": "boolean"}}, ["profilePath"]),
        tool("xenoid_device_generate_service_frida", "Generate service/system Frida spoof script from fingerprint profile", {"profilePath": {"type": "string"}, "out": {"type": "string"}, "keepUnique": {"type": "boolean"}}, ["profilePath"]),
        tool("xenoid_device_set", "Set one fingerprint field through daemon", {"field": {"type": "string"}, "value": {}}, ["field", "value"]),
        tool("xenoid_device_regenerate", "Rotate the selected device identity without deleting Android data", {
            "googleIdentityMode": {"type": "string", "enum": sorted(GOOGLE_IDENTITY_MODES)},
        }),
        tool("xenoid_automation_plan", "Parse Xenoid JS automation task into ordered calls", {"scriptPath": {"type": "string"}}, ["scriptPath"]),
        tool("xenoid_automation_run_host", "Run/plan Xenoid JS automation task with host JS runner", {"scriptPath": {"type": "string"}, "execute": {"type": "boolean"}}, ["scriptPath"]),
        tool("xenoid_automation_run", "Run Xenoid JS automation task", {"scriptPath": {"type": "string"}}, ["scriptPath"]),
        tool("xenoid_automation_job_start", "Start a restricted asynchronous guest automation script", {
            "name": {"type": "string", "maxLength": 128},
            "script": {"type": "string", "maxLength": MAX_INLINE_SCRIPT_BYTES},
            "timeoutMs": {"type": "integer", "minimum": 1000, "maximum": 1800000},
        }, ["name", "script"]),
        tool("xenoid_automation_jobs", "List recent asynchronous automation jobs"),
        tool("xenoid_automation_job_status", "Read an asynchronous automation job's state", {
            "jobId": {"type": "string", "pattern": r"^[0-9a-f]{32}$"},
        }, ["jobId"]),
        tool("xenoid_automation_job_cancel", "Cancel a running automation job", {
            "jobId": {"type": "string", "pattern": r"^[0-9a-f]{32}$"},
        }, ["jobId"]),
        tool("xenoid_app_install", "Install APK by Android-side path through daemon", {"path": {"type": "string"}}, ["path"]),
        tool("xenoid_app_uninstall", "Uninstall package through daemon", {"package": {"type": "string"}}, ["package"]),
        tool("xenoid_app_launch", "Launch component through daemon", {"component": {"type": "string"}}, ["component"]),
        tool("xenoid_app_list", "List installed Android packages (excluding control daemon)", {
            "filter": {"type": "string", "enum": ["third-party", "system", "all"]},
            "thirdParty": {"type": "boolean"},
            "system": {"type": "boolean"},
        }),
        tool("xenoid_app_info", "Inspect package metadata, permissions, activities, and signer SHA-256", {
            "package": {"type": "string"},
        }, ["package"]),
        tool("xenoid_app_stop", "Force-stop an installed package", {
            "package": {"type": "string"},
        }, ["package"]),
        tool("xenoid_app_clear", "Clear an application's data without changing device identity", {
            "package": {"type": "string"},
        }, ["package"]),
        tool("xenoid_app_grant", "Grant a runtime permission to an application package", {
            "package": {"type": "string"},
            "permission": {"type": "string"},
        }, ["package", "permission"]),
        tool("xenoid_app_revoke", "Revoke a runtime permission from an application package", {
            "package": {"type": "string"},
            "permission": {"type": "string"},
        }, ["package", "permission"]),
        tool("xenoid_logcat", "Read bounded redacted Android logcat entries (up to 2000 lines)", {
            "package": {"type": "string"},
            "tag": {"type": "string"},
            "level": {"type": "string", "enum": list(_LOGCAT_LEVELS)},
            "lines": {"type": "integer", "minimum": 1, "maximum": _MAX_LOGCAT_READ_LINES, "default": 200},
        }),
        tool("xenoid_port_list", "List persisted and live ADB port forward and reverse rules"),
        tool("xenoid_port_forward", "Create and persist an instance-scoped ADB port forward", {
            "localPort": {"type": "integer", "minimum": 1024, "maximum": 65535},
            "remote": {"type": "string"},
            "rebind": {"type": "boolean"},
        }, ["localPort", "remote"]),
        tool("xenoid_port_reverse", "Create and persist an instance-scoped ADB reverse forward", {
            "guestPort": {"type": "integer", "minimum": 1024, "maximum": 65535},
            "hostPort": {"type": "integer", "minimum": 1, "maximum": 65535},
            "rebind": {"type": "boolean"},
        }, ["guestPort", "hostPort"]),
        tool("xenoid_port_remove", "Remove one persisted ADB port forward or reverse rule", {
            "direction": {"type": "string", "enum": ["forward", "reverse"]},
            "port": {"type": "integer", "minimum": 1024, "maximum": 65535},
        }, ["direction", "port"]),
        tool("xenoid_port_clear", "Clear user-managed ADB port forward and reverse rules", {
            "includeReverse": {"type": "boolean", "default": True},
        }),
        tool("xenoid_port_reconcile", "Re-apply persisted ADB port forward and reverse desired state"),
        tool("xenoid_jdwp_list", "List debuggable JDWP processes (excluding control daemon) and active sessions"),
        tool("xenoid_jdwp_set", "Configure Android debug-app settings for a target package", {
            "package": {"type": "string"},
            "wait": {"type": "boolean", "default": True},
            "persistent": {"type": "boolean", "default": False},
        }, ["package"]),
        tool("xenoid_jdwp_clear", "Clear Android debug-app configuration"),
        tool("xenoid_jdwp_attach", "Attach a local TCP port to a debuggable JDWP package or PID", {
            "target": {"type": "string"},
            "localPort": {"type": "integer", "minimum": 1024, "maximum": 65535},
            "waitForDebugger": {"type": "boolean", "default": False},
        }, ["target", "localPort"]),
        tool("xenoid_jdwp_detach", "Detach one or all active JDWP forwarding sessions", {
            "sessionId": {"type": "string"},
            "localPort": {"type": "integer", "minimum": 1024, "maximum": 65535},
            "clearDebugApp": {"type": "boolean", "default": True},
        }),
        tool("xenoid_network_status", "Inspect host-side network shaping status for this instance", {
            "interface": {"type": "string"},
        }),
        tool("xenoid_network_profile", "Apply a host-side network conditioning profile (zero guest footprint)", {
            "profile": {"type": "string", "enum": list(_NETWORK_PROFILE_CHOICES)},
            "delayMs": {"type": "integer", "minimum": 0, "maximum": 10000},
            "jitterMs": {"type": "integer", "minimum": 0, "maximum": 5000},
            "lossPct": {"type": "number", "minimum": 0.0, "maximum": 100.0},
            "rateKbps": {"type": "integer", "minimum": 0, "maximum": 10000000},
            "offline": {"type": "boolean"},
            "interface": {"type": "string"},
        }, ["profile"]),
        tool("xenoid_network_clear", "Clear host-side network shaping back to normal", {
            "interface": {"type": "string"},
        }),
        tool("xenoid_capture_status", "Inspect zero-footprint host-side packet capture status"),
        tool("xenoid_capture_start", "Start bounded host-side PCAP capture on the instance host interface", {
            "filter": {"type": "string"},
            "bpf": {"type": "string"},
            "durationSec": {"type": "integer", "minimum": 1, "maximum": MAX_CAPTURE_DURATION_SECONDS, "default": 60},
            "maxMb": {"type": "integer", "minimum": 1, "maximum": MAX_CAPTURE_MB, "default": 64},
            "interface": {"type": "string"},
        }),
        tool("xenoid_capture_stop", "Stop host-side PCAP capture and finalize verified capture metadata", {
            "captureId": {"type": "string"},
            "purge": {"type": "boolean", "default": False},
        }),
        tool("xenoid_inspect_status", "Inspect reversible Frida, system CA overlay, and inspectionClean status"),
        tool("xenoid_inspect_cleanup", "Stop Frida, remove artifacts and CA overlays, restart runtime if required, and verify inspectionClean"),
        tool("xenoid_hide_deploy", "Deploy native xenoid-hide helper", {"path": {"type": "string"}, "remotePath": {"type": "string"}}, ["path"]),
        tool("xenoid_hide_status", "Inspect environment hiding policy through daemon"),
        tool("xenoid_hide_overlay_status", "Inspect Xenoid overlay helper status-json"),
        tool("xenoid_hide_cleanup_overlay", "Cleanup Xenoid overlay bind mounts"),
        tool("xenoid_netctl_deploy", "Deploy low-level rtnetlink network identity helper", {"path": {"type": "string"}, "remotePath": {"type": "string"}}, ["path"]),
        tool("xenoid_netctl_status", "Inspect ioctl/rtnetlink MAC identity through xenoid-netctl", {"ifname": {"type": "string"}}),
        tool("xenoid_netctl_set_mac", "Set interface MAC through xenoid-netctl RTM_SETLINK path", {"mac": {"type": "string"}, "ifname": {"type": "string"}}, ["mac"]),
        tool("xenoid_hide_apply", "Apply environment hiding policy through daemon", {"policyPath": {"type": "string"}}),
        tool("xenoid_ebpf_build", "Build validated shared protection replacements"),
        tool("xenoid_ebpf_load", "Converge shared engine-host kmod/eBPF protection"),
        tool("xenoid_ebpf_status", "Safe shared engine-host protection status"),
        tool(
            "xenoid_ebpf_unload",
            "Maintenance-only eBPF unload with no active Xenoid runtimes",
            {"maintenance": {"type": "boolean"}},
            ["maintenance"],
        ),
        tool("xenoid_ota_make", "Create a local Xenoid OTA bundle", {
            "version": {"type": "string"}, "channel": {"type": "string"},
            "minRuntimeSchema": {"type": "integer", "minimum": 1},
        }),
        tool("xenoid_ota_install_bundle", "Verify and install a local Xenoid OTA bundle", {
            "bundle": {"type": "string"}, "pubkey": {"type": "string"},
            "requireSignature": {"type": "boolean"},
        }, ["bundle"]),
        tool("xenoid_ota_check", "Check daemon OTA status"),
        tool("xenoid_ota_apply", "Apply daemon OTA channel", {"channel": {"type": "string"}}),
    ]

_TOOL_NAMES = frozenset(entry["name"] for entry in tools())



def text_result(data: Any) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": json.dumps(data, ensure_ascii=False, indent=2, default=lambda o: getattr(o, "__dict__", str(o)))}]}


def _valid_int(value: Any, minimum: int, maximum: int) -> bool:
    return type(value) is int and minimum <= value <= maximum


def _checked_job_start(name: Any, script: Any, timeout_ms: Any) -> None:
    if not isinstance(name, str) or not name.strip() or len(name) > 128 or not name.isprintable():
        raise InstanceError("invalid_request_schema")
    if not isinstance(script, str) or not script.strip():
        raise InstanceError("invalid_request_schema")
    if len(script) > MAX_INLINE_SCRIPT_BYTES:
        raise InstanceError("script_too_large")
    try:
        if not script.isascii() and len(script.encode("utf-8")) > MAX_INLINE_SCRIPT_BYTES:
            raise InstanceError("script_too_large")
    except UnicodeEncodeError as exc:
        raise InstanceError("script_invalid_encoding") from exc
    if not _valid_int(timeout_ms, 1000, 1800000):
        raise InstanceError("invalid_request_schema")


def _checked_ui_action(args: dict[str, Any]) -> str:
    operation = args.get("op")
    if not isinstance(operation, str) or operation not in _UI_ACTIONS:
        raise InstanceError("invalid_request_schema")
    if operation == "scroll":
        if set(args) != {"op", "direction"} or args.get("direction") not in ("up", "down", "left", "right"):
            raise InstanceError("invalid_request_schema")
        return operation
    extra = {"waitFor": "timeoutMs", "longPress": "durationMs", "inputText": "text"}.get(operation)
    if set(args) - {"op", "selector", extra}:
        raise InstanceError("invalid_request_schema")
    selector = args.get("selector")
    if not isinstance(selector, dict) or not selector or set(selector) - _UI_SELECTOR_KEYS:
        raise InstanceError("invalid_selector")
    for key, value in selector.items():
        valid = (
            _valid_int(value, 0, 2**31 - 1) if key == "index"
            else isinstance(value, str) and len(value) <= 8192 and (key != "textContains" or bool(value))
        )
        if not valid:
            raise InstanceError("invalid_selector")
    if operation == "inputText" and not _valid_input_text(args.get("text")):
        raise InstanceError("invalid_request_schema")
    if operation == "waitFor" and not _valid_int(args.get("timeoutMs", 5000), 0, 30000):
        raise InstanceError("invalid_request_schema")
    if operation == "longPress" and not _valid_int(args.get("durationMs", 600), 200, 15000):
        raise InstanceError("invalid_request_schema")
    return operation


def _valid_input_text(value: Any) -> bool:
    return isinstance(value, str) and 0 < len(value) <= 2048 and "\0" not in value


def _checked_input_call(name: str, args: dict[str, Any]) -> tuple[str, list[Any]]:
    method, required, defaults = _INPUT_TOOLS[name]
    if set(args) - {*required, *defaults} or any(key not in args for key in required):
        raise InstanceError("invalid_request_schema")
    values = [args[key] for key in required] + [args.get(key, default) for key, default in defaults.items()]
    if method == "input_text":
        valid = _valid_input_text(values[0])
    else:
        valid = all(_valid_int(value, 0, 2**31 - 1) for value in values)
        if method == "input_key":
            valid = valid and values[0] in _INPUT_KEY_CODES.values()
        elif method == "pinch":
            valid = valid and (
                10 <= values[2] <= 2000
                and 10 <= values[3] <= 2000
                and values[2] != values[3]
            )
        if "durationMs" in defaults:
            minimum = {"swipe": 16, "pinch": 50, "longpress": 200}[method]
            valid = valid and _valid_int(values[-1], minimum, 15000)
    if not valid:
        raise InstanceError("invalid_request_schema")
    return method, values


def _image_result(image: bytes, fmt: str) -> dict[str, Any]:
    # Bound the encoded content (rather than only the source bytes).
    if len(image) > (_MAX_IMAGE_CONTENT_BYTES // 4) * 3:
        raise InstanceError("screenshot_too_large")
    return {"content": [{
        "type": "image", "data": base64.b64encode(image).decode("ascii"), "mimeType": f"image/{fmt}",
    }]}

def call_fleet_tool(
    name: str,
    arguments: dict[str, Any],
    *,
    project_root: Path,
    state_home: Optional[Path],
    permits_instance: Callable[[InstanceContext], bool],
    operation_lock_timeout_seconds: Optional[float] = None,
) -> dict[str, Any]:
    """Dispatch a bounded batch; authorization is reapplied to resolved leases."""
    class AuthorizedFleet(FleetOrchestrator):
        def resolve_targets(
            self,
            instances: Optional[Union[str, Sequence[str], Iterable[str]]] = None,
            all_instances: bool = False,
        ) -> list[FleetTarget]:
            try:
                targets = super().resolve_targets(instances, all_instances)
            except FleetError as exc:
                if exc.code == "unknown_instance":
                    raise FleetError("instance_not_available") from exc
                raise
            if len(targets) > _MAX_FLEET_TARGETS:
                raise FleetError("fleet_target_limit")
            if any(not permits_instance(target.context) for target in targets):
                raise FleetError("instance_not_available")
            return targets

    try:
        if name not in _FLEET_TOOLS:
            raise FleetError("unsupported_fleet_action")
        action = "status" if name == "xenoid_fleet_status" else arguments.get("action")
        if not isinstance(action, str) or action not in _FLEET_ACTION_KEYS:
            raise FleetError("unsupported_fleet_action")
        allowed = _FLEET_TARGET_KEYS
        if name == "xenoid_fleet_run":
            allowed = allowed | {"action"} | _FLEET_ACTION_KEYS[action]
        if set(arguments) - allowed:
            raise FleetError("invalid_request_schema")

        instances = arguments.get("instances")
        all_instances = arguments.get("allInstances", False)
        if not isinstance(all_instances, bool) or ("instances" in arguments and not isinstance(instances, list)):
            raise FleetError("invalid_request_schema")
        if instances is not None and len(instances) > _MAX_FLEET_TARGETS:
            raise FleetError("fleet_target_limit")
        concurrency = arguments.get("concurrency", DEFAULT_CONCURRENCY)
        if not _valid_int(concurrency, 1, MAX_CONCURRENCY):
            raise FleetError("invalid_concurrency")

        options: dict[str, Any] = {}
        if action == "run":
            script = arguments.get("script")
            job_name = arguments.get("name", "fleet-inline.js")
            timeout_ms = arguments.get("timeoutMs", 30000)
            _checked_job_start(job_name, script, timeout_ms)

            def start_guest_job(context, lease, manager):
                # The synchronous automation/run endpoint has privileged guest
                # bridge methods. Never send fleet client scripts there.
                start = _fleet_daemon_client(context, lease, manager).automation_job_start
                return SimpleNamespace(run_automation_script=lambda source, name: start(name, source, timeout_ms))

            options.update(script=script, name=job_name)
            daemon_factory = start_guest_job
        else:
            daemon_factory = None
        if action == "up":
            skip_build = arguments.get("skipBuild", False)
            if not isinstance(skip_build, bool):
                raise FleetError("invalid_request_schema")
            options["skip_build"] = skip_build
        elif action == "location":
            country = arguments.get("countryCode")
            if not isinstance(country, str) or not country.strip():
                raise FleetError("location_country_invalid")
            options["country_code"] = country
        elif action == "snapshot":
            # Restore/delete must retain the explicit destructive tool policy.
            if arguments.get("operation", "create") != "create":
                raise FleetError("invalid_snapshot_operation")
            description = arguments.get("description", "")
            if not isinstance(description, str) or len(description) > 512:
                raise FleetError("invalid_request_schema")
            options.update(operation="create", name=arguments.get("snapshotName"), description=description)

        fleet = AuthorizedFleet(
            project_root, state_home=state_home, concurrency=concurrency,
            daemon_factory=daemon_factory, executor_factory=_FleetUpExecutor,
            mutation_guard=_guard_fleet_mutation,
            operation_lock_timeout_seconds=operation_lock_timeout_seconds,
        )
        result = fleet.run_action(action, instances=instances, all_instances=all_instances, **options)
    except FleetError as exc:
        result = exc.as_dict()
    except InstanceError as exc:
        result = FleetError(exc.code).as_dict()
    return text_result(_public_fleet_result(result))


def _stdio_fleet_result(runtime: MCPRuntime, name: str, args: dict[str, Any]) -> dict[str, Any]:
    context = runtime.context
    # Stdio is still bound to the one configured UUID; `allInstances` does
    # not grant project-wide access outside the authenticated HTTP service.
    if "instances" not in args and ("allInstances" not in args or args["allInstances"] is True):
        args = {**args, "instances": [context.instance_name], "allInstances": False}
    return call_fleet_tool(
        name, args, project_root=context.project_root, state_home=context.registry_root,
        permits_instance=lambda target: target.instance_id == context.instance_id,
        operation_lock_timeout_seconds=runtime.operation_lock_timeout_seconds,
    )



_PROXY_PRIVATE_KEYS = {
    "authorization",
    "ciphertext",
    "cookie",
    "header",
    "headers",
    "key",
    "masterkey",
    "password",
    "path",
    "privatekey",
    "source",
    "sourcevalue",
    "stagingpath",
    "subscription",
    "token",
    "uri",
    "url",
    "userinfo",
    "value",
}
def _is_stable_proxy_code(value: Any) -> bool:
    return (
        isinstance(value, str)
        and 1 <= len(value) <= 64
        and "a" <= value[0] <= "z"
        and all(("a" <= ch <= "z") or ch.isdigit() or ch == "_" for ch in value)
    )
def _is_sensitive_proxy_text(value: str) -> bool:
    lowered = value.lower()
    if "://" in lowered or value.startswith(("/", "~/")):
        return True
    if "@" in value:
        userinfo = value.split("@", 1)[0]
        if ":" in userinfo and not any(ch.isspace() for ch in userinfo):
            return True
    return False






def _sanitize_proxy_result(value: Any) -> Any:
    if isinstance(value, dict):
        clean: dict[str, Any] = {}
        for key, item in value.items():
            name = str(key)
            if _is_sensitive_proxy_text(name):
                continue
            normalized = "".join(ch for ch in name.lower() if ch.isalnum())
            private = (
                normalized in _PROXY_PRIVATE_KEYS
                or normalized.endswith(
                    (
                        "authorization",
                        "ciphertext",
                        "cookie",
                        "headers",
                        "masterkey",
                        "password",
                        "privatekey",
                        "sourcevalue",
                        "stagingpath",
                        "token",
                        "userinfo",
                    )
                )
            )
            if private:
                continue
            if normalized in ("error", "message") and not _is_stable_proxy_code(item):
                clean[name] = "proxy_request_failed"
            else:
                clean[name] = _sanitize_proxy_result(item)
        return clean
    if isinstance(value, (list, tuple)):
        return [_sanitize_proxy_result(item) for item in value]
    if isinstance(value, str) and _is_sensitive_proxy_text(value):
        return "[redacted]"
    return value


def proxy_text_result(call: Any) -> dict[str, Any]:
    try:
        result = call()
    except InstanceError as exc:
        result = {"ok": False, "code": exc.code, "error": exc.code}
    except Exception:
        result = {
            "ok": False,
            "code": "daemon_unreachable",
            "error": "daemon_unreachable",
        }
    if not isinstance(result, dict):
        result = {
            "ok": False,
            "code": "daemon_response_invalid",
            "error": "daemon_response_invalid",
        }
    return text_result(_sanitize_proxy_result(result))


def _feature_args(runtime: MCPRuntime, **values: Any) -> SimpleNamespace:
    return SimpleNamespace(
        context=runtime.context,
        config=runtime.config,
        lease=runtime.lease,
        project_root=runtime.context.project_root,
        instance_name=runtime.context.instance_name,
        _operation_lock_held=True,
        **values,
    )


def _location_result(runtime: MCPRuntime, country_code: str) -> dict[str, Any]:
    def operation() -> dict[str, Any]:
        args = _feature_args(runtime, country=country_code)
        try:
            store = LocationStateStore(
                runtime.context.state_root, runtime.manager.cfg.network_dns_servers
            )
            target = normalize_country(country_code)
            store.ensure(runtime.context.instance_id, target)
            store.set_desired(target)
            return _location_converge(
                args,
                runtime.manager,
                store,
                rebind_proxy=True,
            )
        except (CellularError, LocationError, InstanceError) as exc:
            return _location_failure(exc.code)
        except Exception:
            return _location_failure("location_convergence_failed")

    with command_timeout(3600):
        return text_result(_locked_runtime_mutation(runtime, operation))


def _location_list_result(runtime: MCPRuntime) -> dict[str, Any]:
    try:
        store = LocationStateStore(runtime.context.state_root)
        try:
            state = store.load()
        except LocationError:
            state = None
        active = state.get("active") if isinstance(state, Mapping) else None
        return {
            "ok": True,
            "defaultCountry": DEFAULT_COUNTRY,
            "desiredCountry": (
                state.get("desiredCountry")
                if isinstance(state, Mapping)
                else None
            ),
            "activeCountry": (
                active.get("country")
                if isinstance(active, Mapping)
                else None
            ),
            "countries": supported_countries(),
        }
    except (CellularError, LocationError) as exc:
        return _location_failure(exc.code)


def _location_status_result(
    runtime: MCPRuntime,
    *,
    check: bool,
) -> dict[str, Any]:
    try:
        state = LocationStateStore(runtime.context.state_root).load()
        host = public_summary(state)
        container_id = runtime.manager.location_runtime_container_id()
        epoch = location_runtime_epoch(container_id) if container_id else ""
        android: dict[str, Any] = {
            "ok": False,
            "error": "runtime_not_running",
        }
        if epoch:
            try:
                android = masked_android_status(runtime.daemon.location_status())
            except Exception:
                android = {"ok": False, "error": "daemon_unreachable"}
        checked = True
        if check:
            active = state.get("active") if isinstance(state, Mapping) else None
            checked = bool(
                isinstance(active, Mapping)
                and android.get("ok") is True
                and android.get("state") == "active"
                and android.get("profileDigest") == active.get("profileDigest")
                and epoch
                and android.get("runtimeEpoch") == epoch
            )
        return {"ok": bool(checked), "host": host, "android": android}
    except (CellularError, LocationError, InstanceError) as exc:
        return _location_failure(exc.code)
    except Exception:
        return _location_failure("location_status_failed")


def _google_services_result(
    runtime: MCPRuntime,
    *,
    enabled: bool,
    release: Optional[str] = None,
) -> dict[str, Any]:
    args = _feature_args(
        runtime,
        release=release or MICROG_PLAY_RELEASE,
    )
    try:
        with command_timeout(3600):
            result = _locked_runtime_mutation(
                runtime,
                lambda: (
                    _google_services_enable_result(args)
                    if enabled
                    else _google_services_disable_result(args)
                ),
            )
    except InstanceError as exc:
        result = exc.as_dict()
    except (OSError, RuntimeError, ValueError):
        result = {
            "ok": False,
            "error": "google_services_runtime_not_ready",
        }
    return text_result(result)




def _locked_runtime_mutation(
    runtime: MCPRuntime,
    operation: Callable[[], dict[str, Any]],
    *,
    migrate_legacy_tokens: bool = True,
    allow_regeneration: bool = False,
) -> dict[str, Any]:
    def invoke_locked() -> dict[str, Any]:
        previous = bool(getattr(runtime.manager, "operation_lock_held", False))
        runtime.manager.operation_lock_held = True
        try:
            if not allow_regeneration:
                try:
                    regeneration = RegenerationJournal(runtime.context).load()
                except IdentityError as exc:
                    return exc.as_dict()
                if regeneration is not None:
                    return {
                        "ok": False,
                        "error": "device_regeneration_pending",
                        "phase": regeneration["phase"],
                    }
            if migrate_legacy_tokens:
                runtime.manager.migrate_legacy_token_state()
            return operation()
        finally:
            runtime.manager.operation_lock_held = previous

    with instance_operation_lock(runtime.context.state_root):
        return invoke_locked()


def _up_executor_result(runtime: MCPRuntime, args: dict[str, Any]) -> dict[str, Any]:
    if set(args) - {"skipBuild"}:
        return text_result({
            "ok": False,
            "code": "invalid_request_schema",
            "error": "invalid_request_schema",
        })
    skip_build = args.get("skipBuild", False)
    if not isinstance(skip_build, bool):
        return text_result({
            "ok": False,
            "code": "invalid_request_schema",
            "error": "invalid_request_schema",
        })

    namespace = _feature_args(runtime, skip_build=skip_build, dry_run=False)

    def regenerate(values: SimpleNamespace) -> dict[str, Any]:
        try:
            return _execute_device_regeneration(values)
        except (IdentityError, InstanceError, LocationError, StorageError) as exc:
            return _regeneration_exception_result(runtime.context, exc)

    def converge(*, completing_clone: bool = False) -> dict[str, Any]:
        with command_timeout(UP_TIMEOUT_SECONDS):
            if not completing_clone:
                clone = _complete_clone_identity_for_up(
                    namespace, runtime.manager, lambda: converge(completing_clone=True), regenerate,
                )
                if clone is not None:
                    return clone
            try:
                regeneration = RegenerationJournal(runtime.context).load()
            except IdentityError as exc:
                return _regeneration_exception_result(runtime.context, exc)
            if regeneration is not None:
                return regenerate(namespace)
            return ConvergenceExecutor(runtime.manager).run(
                progress=lambda _event: None,
                skip_build=skip_build,
            )

    # Mirror the CLI: a cold engine host (Colima/VM reboot) is recovered
    # before the executor, never reported as a convergence failure.
    engine = runtime.manager.ensure_engine_started()
    if engine.get("ok") is not True:
        return text_result({"command": "up", "ok": False, **engine})
    result = _locked_runtime_mutation(
        runtime,
        converge,
        allow_regeneration=True,
    )
    return text_result(result)


def _status_result(manager: RuntimeManager) -> dict[str, Any]:
    result = manager.status()
    if isinstance(result.get("recommendedAction"), str):
        return result
    if result.get("pendingJournalPhase") or result.get("pendingJournal"):
        action = "resume"
    elif result.get("error") in {
        "resource_conflict",
        "ownership_mismatch",
        "runtime_identity_mismatch",
    }:
        action = "resource-conflict"
    elif result.get("running") is True:
        action = (
            "no-op"
            if result.get("containerContractMatches", True) is True
            else "recreate"
        )
    elif "containerContractMatches" in result:
        action = (
            "start"
            if result.get("containerContractMatches") is True
            else "recreate"
        )
    else:
        runtime_image = result.get("runtimeImage")
        action = (
            "image-required"
            if isinstance(runtime_image, Mapping)
            and runtime_image.get("ok") is not True
            else "create"
        )
    result["recommendedAction"] = action
    return result


def call_tool(runtime: MCPRuntime, name: str, args: dict[str, Any]) -> Any:
    context = runtime.context
    cfg = runtime.config
    mgr = runtime.manager
    dc = runtime.daemon

    def require_bootstrap() -> dict[str, Any]:
        reconciled = mgr.reconcile_bootstrap()
        if (
            not isinstance(reconciled, dict)
            or reconciled.get("transportReady") is not True
            or reconciled.get("controlReady") is not True
        ):
            code = reconciled.get("code") if isinstance(reconciled, dict) else None
            safe = (
                code
                if isinstance(code, str)
                and code.replace("_", "").isalnum()
                and code[:1].isalpha()
                else "daemon_unreachable"
            )
            raise InstanceError(safe, safe)
        return reconciled

    def edc() -> DaemonClient:
        require_bootstrap()
        return dc

    def epc() -> ProxyController:
        require_bootstrap()
        return ProxyController(context, cfg, runtime.lease, mgr, dc)

    def require_transport() -> None:
        # Read tools are strictly observational: they establish the read
        # transport (adb forward + public transport readiness) but never run
        # the bootstrap sequence, so a read never restarts rootd, relaunches the
        # Activity, or reconciles components. Recovery is an explicit xenoid_up.
        forwarded = mgr.forward_daemon_port(timeout=5.0)
        if not isinstance(forwarded, dict) or forwarded.get("ok") is not True:
            raise InstanceError("daemon_unreachable", "daemon_unreachable")
        transport = dc.transport(timeout=5.0)
        if not isinstance(transport, dict) or transport.get("transportReady") is not True:
            raise InstanceError("daemon_unreachable", "daemon_unreachable")

    def rdc() -> DaemonClient:
        require_transport()
        return dc

    def rpc() -> ProxyController:
        require_transport()
        return ProxyController(context, cfg, runtime.lease, mgr, dc)

    def research(*, mutate: bool = True) -> ResearchController:
        ready = False

        def daemon_factory(timeout: float = 15.0) -> DaemonClient:
            nonlocal ready
            if not ready:
                if mutate:
                    require_bootstrap()
                else:
                    require_transport()
                ready = True
            if type(dc) is DaemonClient and timeout > dc.timeout:
                dc.timeout = float(timeout)
            return dc

        return ResearchController(mgr, daemon_factory=daemon_factory)

    def research_text_result(data: Any) -> dict[str, Any]:
        return text_result(
            _sanitize_research_result(
                data,
                project_root=context.project_root,
                state_root=context.state_root,
            )
        )

    if name == "xenoid_verify_release":
        script = context.project_root / "scripts" / "verify-release.py"
        proc = run_bounded(
            [str(script), str(args["archive"])],
            cwd=context.project_root,
            env=runtime.subprocess_env,
            deadline=time.monotonic() + 600.0,
            project_root=context.project_root,
        )
        try:
            data = json.loads(proc.stdout_tail)
        except Exception:
            data = {
                "ok": False,
                "state": proc.state,
                "errorCode": proc.error_code or "release_verification_failed",
                "stderr": proc.stderr_tail,
            }
        data["returncode"] = proc.returncode
        return text_result(data)
    if name == "xenoid_package_release":
        try:
            requested_version = args.get("version")
            version = validate_release_version(
                __version__ if requested_version is None else requested_version
            )
        except ValueError:
            return text_result({
                "ok": False,
                "code": "release_version_invalid",
                "error": "release_version_invalid",
            })
        script = context.project_root / "scripts" / "package-release.sh"
        proc = run_bounded(
            [str(script), version],
            cwd=context.project_root,
            env={**runtime.subprocess_env, "REL": ""},
            deadline=time.monotonic() + 7200.0,
            project_root=context.project_root,
        )
        stdout = proc.stdout_tail.strip()
        return text_result({
            "ok": proc.ok,
            "state": proc.state,
            "errorCode": proc.error_code,
            "stdout": stdout,
            "stderr": proc.stderr_tail,
            "returncode": proc.returncode,
            "archive": stdout.splitlines()[-1] if stdout else None,
        })
    if name == "xenoid_doctor":
        return text_result(build_doctor_report(
            context,
            cfg,
            runtime.lease,
            full=bool(args.get("full", False)),
            require_runtime=bool(args.get("requireRuntime", False)),
        ))
    if name == "xenoid_google_services_status":
        return text_result(
            mgr.google_services_status(
                require_runtime=bool(args.get("requireRuntime", False)),
            )
        )
    if name == "xenoid_google_services_enable":
        release = args.get("release")
        return _google_services_result(
            runtime,
            enabled=True,
            release=release if isinstance(release, str) else None,
        )
    if name == "xenoid_google_services_disable":
        return _google_services_result(runtime, enabled=False)
    if name == "xenoid_runtime_context":
        return text_result(mgr.make_runtime_context(args.get("image")))
    if name == "xenoid_linux_binderfs":
        script = context.project_root / "scripts" / "setup-linux-binderfs.sh"
        cmd = [str(script)] + (["--dry-run"] if bool(args.get("dryRun", True)) else [])
        proc = run_bounded(
            cmd,
            cwd=context.project_root,
            env=runtime.subprocess_env,
            deadline=time.monotonic() + 900.0,
            project_root=context.project_root,
        )
        return text_result({
            "ok": proc.ok,
            "state": proc.state,
            "errorCode": proc.error_code,
            "returncode": proc.returncode,
            "stdout": proc.stdout_tail,
            "stderr": proc.stderr_tail,
        })
    if name == "xenoid_runtime_build_image":
        if bool(args.get("dryRun", True)):
            try:
                record = mgr.runtime_image_input_record(args.get("image"))
                return text_result({"ok": True, "dryRun": True, **record})
            except (InstanceError, OSError, RuntimeError, ValueError) as exc:
                return text_result({
                    "ok": False,
                    "dryRun": True,
                    "error": getattr(
                        exc,
                        "code",
                        "runtime_image_input_invalid",
                    ),
                    "message": str(exc),
                })
        return text_result(mgr.ensure_runtime_image(args.get("image")))
    if name == "xenoid_config_show":
        return text_result({
            "instance": context.public_dict(),
            "config": cfg,
        })
    if name == "xenoid_install_runtime_plan":
        script = context.project_root / "scripts" / "install-macos-runtime.sh"
        proc = run_bounded(
            [str(script), "--dry-run"],
            cwd=context.project_root,
            env=runtime.subprocess_env,
            deadline=time.monotonic() + 900.0,
            project_root=context.project_root,
        )
        try:
            data = json.loads(proc.stdout_tail)
        except Exception:
            data = {"ok": False, "state": proc.state, "errorCode": proc.error_code, "stdout": proc.stdout_tail, "stderr": proc.stderr_tail}
        data["returncode"] = proc.returncode
        return text_result(data)
    if name == "xenoid_up_plan":
        # The read-only plan must describe the same next operation the real
        # up would take: a pending regeneration resumes (v3 envelope), a
        # legacy/malformed journal fails closed, and only a clean state gets
        # an ordinary convergence plan. The journal decision and inspection
        # share the instance lock so a concurrent regenerate cannot split
        # them.
        with instance_operation_lock(runtime.context.state_root):
            try:
                regeneration = RegenerationJournal(runtime.context).load()
            except IdentityError as exc:
                return text_result(
                    _regeneration_exception_result(runtime.context, exc)
                )
            if regeneration is not None:
                return text_result(_regeneration_dry_run_result(regeneration))
            try:
                plan = ConvergencePlanner(mgr).inspect(skip_build=False)
                return text_result(plan.to_dict())
            except (InstanceError, OSError, RuntimeError, ValueError) as exc:
                return text_result({
                    "ok": False,
                    "error": getattr(exc, "code", "convergence_inspection_failed"),
                })
    if name == "xenoid_up":
        return _up_executor_result(runtime, args)
    if name == "xenoid_start":
        return text_result(_locked_runtime_mutation(
            runtime,
            lambda: mgr.start(dry_run=bool(args.get("dryRun", False)), start_colima=bool(args.get("startColima", False)), install_daemon_apk=args.get("installDaemonApk"), adb_root=bool(args.get("adbRoot", True)), recreate=bool(args.get("recreate", False))),
            migrate_legacy_tokens=not bool(args.get("dryRun", False)),
        ))
    if name == "xenoid_stop":
        return text_result(_locked_runtime_mutation(runtime, mgr.stop))
    if name == "xenoid_logs":
        return text_result(mgr.runtime_logs(args.get("outDir")))
    if name == "xenoid_screenshot":
        max_size, fmt, quality = args.get("maxSize", 1080), args.get("format", "png"), args.get("quality", 85)
        if (set(args) - {"maxSize", "format", "quality"} or not _valid_int(max_size, 64, 3120)
                or fmt not in ("png", "jpeg") or not _valid_int(quality, 1, 100)):
            raise InstanceError("invalid_request_schema")
        return _image_result(rdc().screenshot(max_size, fmt, quality), fmt)
    if name in _FLEET_TOOLS:
        return _stdio_fleet_result(runtime, name, args)
    if name == "xenoid_snapshot_list":
        if args:
            raise InstanceError("invalid_request_schema")
        with instance_operation_lock(context.state_root, timeout_seconds=runtime.operation_lock_timeout_seconds):
            return text_result(SnapshotStore(mgr).list())
    if name in _SNAPSHOT_MUTATORS:
        allowed = set() if name == "xenoid_storage_prune_backups" else {"name"}
        if name == "xenoid_snapshot_create":
            allowed.add("description")
        if set(args) - allowed:
            raise InstanceError("invalid_request_schema")
        store = SnapshotStore(mgr)
        if name == "xenoid_storage_prune_backups":
            return text_result(store.prune_backups())
        snapshot_name = args.get("name")
        if name == "xenoid_snapshot_create":
            return text_result(store.create(snapshot_name, description=args.get("description", "")))
        if name == "xenoid_snapshot_restore":
            return text_result(store.restore(snapshot_name))
        return text_result(store.delete(snapshot_name))
    if name == "xenoid_status":
        return text_result(_status_result(mgr))
    if name == "xenoid_daemon_health":
        return text_result(dc.health())
    if name == "xenoid_daemon_ensure":
        bootstrap = mgr.reconcile_bootstrap()
        proxy = (
            mgr.reconcile_proxy_desired()
            if bootstrap.get("controlReady") is True
            else {"ok": False, "skipped": True}
        )
        return text_result({
            "ok": bool(bootstrap.get("ok") and proxy.get("ok")),
            "bootstrap": bootstrap,
            "proxyConverged": proxy,
        })
    if name == "xenoid_daemon_install":
        install = mgr.install_daemon(str(args["apk"]))
        bootstrap = (
            mgr.reconcile_bootstrap()
            if install.get("ok")
            else {"ok": False, "skipped": True}
        )
        proxy = (
            mgr.reconcile_proxy_desired()
            if bootstrap.get("controlReady") is True
            else {"ok": False, "skipped": True}
        )
        if proxy.get("ok") is not True:
            mgr._discard_pending_proxy_restore()
        return text_result({
            "ok": all(
                bool(step.get("ok"))
                for step in (install, bootstrap, proxy)
            ),
            "install": install,
            "bootstrap": bootstrap,
            "proxyConverged": proxy,
        })
    if name == "xenoid_proxy_status":
        return proxy_text_result(lambda: rpc().status())
    if name == "xenoid_proxy_check":
        return proxy_text_result(lambda: rpc().status(check=True))
    if name == "xenoid_proxy_on":
        return proxy_text_result(lambda: epc().set_enabled(True))
    if name == "xenoid_proxy_off":
        return proxy_text_result(lambda: epc().set_enabled(False))
    if name == "xenoid_proxy_clear":
        discard_unreadable = args.get("discardUnreadableState", False)
        if (
            set(args) - {"discardUnreadableState"}
            or not isinstance(discard_unreadable, bool)
        ):
            return proxy_text_result(
                lambda: {
                    "ok": False,
                    "code": "invalid_request_schema",
                    "error": "invalid_request_schema",
                }
            )
        return proxy_text_result(
            lambda: epc().clear(discard_unreadable_state=discard_unreadable)
        )
    if name == "xenoid_proxy_select":
        selected_name = args.get("name")
        if not isinstance(selected_name, str) or not selected_name:
            return proxy_text_result(
                lambda: {
                    "ok": False,
                    "code": "invalid_request_schema",
                    "error": "invalid_request_schema",
                }
            )
        return proxy_text_result(lambda: epc().select(selected_name))
    if name == "xenoid_location_list":
        return text_result(_location_list_result(runtime))
    if name == "xenoid_location_status":
        return text_result(
            _location_status_result(runtime, check=bool(args.get("check")))
        )
    if name == "xenoid_location_set":
        country = args.get("countryCode")
        if not isinstance(country, str) or not country.strip():
            return text_result({
                "ok": False,
                "code": "location_country_invalid",
                "error": "location_country_invalid",
            })
        return _location_result(runtime, country.strip())
    if name == "xenoid_location_set_coords":
        if set(args) - {"latitude", "longitude", "altitudeM", "accuracyM"}:
            raise InstanceError("invalid_request_schema")
        coordinates = _feature_args(
            runtime, latitude=args.get("latitude"), longitude=args.get("longitude"),
            altitude=args.get("altitudeM", 0.0), accuracy=args.get("accuracyM", 5.0),
        )
        return text_result(_location_set_coords_result(coordinates, mgr, rdc))
    if name == "xenoid_camera_status":
        if args:
            raise InstanceError("invalid_request_schema")
        return text_result(_sanitize_camera_result(rdc().camera_status(timeout=20.0)))
    if name == "xenoid_camera_settings":
        mode = args.get("mode")
        if set(args) != {"mode"} or mode not in ("naturalized", "faithful"):
            raise InstanceError("invalid_request_schema")
        return text_result(_sanitize_camera_result(edc().camera_settings(mode)))
    if name == "xenoid_camera_self_test_start":
        if args:
            raise InstanceError("invalid_request_schema")
        return text_result(_sanitize_camera_result(_start_camera_self_test(mgr, edc())))
    if name == "xenoid_camera_clear":
        kind = args.get("kind")
        if set(args) != {"kind"} or kind not in ("photo", "video", "all"):
            raise InstanceError("invalid_request_schema")
        return text_result(_sanitize_camera_result(edc().camera_clear(kind)))
    if name == "xenoid_root_status":
        return text_result(rdc().root_status())
    if name == "xenoid_root_exec":
        return text_result(edc().root_exec(str(args["command"])))
    if name == "xenoid_frida_install":
        return text_result(mgr.install_frida(
            version=str(args.get("version") or "latest"),
            arch=str(args.get("arch") or "android-arm64"),
            out_dir=str(args["outDir"]) if args.get("outDir") else None,
            remote_path=str(args.get("remotePath") or "/data/system/.core/svc.bin"),
        ))
    if name == "xenoid_frida_fetch":
        return text_result(mgr.fetch_frida(
            version=str(args.get("version") or "latest"),
            arch=str(args.get("arch") or "android-arm64"),
            out_dir=str(args["outDir"]) if args.get("outDir") else None,
        ))
    if name == "xenoid_frida_deploy":
        return text_result(mgr.deploy_frida(str(args["path"]), str(args.get("remotePath") or "/data/system/.core/svc.bin")))
    if name == "xenoid_frida_deploy_scripts":
        return text_result(mgr.deploy_frida_scripts(str(args.get("scriptsDir") or "frida/scripts"), str(args.get("remoteDir") or "/data/local/tmp/xenoid-frida")))
    if name == "xenoid_frida_load_script":
        return text_result(mgr.load_frida_script(str(args["package"]), str(args["script"]), bool(args.get("spawn", False))))
    if name == "xenoid_frida_start":
        if set(args) - {"port", "randomPort"}:
            raise InstanceError("invalid_request_schema")
        port = args.get("port")
        random_port = args.get("randomPort", False)
        if not isinstance(random_port, bool):
            raise InstanceError("invalid_request_schema")
        if port is not None and not _valid_int(port, 1024, 65535):
            raise InstanceError("invalid_request_schema")
        if port is not None and random_port:
            raise InstanceError("invalid_request_schema")
        return research_text_result(
            research(mutate=True).frida_session_start(
                opt_in=True,
                port=port,
                random_port=random_port,
                host_forward=True,
            )
        )
    if name == "xenoid_frida_stop":
        if set(args) - {"restart"}:
            raise InstanceError("invalid_request_schema")
        restart = args.get("restart", False)
        if not isinstance(restart, bool):
            raise InstanceError("invalid_request_schema")
        return research_text_result(
            _frida_stop_with_research(research(mutate=True), restart=restart)
        )
    if name == "xenoid_frida_status":
        return text_result(rdc().frida_status())
    if name == "xenoid_input_deploy":
        return text_result(mgr.deploy_input_helper(str(args["path"]), str(args.get("remotePath") or "/data/local/tmp/xenoid-input")))
    if name in _INPUT_TOOLS:
        method, values = _checked_input_call(name, args)
        return text_result(_public_input_result(getattr(edc(), method)(*values)))
    if name == "xenoid_ui_dump":
        if args:
            raise InstanceError("invalid_request_schema")
        return text_result(rdc().ui_hierarchy())
    if name == "xenoid_ui_action":
        operation = _checked_ui_action(args)
        if operation in _UI_READ_ACTIONS:
            return text_result(rdc().ui_action(args))
        return text_result(_public_input_result(edc().ui_action(args)))
    if name == "xenoid_profile_deploy_helper":
        return text_result(mgr.deploy_profile_helper(str(args["path"]), str(args.get("remotePath") or "/data/local/tmp/xenoid-profile-helper")))
    if name == "xenoid_profile_helper_status":
        return text_result(rdc().profile_helper_status())
    if name == "xenoid_profile_helper_env":
        return text_result(rdc().profile_helper_env())
    if name == "xenoid_profile_helper_dump":
        return text_result(rdc().profile_helper_dump())
    if name == "xenoid_device_collect":
        return text_result(rdc().collect_fingerprint())
    if name == "xenoid_device_apply":
        client = edc()
        return text_result(converge_instance_identity(
            context,
            mgr,
            client,
            read_json_file(str(args["profilePath"])),
            rotate_stable=bool(args.get("regenerateUnique", True)),
            apply_request=True,
        ))
    if name == "xenoid_device_generate_frida":
        return text_result(mgr.generate_profile_frida(
            str(args["profilePath"]),
            str(args["out"]) if args.get("out") else None,
            bool(args.get("keepUnique", False)),
        ))
    if name == "xenoid_device_generate_service_frida":
        return text_result(mgr.generate_service_frida(
            str(args["profilePath"]),
            str(args["out"]) if args.get("out") else None,
            bool(args.get("keepUnique", False)),
        ))
    if name == "xenoid_device_set":
        field = str(args["field"])
        value = args["value"]
        key = identity_field_key(field)
        if key is not None:
            validate_identity_value(key, value)
        changed = edc().set_fingerprint_field(field, value)
        if key is not None and changed.get("ok") is True:
            state = DeviceIdentityStore(context).update_field(field, value)
            changed = {
                "ok": True,
                "daemon": changed,
                "identity": public_identity_state(state),
            }
        return text_result(changed)
    if name == "xenoid_device_regenerate":
        mode = args.get("googleIdentityMode")
        if set(args) - {"googleIdentityMode"} or ("googleIdentityMode" in args and (
            not isinstance(mode, str) or mode not in GOOGLE_IDENTITY_MODES
        )):
            raise InstanceError("invalid_request_schema")
        namespace = _feature_args(runtime, google_identity_mode=mode, dry_run=False)

        def rotate() -> dict[str, Any]:
            SnapshotStore.assert_runtime_mutation_allowed(mgr)
            try:
                return _execute_device_regeneration(namespace)
            except (IdentityError, InstanceError, LocationError, StorageError) as exc:
                return _regeneration_exception_result(context, exc)

        return text_result(_locked_runtime_mutation(runtime, rotate, allow_regeneration=True))
    if name == "xenoid_automation_plan":
        return text_result(mgr.automation_plan(str(args["scriptPath"])))
    if name == "xenoid_automation_run_host":
        execute = bool(args.get("execute", False))
        if execute:
            require_bootstrap()
        return text_result(mgr.automation_run_host(
            str(args["scriptPath"]),
            execute,
            dc.base,
        ))
    if name == "xenoid_automation_run":
        return text_result(edc().run_automation(str(args["scriptPath"])))
    if name == "xenoid_automation_job_start":
        if set(args) - {"name", "script", "timeoutMs"}:
            raise InstanceError("invalid_request_schema")
        job_name, script, timeout_ms = args.get("name"), args.get("script"), args.get("timeoutMs", 1800000)
        _checked_job_start(job_name, script, timeout_ms)
        return text_result(edc().automation_job_start(job_name, script, timeout_ms))
    if name == "xenoid_automation_jobs":
        if args:
            raise InstanceError("invalid_request_schema")
        return text_result(rdc().automation_jobs())
    if name in {"xenoid_automation_job_status", "xenoid_automation_job_cancel"}:
        job_id = args.get("jobId")
        if set(args) != {"jobId"} or not isinstance(job_id, str) or re.fullmatch(r"[0-9a-f]{32}", job_id) is None:
            raise InstanceError("invalid_request_schema")
        if name == "xenoid_automation_job_status":
            return text_result(rdc().automation_job_status(job_id))
        return text_result(edc().automation_job_cancel(job_id))
    if name == "xenoid_app_install":
        return text_result(edc().app_install(str(args["path"])))
    if name == "xenoid_app_uninstall":
        if set(args) - {"package", "keepData"} or "package" not in args:
            raise InstanceError("invalid_request_schema")
        pkg = args.get("package")
        keep_data = args.get("keepData", False)
        if not isinstance(pkg, str) or not pkg or not isinstance(keep_data, bool):
            raise InstanceError("invalid_request_schema")
        return research_text_result(research(mutate=True).app_uninstall(pkg, keep_data=keep_data))
    if name == "xenoid_app_launch":
        if set(args) != {"component"} or not isinstance(args.get("component"), str) or not args["component"]:
            raise InstanceError("invalid_request_schema")
        component = args["component"]
        blocked = _check_not_protected_app_target(component)
        if blocked is not None:
            return research_text_result(blocked)
        return research_text_result(research(mutate=True).app_start(component))
    if name == "xenoid_app_list":
        if set(args) - {"filter", "thirdParty", "system"}:
            raise InstanceError("invalid_request_schema")
        flt = args.get("filter")
        third_party = args.get("thirdParty", False)
        system_only = args.get("system", False)
        if not isinstance(third_party, bool) or not isinstance(system_only, bool):
            raise InstanceError("invalid_request_schema")
        if third_party and system_only:
            raise InstanceError("invalid_request_schema")
        if flt is not None:
            if not isinstance(flt, str) or flt not in {"third-party", "system", "all"}:
                raise InstanceError("invalid_request_schema")
            if (third_party and flt != "third-party") or (system_only and flt != "system"):
                raise InstanceError("invalid_request_schema")
            scope = flt
        elif third_party:
            scope = "third-party"
        elif system_only:
            scope = "system"
        else:
            scope = "all"
        return research_text_result(research(mutate=False).app_list(scope=scope))
    if name == "xenoid_app_info":
        pkg = args.get("package")
        if set(args) != {"package"} or not isinstance(pkg, str) or not pkg:
            raise InstanceError("invalid_request_schema")
        return research_text_result(research(mutate=False).app_info(pkg))
    if name == "xenoid_app_stop":
        pkg = args.get("package")
        if set(args) != {"package"} or not isinstance(pkg, str) or not pkg:
            raise InstanceError("invalid_request_schema")
        return research_text_result(research(mutate=True).app_stop(pkg))
    if name == "xenoid_app_clear":
        pkg = args.get("package")
        if set(args) != {"package"} or not isinstance(pkg, str) or not pkg:
            raise InstanceError("invalid_request_schema")
        return research_text_result(research(mutate=True).app_clear(pkg))
    if name in {"xenoid_app_grant", "xenoid_app_revoke"}:
        pkg = args.get("package")
        perm = args.get("permission")
        if (
            set(args) != {"package", "permission"}
            or not isinstance(pkg, str)
            or not pkg
            or not isinstance(perm, str)
            or not perm
        ):
            raise InstanceError("invalid_request_schema")
        ctrl = research(mutate=True)
        return research_text_result(
            ctrl.app_grant(pkg, perm) if name == "xenoid_app_grant" else ctrl.app_revoke(pkg, perm)
        )
    if name == "xenoid_logcat":
        if set(args) - {"package", "tag", "level", "lines"}:
            raise InstanceError("invalid_request_schema")
        pkg = args.get("package")
        tag = args.get("tag")
        level = args.get("level", "V")
        lines = args.get("lines", 200)
        if pkg is not None and (not isinstance(pkg, str) or not pkg):
            raise InstanceError("invalid_request_schema")
        if tag is not None and (not isinstance(tag, str) or not tag):
            raise InstanceError("invalid_request_schema")
        if not isinstance(level, str) or level not in _LOGCAT_LEVELS:
            raise InstanceError("invalid_request_schema")
        if not _valid_int(lines, 1, _MAX_LOGCAT_READ_LINES):
            raise InstanceError("invalid_request_schema")
        return research_text_result(
            research(mutate=False).logcat_read(
                package=pkg,
                tag=tag,
                min_level=level,
                lines=lines,
            )
        )
    if name == "xenoid_port_list":
        if args:
            raise InstanceError("invalid_request_schema")
        return research_text_result(research(mutate=False).port_forward_list())
    if name == "xenoid_port_forward":
        if set(args) - {"localPort", "remote", "rebind"} or not {"localPort", "remote"} <= set(args):
            raise InstanceError("invalid_request_schema")
        local_port = args.get("localPort")
        remote = args.get("remote")
        rebind = args.get("rebind", False)
        if not _valid_int(local_port, 1024, 65535) or not isinstance(rebind, bool):
            raise InstanceError("invalid_request_schema")
        if isinstance(remote, str):
            if not remote:
                raise InstanceError("invalid_request_schema")
            remote_target: Any = int(remote) if remote.isdigit() else remote
        elif _valid_int(remote, 1, 65535):
            remote_target = remote
        else:
            raise InstanceError("invalid_request_schema")
        return research_text_result(
            research(mutate=True).port_rule_add("forward", local_port, remote_target, rebind=rebind)
        )
    if name == "xenoid_port_reverse":
        if set(args) - {"guestPort", "hostPort", "rebind"} or not {"guestPort", "hostPort"} <= set(args):
            raise InstanceError("invalid_request_schema")
        guest_port = args.get("guestPort")
        host_port = args.get("hostPort")
        rebind = args.get("rebind", False)
        if (
            not _valid_int(guest_port, 1024, 65535)
            or not _valid_int(host_port, 1, 65535)
            or not isinstance(rebind, bool)
        ):
            raise InstanceError("invalid_request_schema")
        return research_text_result(
            research(mutate=True).port_reverse_add(guest_port, host_port, rebind=rebind)
        )
    if name == "xenoid_port_remove":
        direction = args.get("direction")
        port = args.get("port")
        if (
            set(args) != {"direction", "port"}
            or direction not in {"forward", "reverse"}
            or not _valid_int(port, 1024, 65535)
        ):
            raise InstanceError("invalid_request_schema")
        return research_text_result(research(mutate=True).port_rule_remove(direction, port))
    if name == "xenoid_port_clear":
        if set(args) - {"includeReverse"}:
            raise InstanceError("invalid_request_schema")
        include_reverse = args.get("includeReverse", True)
        if not isinstance(include_reverse, bool):
            raise InstanceError("invalid_request_schema")
        return research_text_result(
            research(mutate=True).port_forward_clear(include_reverse=include_reverse)
        )
    if name == "xenoid_port_reconcile":
        if args:
            raise InstanceError("invalid_request_schema")
        return research_text_result(research(mutate=True).port_forward_reconcile())
    if name == "xenoid_jdwp_list":
        if args:
            raise InstanceError("invalid_request_schema")
        return research_text_result(research(mutate=False).jdwp_list())
    if name == "xenoid_jdwp_set":
        if set(args) - {"package", "wait", "persistent"} or "package" not in args:
            raise InstanceError("invalid_request_schema")
        pkg = args.get("package")
        wait = args.get("wait", True)
        persistent = args.get("persistent", False)
        if not isinstance(pkg, str) or not pkg or not isinstance(wait, bool) or not isinstance(persistent, bool):
            raise InstanceError("invalid_request_schema")
        return research_text_result(
            research(mutate=True).jdwp_set_debug_app(pkg, wait=wait, persistent=persistent)
        )
    if name == "xenoid_jdwp_clear":
        if args:
            raise InstanceError("invalid_request_schema")
        return research_text_result(research(mutate=True).jdwp_clear_debug_app())
    if name == "xenoid_jdwp_attach":
        if set(args) - {"target", "localPort", "waitForDebugger"} or not {"target", "localPort"} <= set(args):
            raise InstanceError("invalid_request_schema")
        raw_target = args.get("target")
        local_port = args.get("localPort")
        wait_for_debugger = args.get("waitForDebugger", False)
        if not _valid_int(local_port, 1024, 65535) or not isinstance(wait_for_debugger, bool):
            raise InstanceError("invalid_request_schema")
        if isinstance(raw_target, str):
            if not raw_target:
                raise InstanceError("invalid_request_schema")
            jdwp_target: Any = int(raw_target) if raw_target.isdigit() else raw_target
        elif _valid_int(raw_target, 2, 2**31 - 1):
            jdwp_target = raw_target
        else:
            raise InstanceError("invalid_request_schema")
        return research_text_result(
            research(mutate=True).jdwp_attach(
                jdwp_target,
                local_port=local_port,
                wait_for_debugger=wait_for_debugger,
            )
        )
    if name == "xenoid_jdwp_detach":
        if set(args) - {"sessionId", "localPort", "clearDebugApp"}:
            raise InstanceError("invalid_request_schema")
        session_id = args.get("sessionId")
        local_port = args.get("localPort")
        clear_debug_app = args.get("clearDebugApp", True)
        if session_id is not None and (not isinstance(session_id, str) or not session_id):
            raise InstanceError("invalid_request_schema")
        if local_port is not None and not _valid_int(local_port, 1024, 65535):
            raise InstanceError("invalid_request_schema")
        if not isinstance(clear_debug_app, bool):
            raise InstanceError("invalid_request_schema")
        return research_text_result(
            research(mutate=True).jdwp_detach(
                session_id=session_id,
                local_port=local_port,
                clear_debug_app=clear_debug_app,
            )
        )
    if name == "xenoid_network_status":
        if set(args) - {"interface"}:
            raise InstanceError("invalid_request_schema")
        interface = args.get("interface", "auto")
        if not isinstance(interface, str) or not interface:
            raise InstanceError("invalid_request_schema")
        return research_text_result(research(mutate=False).network_shape_status(interface=interface))
    if name == "xenoid_network_profile":
        allowed = {"profile", "delayMs", "jitterMs", "lossPct", "rateKbps", "offline", "interface"}
        if set(args) - allowed or "profile" not in args:
            raise InstanceError("invalid_request_schema")
        profile = args.get("profile")
        if not isinstance(profile, str) or profile not in _NETWORK_PROFILE_CHOICES:
            raise InstanceError("invalid_request_schema")
        interface = args.get("interface", "auto")
        if not isinstance(interface, str) or not interface:
            raise InstanceError("invalid_request_schema")
        custom_keys = {"delayMs", "jitterMs", "lossPct", "rateKbps", "offline"}
        if profile != "custom" and (set(args) & custom_keys):
            raise InstanceError("invalid_request_schema")
        delay_ms = args.get("delayMs", 0)
        jitter_ms = args.get("jitterMs", 0)
        loss_pct = args.get("lossPct", 0.0)
        rate_kbps = args.get("rateKbps", 0)
        offline = args.get("offline", False)
        if (
            not _valid_int(delay_ms, 0, 10000)
            or not _valid_int(jitter_ms, 0, 5000)
            or isinstance(loss_pct, bool)
            or not isinstance(loss_pct, (int, float))
            or not 0.0 <= float(loss_pct) <= 100.0
            or not _valid_int(rate_kbps, 0, 10000000)
            or not isinstance(offline, bool)
        ):
            raise InstanceError("invalid_request_schema")
        return research_text_result(
            research(mutate=True).network_shape_apply(
                profile,
                interface=interface,
                delay_ms=delay_ms,
                jitter_ms=jitter_ms,
                loss_pct=float(loss_pct),
                rate_kbps=rate_kbps,
                offline=offline,
            )
        )
    if name == "xenoid_network_clear":
        if set(args) - {"interface"}:
            raise InstanceError("invalid_request_schema")
        interface = args.get("interface", "auto")
        if not isinstance(interface, str) or not interface:
            raise InstanceError("invalid_request_schema")
        return research_text_result(research(mutate=True).network_shape_clear(interface=interface))
    if name == "xenoid_capture_status":
        if args:
            raise InstanceError("invalid_request_schema")
        return research_text_result(research(mutate=False).capture_status())
    if name == "xenoid_capture_start":
        if set(args) - {"filter", "bpf", "durationSec", "maxMb", "interface"}:
            raise InstanceError("invalid_request_schema")
        flt = args.get("filter")
        bpf = args.get("bpf")
        if flt is not None and not isinstance(flt, str):
            raise InstanceError("invalid_request_schema")
        if bpf is not None and not isinstance(bpf, str):
            raise InstanceError("invalid_request_schema")
        if flt is not None and bpf is not None and flt != bpf:
            raise InstanceError("invalid_request_schema")
        duration_sec = args.get("durationSec", 60)
        max_mb = args.get("maxMb", 64)
        interface = args.get("interface", "auto")
        if (
            not _valid_int(duration_sec, 1, MAX_CAPTURE_DURATION_SECONDS)
            or not _valid_int(max_mb, 1, MAX_CAPTURE_MB)
            or not isinstance(interface, str)
            or not interface
        ):
            raise InstanceError("invalid_request_schema")
        return research_text_result(
            research(mutate=True).capture_start(
                interface=interface,
                duration_sec=duration_sec,
                max_mb=max_mb,
                bpf=bpf if bpf is not None else (flt or ""),
            )
        )
    if name == "xenoid_capture_stop":
        if set(args) - {"captureId", "purge"}:
            raise InstanceError("invalid_request_schema")
        capture_id = args.get("captureId")
        purge = args.get("purge", False)
        if capture_id is not None and (not isinstance(capture_id, str) or not capture_id):
            raise InstanceError("invalid_request_schema")
        if not isinstance(purge, bool):
            raise InstanceError("invalid_request_schema")
        return research_text_result(
            research(mutate=True).capture_stop(
                capture_id=capture_id,
                out_path=None,
                purge_engine=purge,
            )
        )
    if name == "xenoid_inspect_status":
        if args:
            raise InstanceError("invalid_request_schema")
        return research_text_result(_inspect_status(research(mutate=False)))
    if name == "xenoid_inspect_cleanup":
        if args:
            raise InstanceError("invalid_request_schema")
        return research_text_result(_inspect_cleanup(research(mutate=True)))
    if name == "xenoid_hide_deploy":
        return text_result(mgr.deploy_hide_helper(str(args["path"]), str(args.get("remotePath") or "/data/local/tmp/xenoid-hide-helper")))
    if name == "xenoid_hide_status":
        return text_result(rdc().hide_status())
    if name == "xenoid_hide_overlay_status":
        return text_result(mgr.overlay_status())
    if name == "xenoid_hide_cleanup_overlay":
        return text_result(mgr.overlay_cleanup())
    if name == "xenoid_netctl_deploy":
        return text_result(mgr.deploy_netctl_helper(
            str(args["path"]),
            str(args.get("remotePath") or "/data/local/tmp/xenoid-netctl"),
        ))
    if name == "xenoid_netctl_status":
        return text_result(mgr.netctl_status(
            str(args.get("ifname") or "rmnet_data0"),
        ))
    if name == "xenoid_netctl_set_mac":
        return text_result(mgr.netctl_set_mac(
            str(args["mac"]),
            str(args.get("ifname") or "rmnet_data0"),
        ))
    if name == "xenoid_hide_apply":
        policy = read_json_file(str(args["policyPath"])) if args.get("policyPath") else None
        return text_result(edc().hide_apply(policy))
    if name == "xenoid_ebpf_build":
        with command_timeout(1200):
            return text_result(mgr.build_shared_protection())
    if name == "xenoid_ebpf_load":
        with command_timeout(1200):
            return text_result(mgr.maintain_shared_protection())
    if name == "xenoid_ebpf_status":
        with command_timeout(300):
            return text_result(mgr.shared_protection_status())
    if name == "xenoid_ebpf_unload":
        with command_timeout(600):
            return text_result(
                mgr.unload_shared_ebpf(
                    maintenance=args.get("maintenance") is True,
                )
            )
    if name == "xenoid_ota_make":
        if set(args) - {"version", "channel", "minRuntimeSchema"}:
            raise InstanceError("invalid_request_schema")
        schema = args.get("minRuntimeSchema", DEFAULT_MIN_RUNTIME_SCHEMA)
        if type(schema) is not int:
            raise InstanceError("invalid_request_schema")
        return text_result(mgr.make_ota_bundle(
            args.get("version"), channel=args.get("channel", DEFAULT_OTA_CHANNEL),
            min_runtime_schema=schema,
        ))
    if name == "xenoid_ota_install_bundle":
        if set(args) - {"bundle", "pubkey", "requireSignature"} or "bundle" not in args:
            raise InstanceError("invalid_request_schema")
        pubkey, require_signature = args.get("pubkey"), args.get("requireSignature", False)
        if not isinstance(require_signature, bool) or (pubkey is not None and not isinstance(pubkey, str)):
            raise InstanceError("invalid_request_schema")
        return text_result(mgr.apply_ota_bundle(str(args["bundle"]), pubkey_b64=pubkey, require_signature=require_signature))
    if name == "xenoid_ota_check":
        if args:
            raise InstanceError("invalid_request_schema")
        return text_result(rdc().ota_check())
    if name == "xenoid_ota_apply":
        return text_result(edc().ota_apply(str(args.get("channel", DEFAULT_OTA_CHANNEL))))
    raise ValueError(f"unknown tool: {name}")


_STDIO_READ_ONLY_TOOLS = frozenset({
    "xenoid_config_show",
    "xenoid_doctor",
    "xenoid_google_services_status",
    "xenoid_install_runtime_plan",
    "xenoid_up_plan",
    "xenoid_logs",
    "xenoid_screenshot",
    "xenoid_ui_dump",
    "xenoid_automation_jobs",
    "xenoid_automation_job_status",
    "xenoid_snapshot_list",
    "xenoid_camera_status",
    "xenoid_ota_check",
    "xenoid_status",
    "xenoid_daemon_health",
    "xenoid_location_list",
    "xenoid_location_status",
    "xenoid_hide_overlay_status",
    "xenoid_netctl_status",
    "xenoid_ebpf_status",
    "xenoid_app_list",
    "xenoid_app_info",
    "xenoid_logcat",
    "xenoid_port_list",
    "xenoid_jdwp_list",
    "xenoid_network_status",
    "xenoid_capture_status",
    "xenoid_inspect_status",
})


def _refresh_stdio_runtime(runtime: MCPRuntime) -> MCPRuntime:
    context, config, lease = resolve_instance(
        runtime.context.instance_name,
        project_root=runtime.context.project_root,
        state_home=getattr(runtime.context, "registry_root", None),
    )
    manager = RuntimeManager(context, config, lease)
    daemon = DaemonClient(context, lease, manager.docker_base_cmd())
    return MCPRuntime(
        context,
        config,
        lease,
        manager,
        daemon,
        operation_lock_timeout_seconds=runtime.operation_lock_timeout_seconds,
    )



def _call_stdio_tool(
    runtime: MCPRuntime,
    name: str,
    arguments: dict[str, Any],
    cancellation: Event | None = None,
) -> Any:
    if name not in _TOOL_NAMES:
        raise ValueError(f"unknown tool: {name}")
    if name in _FLEET_TOOLS:
        # Fleet resolves and locks each target on its own worker thread.
        return call_tool(runtime, name, arguments)
    initial = _refresh_stdio_runtime(runtime)
    if initial.context.instance_id != runtime.context.instance_id:
        raise InstanceError(
            "instance_identity_mismatch",
            "configured MCP instance identity changed",
        )
    initial.manager.cancellation_event = cancellation
    if name in _STDIO_READ_ONLY_TOOLS or (
        name == "xenoid_ui_action" and _checked_ui_action(arguments) in _UI_READ_ACTIONS
    ):
        return call_tool(initial, name, arguments)
    with instance_operation_lock(initial.context.state_root):
        current = _refresh_stdio_runtime(initial)
        current.manager.cancellation_event = cancellation
        if current.context.instance_id != initial.context.instance_id:
            raise InstanceError(
                "instance_identity_mismatch",
                "instance identity changed during an operation",
            )
        locked = replace(current, operation_lock_held=True)
        locked.manager.cancellation_event = cancellation
        locked.manager.operation_lock_held = True
        if name not in {"xenoid_up", "xenoid_device_regenerate"}:
            if name not in _SNAPSHOT_MUTATORS and not bool(arguments.get("dryRun", False)):
                SnapshotStore.assert_runtime_mutation_allowed(locked.manager)
            try:
                regeneration = RegenerationJournal(locked.context).load()
            except IdentityError as exc:
                return text_result(exc.as_dict())
            if regeneration is not None:
                return text_result(
                    {
                        "ok": False,
                        "error": "device_regeneration_pending",
                        "phase": regeneration["phase"],
                    }
                )
        if not bool(arguments.get("dryRun", False)):
            locked.manager.migrate_legacy_token_state()
        return call_tool(locked, name, arguments)


def handle(runtime: MCPRuntime, req: dict[str, Any]) -> None:
    method = req.get("method")
    id_ = req.get("id")
    if method == "initialize":
        respond(id_, {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "xenoid", "version": __version__}})
    elif method == "notifications/initialized":
        return
    elif method == "tools/list":
        respond(id_, {"tools": tools()})
    elif method == "tools/call":
        params = req.get("params", {})
        try:
            respond(
                id_,
                _call_stdio_tool(
                    runtime,
                    params.get("name"),
                    params.get("arguments") or {},
                ),
            )
        except InstanceError as exc:
            respond(id_, error={"code": -32000, "message": exc.code, "data": exc.as_dict()})
        except Exception as exc:
            respond(id_, error={"code": -32000, "message": str(exc)})
    else:
        respond(id_, error={"code": -32601, "message": f"method not found: {method}"})


def main() -> int:
    try:
        runtime = MCPRuntime.resolve()
    except InstanceError as exc:
        respond(
            None,
            error={
                "code": -32000,
                "message": exc.code,
                "data": exc.as_dict(),
            },
        )
        return 1
    executor = ThreadPoolExecutor(max_workers=8)
    pending: dict[str | int, tuple[Future[Any], Event]] = {}
    pending_lock = Lock()

    def call_worker(
        request_id: str | int,
        name: str,
        arguments: dict[str, Any],
        cancellation: Event,
    ) -> None:
        try:
            respond(
                request_id,
                _call_stdio_tool(
                    runtime,
                    name,
                    arguments,
                    cancellation,
                ),
            )
        except InstanceError as exc:
            respond(
                request_id,
                error={
                    "code": -32000,
                    "message": exc.code,
                    "data": exc.as_dict(),
                },
            )
        except Exception as exc:
            respond(
                request_id,
                error={"code": -32000, "message": str(exc)},
            )
        finally:
            with pending_lock:
                pending.pop(request_id, None)

    try:
        for line in sys.stdin:
            if not line.strip():
                continue
            try:
                request = json.loads(line)
                method = request.get("method")
                if method == "tools/call":
                    request_id = request.get("id")
                    if not isinstance(request_id, (str, int)):
                        respond(
                            request_id,
                            error={
                                "code": -32600,
                                "message": "invalid request id",
                            },
                        )
                        continue
                    params = request.get("params")
                    params = params if isinstance(params, dict) else {}
                    name = params.get("name")
                    arguments = params.get("arguments")
                    if not isinstance(name, str) or not isinstance(
                        arguments or {},
                        dict,
                    ):
                        respond(
                            request_id,
                            error={
                                "code": -32602,
                                "message": "invalid tool arguments",
                            },
                        )
                        continue
                    cancellation = Event()
                    with pending_lock:
                        if request_id in pending:
                            respond(
                                request_id,
                                error={
                                    "code": -32600,
                                    "message": "duplicate request id",
                                },
                            )
                            continue
                        future = executor.submit(
                            call_worker,
                            request_id,
                            name,
                            arguments or {},
                            cancellation,
                        )
                        pending[request_id] = (future, cancellation)
                    continue
                if method == "notifications/cancelled":
                    params = request.get("params")
                    request_id = (
                        params.get("requestId")
                        if isinstance(params, dict)
                        else None
                    )
                    with pending_lock:
                        operation = pending.get(request_id)
                    if operation is not None:
                        operation[1].set()
                        operation[0].cancel()
                    continue
                handle(runtime, request)
            except Exception as exc:
                respond(
                    None,
                    error={"code": -32700, "message": str(exc)},
                )
    finally:
        with pending_lock:
            operations = list(pending.values())
        for _, cancellation in operations:
            cancellation.set()
        executor.shutdown(wait=True, cancel_futures=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
