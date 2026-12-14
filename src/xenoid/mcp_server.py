"""Standard MCP (stdio) server and unified 24+1 domain tool catalog for Xenoid.

Both local stdio (`xenoid mcp serve` / `xenoid-mcp`) and remote Streamable HTTP
(`xenoid service` / `xenoid console`) execute the exact same 25 domain tools
defined here, differing only by caller scope, local-file policy, and instance
authorization.
"""
from __future__ import annotations

import base64
from concurrent.futures import Future, ThreadPoolExecutor
import json
import os
import re
import secrets
import stat
import sys
import time
from dataclasses import dataclass, replace
from pathlib import Path
from threading import Event, Lock
from types import SimpleNamespace
from typing import Any, Callable, Iterable, Mapping, Optional, Sequence, Union

from . import __version__
from .archetypes import ArchetypeError, DEFAULT_ARCHETYPE, host_isa_compatible, list_archetypes, load_archetype
from .backend import RuntimeManager
from .cellular import CellularError
from .cli import (
    _FleetUpExecutor,
    _INPUT_KEY_CODES,
    _MAX_LOGCAT_READ_LINES,
    _NETWORK_PROFILE_CHOICES,
    _UI_READ_ACTIONS,
    _UI_SELECTOR_FIELDS,
    _bootstrap_error,
    _check_not_protected_app_target,
    _complete_clone_identity_for_up,
    _execute_device_regeneration,
    _fleet_daemon_client,
    _frida_stop_with_research,
    _google_services_disable_result,
    _google_services_enable_result,
    _guard_fleet_mutation,
    _inspect_cleanup,
    _inspect_status,
    _location_failure,
    _location_set_coords_result,
    _prepare_google_assets_for_up,
    _public_fleet_result,
    _public_input_result,
    _regeneration_dry_run_result,
    _regeneration_exception_result,
    _sanitize_camera_result,
    _sanitize_proxy_result,
    _sanitize_research_result,
    _start_camera_self_test,
)
from .config import (
    InstanceContext,
    InstanceError,
    InstanceLease,
    XenoidConfig,
    delete_instance_record,
    initialize_instance,
    list_instances,
    resolve_instance,
    resolve_project_root,
    select_instance_name,
)
from .convergence import ConvergenceExecutor
from .daemon_client import DaemonClient
from .device_identity import (
    GOOGLE_IDENTITY_MODES,
    DeviceIdentityStore,
    IdentityError,
    RegenerationJournal,
    converge_instance_identity,
    identity_field_key,
    public_identity_state,
    stage_instance_profile_apply,
    validate_identity_value,
    validate_instance_profile,
)
from .doctor import build_doctor_report
from .fleet import (
    DEFAULT_CONCURRENCY,
    MAX_CONCURRENCY,
    MAX_INLINE_SCRIPT_BYTES,
    FleetError,
    FleetOrchestrator,
)
from .google_services import GoogleServicesError, MICROG_PLAY_RELEASE, PROVIDER_NONE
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
from .operation_lock import (
    EXPECTED_INSTANCE_ID_ENV,
    OPERATION_LOCK_TIMEOUT_ENV,
    instance_operation_lock,
)
from .proxy_controller import ProxyController
from .research import (
    MAX_CAPTURE_DURATION_SECONDS,
    MAX_CAPTURE_MB,
    ResearchController,
    _LOGCAT_LEVELS,
)
from .snapshots import SnapshotStore
from .storage import StorageError
from .util import command_timeout, read_json_file


UP_TIMEOUT_SECONDS = 7200
STDIO_PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
DEFAULT_STDIO_PROTOCOL_VERSION = "2025-06-18"
_RESPONSE_LOCK = Lock()
_MAX_FLEET_TARGETS = 32
_MAX_IMAGE_CONTENT_BYTES = 4 * 1024 * 1024
_MAX_CA_PEM_BYTES = 64 * 1024
_UI_ACTIONS = _UI_READ_ACTIONS | {"tap", "longPress", "inputText", "scroll"}
_UI_SELECTOR_KEYS = frozenset(_UI_SELECTOR_FIELDS.values())
_PROJECT_SCOPED_TOOLS = frozenset({"xenoid_instances", "xenoid_fleet"})

_FLEET_ACTION_KEYS = {
    "status": frozenset(),
    "up": frozenset({"skipBuild", "dryRun"}),
    "stop": frozenset(),
    "location": frozenset({"countryCode", "converge"}),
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
    def resolve(
        cls,
        instance: Optional[str] = None,
        *,
        project_root: Optional[Path] = None,
        state_home: Optional[Path] = None,
    ) -> "MCPRuntime":
        context, config, lease = resolve_instance(
            instance,
            project_root=project_root,
            state_home=state_home,
        )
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
            environment[OPERATION_LOCK_TIMEOUT_ENV] = str(self.operation_lock_timeout_seconds)
        return environment


def _tool(
    name: str,
    description: str,
    properties: Optional[dict[str, Any]] = None,
    required: Optional[list[str]] = None,
    *,
    project_scoped: bool = False,
) -> dict[str, Any]:
    props = dict(properties or {})
    if not project_scoped and "instance" not in props:
        props = {
            "instance": {
                "type": "string",
                "description": "Target instance name (defaults to XENOID_INSTANCE or 'default' in local stdio)",
            },
            **props,
        }
    return {
        "name": name,
        "description": description,
        "inputSchema": {
            "type": "object",
            "properties": props,
            "required": list(required or []),
            "additionalProperties": False,
        },
    }


def _ui_selector_schema() -> dict[str, Any]:
    return {
        "type": "object",
        "properties": {
            "text": {"type": "string"},
            "textContains": {"type": "string"},
            "id": {"type": "string"},
            "desc": {"type": "string"},
            "className": {"type": "string"},
            "index": {"type": "integer", "minimum": 0},
        },
        "additionalProperties": False,
    }


def tools() -> list[dict[str, Any]]:
    """Return the unified 24+1 domain tool catalog."""
    return [
        # --- 1. Instance & Lifecycle (5) ---
        _tool(
            "xenoid_instances",
            "List, create, clone, or delete initialized Xenoid instances in this project",
            {
                "op": {"type": "string", "enum": ["list", "create", "clone", "delete"]},
                "name": {"type": "string", "description": "Target instance name for create/clone/delete"},
                "source": {"type": "string", "description": "Source instance name for clone"},
                "archetype": {"type": "string", "description": "Device archetype ID (call xenoid_device op='archetypes' to list A13/A15/A16 options)"},
                "allowIsaMismatch": {"type": "boolean", "description": "Allow ARMv9 archetypes on non-SVE2 hosts (reduces ISA stealth)"},
                "snapshot": {"type": "string", "description": "Optional source snapshot name for clone"},
                "country": {"type": "string", "description": "Optional ISO country code (e.g. US, GB, JP) to stage before first boot"},
                "noGoogleServices": {"type": "boolean"},
                "keepDeviceIdentity": {"type": "boolean"},
                "cpus": {"type": "number", "minimum": 1},
                "memoryMb": {"type": "integer", "minimum": 1024},
                "gpuMode": {"type": "string", "enum": ["auto", "drm", "guest"]},
                "dryRun": {"type": "boolean"},
            },
            required=["op"],
            project_scoped=True,
        ),
        _tool(
            "xenoid_up",
            "Converge and start the complete Xenoid clean-room Android runtime",
            {
                "skipBuild": {"type": "boolean", "description": "Validate and reuse existing build artifacts without compiling"},
                "dryRun": {"type": "boolean", "description": "Compute convergence plan without mutating runtime state"},
            },
        ),
        _tool("xenoid_stop", "Stop and retain the owned Android runtime container"),
        _tool("xenoid_status", "Observe runtime state, endpoints, drift, and recommended action"),
        _tool(
            "xenoid_doctor",
            "Run strictly observational host dependency and live runtime health checks",
            {
                "full": {"type": "boolean"},
                "requireRuntime": {"type": "boolean"},
            },
        ),
        # --- 2. Screen, UI & Logs (3) ---
        _tool(
            "xenoid_screenshot",
            "Capture one screen image (returned as a native MCP image block)",
            {
                "maxSize": {"type": "integer", "minimum": 64, "maximum": 3120},
                "format": {"type": "string", "enum": ["png", "jpeg"]},
                "quality": {"type": "integer", "minimum": 1, "maximum": 100},
            },
        ),
        _tool("xenoid_ui_dump", "Dump the live Android UI accessibility hierarchy without a persistent AccessibilityService"),
        _tool(
            "xenoid_logcat",
            "Read bounded Android logcat entries (optionally filtered by package, tag, and level)",
            {
                "package": {"type": "string"},
                "tag": {"type": "string"},
                "level": {"type": "string", "enum": list(_LOGCAT_LEVELS)},
                "lines": {"type": "integer", "minimum": 1, "maximum": _MAX_LOGCAT_READ_LINES},
            },
        ),
        # --- 3. Interactive UI, Input & Automation (3) ---
        _tool(
            "xenoid_ui_action",
            "Find, wait for, tap, long-press, scroll, or type text into a UI node matching selector",
            {
                "op": {"type": "string", "enum": sorted(_UI_ACTIONS)},
                "selector": _ui_selector_schema(),
                "text": {"type": "string", "description": "Required when op='inputText'"},
                "direction": {
                    "type": "string",
                    "enum": ["up", "down", "left", "right"],
                    "description": "Required when op='scroll'",
                },
                "durationMs": {
                    "type": "integer",
                    "minimum": 200,
                    "maximum": 15000,
                    "description": "Optional hold duration for op='longPress'",
                },
                "timeoutMs": {"type": "integer", "minimum": 0, "maximum": 30000},
            },
            required=["op"],
        ),
        _tool(
            "xenoid_input",
            "Inject low-level touch, swipe, long-press, pinch, key, or text input through the kernel uinput driver",
            {
                "op": {"type": "string", "enum": ["tap", "swipe", "longpress", "pinch", "key", "text"]},
                "x": {"type": "integer", "minimum": 0},
                "y": {"type": "integer", "minimum": 0},
                "x1": {"type": "integer", "minimum": 0},
                "y1": {"type": "integer", "minimum": 0},
                "x2": {"type": "integer", "minimum": 0},
                "y2": {"type": "integer", "minimum": 0},
                "cx": {"type": "integer", "minimum": 0},
                "cy": {"type": "integer", "minimum": 0},
                "startRadius": {"type": "integer", "minimum": 10, "maximum": 2000},
                "endRadius": {"type": "integer", "minimum": 10, "maximum": 2000},
                "durationMs": {"type": "integer", "minimum": 1, "maximum": 15000},
                "keyCode": {"type": "integer", "enum": sorted(_INPUT_KEY_CODES.values())},
                "text": {"type": "string", "minLength": 1, "maxLength": 2048},
            },
            required=["op"],
        ),
        _tool(
            "xenoid_automation_job",
            "List, inspect, start, or cancel bounded asynchronous JS automation jobs",
            {
                "op": {"type": "string", "enum": ["list", "status", "start", "cancel"]},
                "jobId": {"type": "string"},
                "name": {"type": "string"},
                "script": {"type": "string"},
                "timeoutMs": {"type": "integer", "minimum": 1000, "maximum": 1800000},
            },
            required=["op"],
        ),
        # --- 4. Applications (2) ---
        _tool(
            "xenoid_app_query",
            "List installed Android packages or inspect metadata for one package (excludes control daemon)",
            {
                "op": {"type": "string", "enum": ["list", "info"]},
                "scope": {"type": "string", "enum": ["third-party", "system", "all"]},
                "package": {"type": "string"},
            },
            required=["op"],
        ),
        _tool(
            "xenoid_app_control",
            "Install (local stdio), uninstall, launch, stop, clear data, or grant/revoke permissions for an app",
            {
                "op": {"type": "string", "enum": ["install", "uninstall", "launch", "stop", "clear", "grant", "revoke"]},
                "package": {"type": "string"},
                "component": {"type": "string", "description": "Package name or package/.Activity for launch"},
                "path": {"type": "string", "description": "Local APK path (local stdio only; remote callers use POST /v1/instances/<name>/apk)"},
                "splitPaths": {"type": "array", "items": {"type": "string"}},
                "keepData": {"type": "boolean"},
                "replace": {"type": "boolean"},
                "grantPermissions": {"type": "boolean"},
                "wait": {"type": "boolean"},
                "debug": {"type": "boolean"},
                "permission": {"type": "string"},
            },
            required=["op"],
        ),
        # --- 5. Identity, Environment, Snapshots & Fleet (8) ---
        _tool(
            "xenoid_device",
            "List archetypes, collect device identity, set a field, apply a local profile, or regenerate identity in-place",
            {
                "op": {"type": "string", "enum": ["archetypes", "collect", "set", "regenerate", "apply"]},
                "field": {"type": "string"},
                "value": {"type": "string"},
                "profilePath": {"type": "string", "description": "Local profile JSON path (local stdio only)"},
                "keepUnique": {"type": "boolean"},
                "instanceIdentity": {"type": "boolean"},
                "dryRun": {"type": "boolean"},
                "googleIdentityMode": {"type": "string", "enum": sorted(GOOGLE_IDENTITY_MODES)},
            },
            required=["op"],
        ),
        _tool(
            "xenoid_location",
            "List countries, check status, switch country/SIM/carrier, or set GNSS coordinates",
            {
                "op": {"type": "string", "enum": ["list", "status", "set_country", "set_coords"]},
                "country": {"type": "string"},
                "stage": {"type": "boolean", "description": "Persist country without converging immediately"},
                "check": {"type": "boolean"},
                "latitude": {"type": "number"},
                "longitude": {"type": "number"},
                "altitude": {"type": "number"},
                "accuracy": {"type": "number"},
            },
            required=["op"],
        ),
        _tool(
            "xenoid_proxy",
            "Inspect redacted proxy status, list/select nodes, toggle on/off, or clear proxy (credentials never pass through MCP)",
            {
                "op": {"type": "string", "enum": ["status", "list", "on", "off", "select", "clear"]},
                "check": {"type": "boolean"},
                "node": {"type": "string"},
                "discardUnreadableState": {"type": "boolean"},
            },
            required=["op"],
        ),
        _tool(
            "xenoid_camera",
            "Inspect virtual camera status, set rendering mode, clear media, or run Camera2 self-test",
            {
                "op": {"type": "string", "enum": ["status", "mode", "clear", "self_test"]},
                "mode": {"type": "string", "enum": ["naturalized", "faithful"]},
                "kind": {"type": "string", "enum": ["photo", "video", "all"]},
            },
            required=["op"],
        ),
        _tool(
            "xenoid_snapshot",
            "List, create, restore, or delete crash-safe Android data and identity snapshots",
            {
                "op": {"type": "string", "enum": ["list", "create", "restore", "delete"]},
                "name": {"type": "string"},
                "description": {"type": "string"},
            },
            required=["op"],
        ),
        _tool(
            "xenoid_fleet",
            "Run bounded multi-instance status, up, stop, location, automation script, or snapshot operations",
            {
                "op": {"type": "string", "enum": ["status", "up", "stop", "location", "run", "snapshot"]},
                "instances": {"type": "array", "items": {"type": "string"}},
                "allInstances": {"type": "boolean"},
                "concurrency": {"type": "integer", "minimum": 1, "maximum": MAX_CONCURRENCY},
                "skipBuild": {"type": "boolean"},
                "dryRun": {"type": "boolean"},
                "countryCode": {"type": "string"},
                "converge": {"type": "boolean"},
                "script": {"type": "string"},
                "name": {"type": "string"},
                "timeoutMs": {"type": "integer", "minimum": 1000, "maximum": 1800000},
                "operation": {"type": "string", "enum": ["create", "list", "restore", "delete"]},
                "snapshotName": {"type": "string"},
                "description": {"type": "string"},
            },
            required=["op"],
            project_scoped=True,
        ),
        _tool(
            "xenoid_network_shaping",
            "Inspect, apply, or clear zero-guest-footprint host tc netem network shaping profiles",
            {
                "op": {"type": "string", "enum": ["status", "profile", "clear"]},
                "profile": {"type": "string", "enum": list(_NETWORK_PROFILE_CHOICES)},
                "interface": {"type": "string"},
                "delayMs": {"type": "integer", "minimum": 0},
                "jitterMs": {"type": "integer", "minimum": 0},
                "lossPct": {"type": "number", "minimum": 0, "maximum": 100},
                "rateKbps": {"type": "integer", "minimum": 0},
                "burstBytes": {"type": "integer", "minimum": 0},
                "tbfLatencyMs": {"type": "integer", "minimum": 1},
                "offline": {"type": "boolean"},
            },
            required=["op"],
        ),
        _tool(
            "xenoid_google_services",
            "Inspect, enable, disable, or rollback the pinned Google Mobile Services runtime",
            {
                "op": {"type": "string", "enum": ["status", "enable", "disable", "rollback_store"]},
                "release": {"type": "string"},
                "requireRuntime": {"type": "boolean"},
            },
            required=["op"],
        ),
        # --- 6. Explicit Security Inspection & Root (3 + 1) ---
        _tool(
            "xenoid_inspect",
            "Check inspection cleanliness, manage reversible system CA overlay certs, or run full cleanup & restart",
            {
                "op": {"type": "string", "enum": ["status", "cleanup", "ca_list", "ca_install", "ca_clear"]},
                "certPath": {"type": "string", "description": "Local PEM certificate file path (local stdio only)"},
                "certPem": {"type": "string", "description": "Public X.509 PEM certificate text (no private keys)"},
                "cert": {"type": "string", "description": "Specific cert ID or SHA-256 to remove on ca_clear"},
                "propagateNamespaces": {"type": "boolean"},
                "restart": {"type": "boolean"},
            },
            required=["op"],
        ),
        _tool(
            "xenoid_frida",
            "Inspect, start, stop, or load a local script into opt-in Frida inspection session",
            {
                "op": {"type": "string", "enum": ["status", "start", "stop", "load_script"]},
                "port": {"type": "integer", "minimum": 1024, "maximum": 65535},
                "randomPort": {"type": "boolean"},
                "hostForward": {"type": "boolean"},
                "restart": {"type": "boolean"},
                "package": {"type": "string"},
                "scriptPath": {"type": "string", "description": "Local Frida JS path (local stdio only)"},
                "spawn": {"type": "boolean"},
                "oneshot": {"type": "boolean"},
            },
            required=["op"],
        ),
        _tool(
            "xenoid_capture",
            "Inspect, start, stop, or purge zero-guest-footprint host-side packet capture (PCAP)",
            {
                "op": {"type": "string", "enum": ["status", "start", "stop", "purge"]},
                "bpf": {"type": "string"},
                "interface": {"type": "string"},
                "durationSec": {"type": "integer", "minimum": 1, "maximum": MAX_CAPTURE_DURATION_SECONDS},
                "maxMb": {"type": "integer", "minimum": 1, "maximum": MAX_CAPTURE_MB},
                "captureId": {"type": "string"},
                "outPath": {"type": "string", "description": "Local PCAP output path (local stdio only)"},
                "purgeEngine": {"type": "boolean"},
            },
            required=["op"],
        ),
        _tool(
            "xenoid_root_exec",
            "Run a privileged shell command inside Android via the token-gated rootd helper",
            {
                "command": {"type": "string", "minLength": 1},
            },
            required=["command"],
        ),
    ]


_TOOL_CATALOG = tools()
_TOOL_NAMES = frozenset(entry["name"] for entry in _TOOL_CATALOG)


def _format_logcat_lines(entries: Any) -> list[str]:
    if not isinstance(entries, list):
        return []
    out: list[str] = []
    for item in entries:
        if isinstance(item, str):
            out.append(item)
        elif isinstance(item, Mapping):
            raw = item.get("raw")
            if isinstance(raw, str):
                out.append(raw)
            else:
                ts = str(item.get("timestamp") or "")
                lvl = str(item.get("level") or "?")
                tag = str(item.get("tag") or "")
                pid = item.get("pid")
                msg = str(item.get("message") or "")
                pid_s = f"({pid})" if isinstance(pid, int) else ""
                out.append(f"{ts} {lvl}/{tag}{pid_s}: {msg}".strip())
    return out


def text_result(data: Any) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": json.dumps(data, ensure_ascii=False, indent=2)}]}


def _image_result(raw: bytes, fmt: str) -> dict[str, Any]:
    if not isinstance(raw, bytes) or not raw:
        raise InstanceError("screenshot_failed", "empty screenshot payload")
    encoded = base64.b64encode(raw).decode("ascii")
    if len(encoded) > _MAX_IMAGE_CONTENT_BYTES:
        raise InstanceError("screenshot_too_large", "encoded screenshot exceeds 4 MiB")
    mime = "image/jpeg" if fmt == "jpeg" else "image/png"
    return {"content": [{"type": "image", "data": encoded, "mimeType": mime}]}


def _checked_ui_action(args: Mapping[str, Any]) -> str:
    op = args.get("op")
    if not isinstance(op, str) or op not in _UI_ACTIONS:
        raise InstanceError("invalid_request_schema", "unsupported ui_action op")
    return op


def _validated_ui_request(args: Mapping[str, Any]) -> dict[str, Any]:
    op = _checked_ui_action(args)
    selector = args.get("selector")
    clean_selector: Optional[dict[str, Any]] = None
    if selector is not None:
        if not isinstance(selector, Mapping) or not selector or (set(selector) - _UI_SELECTOR_KEYS):
            raise InstanceError("invalid_selector", "invalid UI selector")
        clean_selector = {}
        for k, v in selector.items():
            if k == "index":
                if type(v) is not int or v < 0:
                    raise InstanceError("invalid_selector", "selector index must be non-negative int")
                clean_selector[k] = v
            else:
                if not isinstance(v, str) or (k == "textContains" and not v):
                    raise InstanceError("invalid_selector", f"invalid selector field: {k}")
                clean_selector[k] = v
    if op != "scroll" and clean_selector is None:
        raise InstanceError("invalid_selector", "selector is required for this ui_action op")
    request: dict[str, Any] = {"op": op}
    if clean_selector is not None:
        request["selector"] = clean_selector
    if op == "scroll":
        direction = args.get("direction")
        if not isinstance(direction, str) or direction not in ("up", "down", "left", "right"):
            raise InstanceError("invalid_request", "scroll requires direction in up|down|left|right")
        request["direction"] = direction
    elif op == "longPress" and args.get("durationMs") is not None:
        duration_ms = args.get("durationMs")
        if type(duration_ms) is not int or not 200 <= duration_ms <= 15000:
            raise InstanceError("invalid_request", "durationMs must be 200..15000")
        request["durationMs"] = duration_ms
    elif op == "waitFor":
        timeout_ms = args.get("timeoutMs", 5000)
        if type(timeout_ms) is not int or not 0 <= timeout_ms <= 30000:
            raise InstanceError("invalid_request", "timeoutMs must be 0..30000")
        request["timeoutMs"] = timeout_ms
    elif op == "inputText":
        text = args.get("text")
        if not isinstance(text, str) or not 0 < len(text) <= 2048 or "\0" in text:
            raise InstanceError("invalid_request", "invalid inputText text")
        request["text"] = text
    return request


def _require_str(args: Mapping[str, Any], key: str, *, allow_empty: bool = False) -> str:
    val = args.get(key)
    if not isinstance(val, str) or (not allow_empty and not val.strip()) or "\0" in val:
        raise InstanceError("invalid_request_schema", f"invalid {key}")
    return val


def _require_int(args: Mapping[str, Any], key: str, *, minimum: Optional[int] = None, maximum: Optional[int] = None) -> int:
    val = args.get(key)
    if type(val) is not int:
        raise InstanceError("invalid_request_schema", f"invalid {key}")
    if minimum is not None and val < minimum:
        raise InstanceError("invalid_request_schema", f"{key} below minimum")
    if maximum is not None and val > maximum:
        raise InstanceError("invalid_request_schema", f"{key} above maximum")
    return val


def _opt_int(args: Mapping[str, Any], key: str, default: int, *, minimum: Optional[int] = None, maximum: Optional[int] = None) -> int:
    if key not in args or args[key] is None:
        return default
    return _require_int(args, key, minimum=minimum, maximum=maximum)


def _opt_bool(args: Mapping[str, Any], key: str, default: bool) -> bool:
    if key not in args or args[key] is None:
        return default
    val = args[key]
    if not isinstance(val, bool):
        raise InstanceError("invalid_request_schema", f"invalid boolean {key}")
    return val


def _call_instances_project_tool(
    project_root: Path,
    args: Mapping[str, Any],
    *,
    state_home: Optional[Path] = None,
) -> dict[str, Any]:
    op = _require_str(args, "op")
    if op == "list":
        return {"ok": True, "instances": list_instances(project_root=project_root, state_home=state_home)}
    if op in {"create", "clone"}:
        name = _require_str(args, "name")
        overrides: dict[str, Any] = {}
        if "cpus" in args and args["cpus"] is not None:
            overrides["cpus"] = args["cpus"]
        if "memoryMb" in args and args["memoryMb"] is not None:
            overrides["memory_mb"] = _require_int(args, "memoryMb", minimum=1024)
        if "gpuMode" in args and args["gpuMode"] is not None:
            overrides["gpu_mode"] = _require_str(args, "gpuMode")
        if args.get("archetype") is not None:
            try:
                arch = load_archetype(_require_str(args, "archetype"), project_root)
            except ArchetypeError as exc:
                raise InstanceError(exc.code, str(exc)) from exc
            allow_isa = _opt_bool(args, "allowIsaMismatch", False)
            if not host_isa_compatible(arch) and not allow_isa:
                raise InstanceError(
                    "archetype_isa_mismatch",
                    f"archetype '{arch.archetype_id}' requires ARMv9 SVE2 (not supported on this host); "
                    "pass allowIsaMismatch=true for non-stealth compatibility mode",
                )
            overrides["device_archetype"] = arch.archetype_id
            if allow_isa:
                overrides["allow_isa_mismatch"] = True
            overrides.setdefault("image", arch.base_image)
            overrides.setdefault("display_refresh_hz", arch.display_refresh_hz)
        if _opt_bool(args, "noGoogleServices", False):
            overrides["google_services_provider"] = PROVIDER_NONE
            overrides["google_services_release"] = PROVIDER_NONE
        staged_country: Optional[str] = None
        if args.get("country") is not None:
            try:
                staged_country = normalize_country(_require_str(args, "country"))
            except (CellularError, LocationError) as exc:
                raise InstanceError(exc.code, exc.code) from exc
        if op == "clone":
            source_name = _require_str(args, "source")
            src_ctx, src_cfg, src_lease = resolve_instance(
                source_name, project_root=project_root, state_home=state_home, migrate_legacy=False,
            )
            with instance_operation_lock(src_ctx.state_root):
                src_mgr = RuntimeManager(src_ctx, src_cfg, src_lease)
                src_mgr.operation_lock_held = True
                cloned = SnapshotStore(src_mgr, state_home=state_home).clone(
                    name,
                    source_snapshot=args.get("snapshot"),
                    keep_device_identity=_opt_bool(args, "keepDeviceIdentity", False),
                    overrides=overrides or None,
                )
            if staged_country is not None and cloned.get("ok") is True:
                dst_ctx, dst_cfg, _ = resolve_instance(
                    name, project_root=project_root, state_home=state_home, migrate_legacy=False,
                )
                loc = LocationStateStore(dst_ctx.state_root, dst_cfg.network_dns_servers)
                loc.ensure(dst_ctx.instance_id, staged_country)
                loc.set_desired(staged_country)
                cloned["stagedCountry"] = staged_country
            return cloned
        ctx, cfg, lease = initialize_instance(
            name,
            project_root=project_root,
            state_home=state_home,
            overrides=overrides or None,
        )
        if staged_country is not None:
            loc = LocationStateStore(ctx.state_root, cfg.network_dns_servers)
            loc.ensure(ctx.instance_id, staged_country)
            loc.set_desired(staged_country)
        res: dict[str, Any] = {"ok": True, "instance": ctx.public_dict(), "slot": lease.slot, "config": cfg}
        if staged_country is not None:
            res["stagedCountry"] = staged_country
        return res
    if op == "delete":
        name = _require_str(args, "name")
        dry_run = _opt_bool(args, "dryRun", False)
        ctx, cfg, lease = resolve_instance(name, project_root=project_root, state_home=state_home)
        with instance_operation_lock(ctx.state_root):
            mgr = RuntimeManager(ctx, cfg, lease)
            mgr.operation_lock_held = True
            engine = mgr.delete_owned_runtime(dry_run=dry_run)
            if engine.get("ok") is not True:
                return {"ok": False, "error": engine.get("error", "resource_conflict"), "instance": ctx.public_dict(), "engine": engine}
            if dry_run:
                return {"ok": True, "dryRun": True, "instance": ctx.public_dict(), "engine": engine}
            record = delete_instance_record(ctx)
            return {"ok": True, "dryRun": False, "instance": ctx.public_dict(), "engine": engine, "record": record}
    raise InstanceError("invalid_request_schema", f"unsupported instances op: {op}")


def call_fleet_tool(
    project_root: Path,
    args: Mapping[str, Any],
    *,
    state_home: Optional[Path] = None,
    allowed_instances: Optional[Sequence[str]] = None,
) -> dict[str, Any]:
    """Execute unified ``xenoid_fleet`` across authorized project instances."""
    action = _require_str(args, "op")
    if action not in _FLEET_ACTION_KEYS:
        raise InstanceError("invalid_request_schema", f"unsupported fleet op: {action}")
    allowed_keys = _FLEET_TARGET_KEYS | _FLEET_ACTION_KEYS[action] | {"op"}
    if set(args) - allowed_keys:
        raise InstanceError("invalid_request_schema", "unexpected fleet argument")
    concurrency = _opt_int(args, "concurrency", DEFAULT_CONCURRENCY, minimum=1, maximum=MAX_CONCURRENCY)
    all_instances = _opt_bool(args, "allInstances", False)
    raw_instances = args.get("instances")
    if raw_instances is not None:
        if not isinstance(raw_instances, list) or not all(isinstance(x, str) for x in raw_instances):
            raise InstanceError("invalid_request_schema", "instances must be list of strings")
        if len(raw_instances) > _MAX_FLEET_TARGETS:
            raise InstanceError("fleet_target_limit", "too many fleet targets")
    if allowed_instances is not None:
        target_list = list(allowed_instances)
        all_instances = False
    elif raw_instances is not None:
        if all_instances:
            raise InstanceError("ambiguous_targets", "specify either instances or allInstances=true, not both")
        if not raw_instances:
            raise InstanceError("no_targets_selected", "instances list must not be empty")
        target_list = list(raw_instances)
    elif all_instances or action == "status":
        target_list = None
        all_instances = True
    else:
        raise InstanceError(
            "no_targets_selected",
            f"mutating fleet op '{action}' requires explicit instances or allInstances=true",
        )

    fleet = FleetOrchestrator(
        project_root,
        state_home=state_home,
        concurrency=concurrency,
        executor_factory=_FleetUpExecutor,
        daemon_factory=_fleet_daemon_client,
        mutation_guard=None if _opt_bool(args, "dryRun", False) else _guard_fleet_mutation,
    )
    try:
        if action == "run":
            script = _require_str(args, "script")
            if len(script.encode("utf-8")) > MAX_INLINE_SCRIPT_BYTES:
                raise InstanceError("script_too_large", "script exceeds 512 KiB")
            result = fleet.run(
                script=script,
                name=str(args.get("name") or "inline.js"),
                instances=target_list,
                all_instances=all_instances,
            )
        else:
            kwargs: dict[str, Any] = {}
            if action == "up":
                kwargs["skip_build"] = _opt_bool(args, "skipBuild", False)
                kwargs["dry_run"] = _opt_bool(args, "dryRun", False)
            elif action == "location":
                kwargs["country_code"] = _require_str(args, "countryCode")
                kwargs["converge"] = _opt_bool(args, "converge", True)
            elif action == "snapshot":
                kwargs["operation"] = _require_str(args, "operation")
                if "snapshotName" in args and args["snapshotName"] is not None:
                    kwargs["name"] = _require_str(args, "snapshotName")
                if "description" in args and args["description"] is not None:
                    kwargs["description"] = str(args["description"])
            result = fleet.run_action(
                action,
                instances=target_list,
                all_instances=all_instances,
                **kwargs,
            )
    except FleetError as exc:
        result = exc.as_dict()
    return _public_fleet_result(result)


def _install_ca_from_pem(runtime: MCPRuntime, controller: ResearchController, pem_text: str, propagate: bool) -> dict[str, Any]:
    try:
        raw = pem_text.encode("ascii")
    except UnicodeEncodeError as exc:
        raise InstanceError("ca_cert_invalid", "certificate PEM must be ASCII") from exc
    if not raw or len(raw) > _MAX_CA_PEM_BYTES or b"\0" in raw:
        raise InstanceError("ca_cert_invalid", "certificate PEM exceeds size bounds")
    upper = pem_text.upper()
    if (
        "PRIVATE KEY" in upper
        or pem_text.count("-----BEGIN CERTIFICATE-----") != 1
        or pem_text.count("-----END CERTIFICATE-----") != 1
    ):
        raise InstanceError("ca_cert_invalid", "expected one public X.509 certificate PEM without private keys")
    uploads = runtime.context.state_root / "uploads"
    uploads.mkdir(parents=True, exist_ok=True, mode=0o700)
    info = uploads.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
        raise InstanceError("ca_cert_invalid", "unsafe uploads staging directory")
    os.chmod(uploads, 0o700)
    stage = uploads / f".ca-cert-{secrets.token_hex(12)}.pem"
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(stage, flags, 0o600)
        try:
            os.write(fd, raw)
            os.fsync(fd)
        finally:
            os.close(fd)
        return controller.ca_install(str(stage), propagate_namespaces=propagate)
    finally:
        try:
            stage.unlink()
        except OSError:
            pass


def call_tool(runtime: MCPRuntime, name: str, args: Mapping[str, Any]) -> dict[str, Any]:
    """Execute one of the 25 unified domain tools against a resolved/locked MCPRuntime."""
    if name not in _TOOL_NAMES:
        raise ValueError(f"unknown tool: {name}")
    mgr = runtime.manager
    ctx = runtime.context
    cfg = runtime.config
    lease = runtime.lease
    clean_args = {k: v for k, v in (args or {}).items() if k != "instance"}

    def rdc(timeout: float = 5.0) -> DaemonClient:
        forwarded = mgr.forward_daemon_port(timeout=timeout)
        if not isinstance(forwarded, dict) or forwarded.get("ok") is not True:
            raise InstanceError("daemon_unreachable", "daemon_unreachable")
        client = runtime.daemon
        transport = client.transport(timeout=timeout)
        if not isinstance(transport, dict) or transport.get("transportReady") is not True:
            raise InstanceError("daemon_unreachable", "daemon_unreachable")
        return client

    def edc(timeout: float = 30.0) -> DaemonClient:
        reconciled = mgr.reconcile_bootstrap()
        if (
            not isinstance(reconciled, dict)
            or reconciled.get("transportReady") is not True
            or reconciled.get("controlReady") is not True
        ):
            raise InstanceError("daemon_unreachable", "daemon_unreachable")
        client = runtime.daemon
        if type(client) is DaemonClient and timeout > client.timeout:
            client.timeout = float(timeout)
        return client

    def research(*, mutate: bool) -> ResearchController:
        cached: Optional[DaemonClient] = None

        def factory(timeout: float = 15.0) -> DaemonClient:
            nonlocal cached
            if cached is None:
                cached = edc(timeout) if mutate else rdc(timeout)
            return cached

        return ResearchController(mgr, daemon_factory=factory)

    def sanitize_research(res: Mapping[str, Any]) -> dict[str, Any]:
        return _sanitize_research_result(res, project_root=ctx.project_root, state_root=ctx.state_root)

    # --- Project-scoped tools ---
    if name == "xenoid_instances":
        return text_result(
            _call_instances_project_tool(
                ctx.project_root,
                clean_args,
                state_home=getattr(ctx, "registry_root", None),
            )
        )
    if name == "xenoid_fleet":
        return text_result(
            call_fleet_tool(
                ctx.project_root,
                clean_args,
                state_home=getattr(ctx, "registry_root", None),
            )
        )

    # --- Lifecycle & Health ---
    if name == "xenoid_status":
        return text_result(mgr.status())
    if name == "xenoid_doctor":
        return text_result(
            build_doctor_report(
                ctx,
                cfg,
                lease,
                full=_opt_bool(clean_args, "full", False),
                require_runtime=_opt_bool(clean_args, "requireRuntime", False),
            )
        )
    if name == "xenoid_stop":
        return text_result(mgr.stop())
    if name == "xenoid_up":
        dry_run = _opt_bool(clean_args, "dryRun", False)
        skip_build = _opt_bool(clean_args, "skipBuild", False)
        engine = (
            {"ok": mgr.engine_reachable(), "started": False, "error": "engine_unavailable"}
            if dry_run
            else mgr.ensure_engine_started()
        )
        if engine.get("ok") is not True:
            return text_result({"command": "up", "ok": False, "dryRun": dry_run, **engine})
        ns = SimpleNamespace(
            context=ctx,
            config=cfg,
            lease=lease,
            project_root=ctx.project_root,
            instance_name=ctx.instance_name,
            skip_build=skip_build,
            dry_run=dry_run,
            _operation_lock_held=True,
            google_identity_mode=None,
            operation_id=None,
        )
        if not dry_run:
            try:
                _prepare_google_assets_for_up(ns)
            except GoogleServicesError as exc:
                return text_result(exc.as_dict())
            clone = _complete_clone_identity_for_up(
                ns,
                mgr,
                lambda: ConvergenceExecutor(mgr).run(skip_build=skip_build, dry_run=False),
                lambda rns: _execute_device_regeneration(rns),
            )
            if clone is not None:
                return text_result(clone)
        try:
            regeneration = RegenerationJournal(ctx).load()
        except IdentityError as exc:
            return text_result(_regeneration_exception_result(ctx, exc))
        if regeneration is not None:
            return text_result(_regeneration_dry_run_result(regeneration) if dry_run else _execute_device_regeneration(ns))
        with command_timeout(UP_TIMEOUT_SECONDS):
            return text_result(ConvergenceExecutor(mgr).run(skip_build=skip_build, dry_run=dry_run))

    # --- Visual, UI & Logcat ---
    if name == "xenoid_screenshot":
        max_size = _opt_int(clean_args, "maxSize", 1080, minimum=64, maximum=3120)
        fmt = str(clean_args.get("format", "png"))
        if fmt not in ("png", "jpeg"):
            raise InstanceError("invalid_request_schema", "format must be png or jpeg")
        quality = _opt_int(clean_args, "quality", 85, minimum=1, maximum=100)
        return _image_result(rdc().screenshot(max_size, fmt, quality), fmt)
    if name == "xenoid_ui_dump":
        return text_result(rdc().ui_hierarchy())
    if name == "xenoid_logcat":
        pkg = clean_args.get("package")
        tag = clean_args.get("tag")
        level = str(clean_args.get("level", "V"))
        lines = _opt_int(clean_args, "lines", 200, minimum=1, maximum=_MAX_LOGCAT_READ_LINES)
        raw = research(mutate=False).logcat_read(package=pkg, tag=tag, min_level=level, lines=lines)
        sanitized = sanitize_research(raw)
        if isinstance(sanitized, dict) and "lines" not in sanitized:
            sanitized["lines"] = _format_logcat_lines(sanitized.get("entries"))
        return text_result(sanitized)

    # --- Interactive UI, Input & Automation ---
    if name == "xenoid_ui_action":
        req = _validated_ui_request(clean_args)
        read_only = req["op"] in _UI_READ_ACTIONS
        client = rdc() if read_only else edc()
        res = client.ui_action(req)
        if not read_only:
            res = _public_input_result(res)
        elif req["op"] == "waitFor" and res.get("ok") is True and res.get("node") is None:
            res = {"ok": False, "error": "ui_node_not_found"}
        return text_result(res)

    if name == "xenoid_input":
        op = _require_str(clean_args, "op")
        client = rdc()
        if op == "tap":
            res = client.tap(_require_int(clean_args, "x", minimum=0), _require_int(clean_args, "y", minimum=0))
        elif op == "swipe":
            res = client.swipe(
                _require_int(clean_args, "x1", minimum=0),
                _require_int(clean_args, "y1", minimum=0),
                _require_int(clean_args, "x2", minimum=0),
                _require_int(clean_args, "y2", minimum=0),
                _opt_int(clean_args, "durationMs", 300, minimum=1, maximum=15000),
            )
        elif op == "longpress":
            res = client.longpress(
                _require_int(clean_args, "x", minimum=0),
                _require_int(clean_args, "y", minimum=0),
                _opt_int(clean_args, "durationMs", 800, minimum=200, maximum=15000),
            )
        elif op == "pinch":
            sr = _require_int(clean_args, "startRadius", minimum=10, maximum=2000)
            er = _require_int(clean_args, "endRadius", minimum=10, maximum=2000)
            if sr == er:
                raise InstanceError("invalid_request", "startRadius and endRadius must differ")
            res = client.pinch(
                _require_int(clean_args, "cx", minimum=0),
                _require_int(clean_args, "cy", minimum=0),
                sr,
                er,
                _opt_int(clean_args, "durationMs", 400, minimum=50, maximum=15000),
            )
        elif op == "key":
            kc = _require_int(clean_args, "keyCode")
            if kc not in _INPUT_KEY_CODES.values():
                raise InstanceError("invalid_request", "unsupported keyCode")
            res = client.input_key(kc)
        elif op == "text":
            txt = _require_str(clean_args, "text")
            if len(txt) > 2048:
                raise InstanceError("invalid_request", "text exceeds 2048 chars")
            res = client.input_text(txt)
        else:
            raise InstanceError("invalid_request_schema", f"unsupported input op: {op}")
        return text_result(_public_input_result(res))

    if name == "xenoid_automation_job":
        op = _require_str(clean_args, "op")
        if op == "list":
            return text_result(rdc().automation_jobs())
        if op == "status":
            return text_result(rdc().automation_job_status(_require_str(clean_args, "jobId")))
        if op == "start":
            script = _require_str(clean_args, "script")
            if len(script.encode("utf-8")) > MAX_INLINE_SCRIPT_BYTES:
                raise InstanceError("script_too_large", "script exceeds 512 KiB")
            job_name = str(clean_args.get("name") or "inline.js")
            timeout_ms = _opt_int(clean_args, "timeoutMs", 1800000, minimum=1000, maximum=1800000)
            return text_result(edc().automation_job_start(job_name, script, timeout_ms))
        if op == "cancel":
            return text_result(edc().automation_job_cancel(_require_str(clean_args, "jobId")))
        raise InstanceError("invalid_request_schema", f"unsupported automation op: {op}")

    # --- Applications ---
    if name == "xenoid_app_query":
        op = _require_str(clean_args, "op")
        ctrl = research(mutate=False)
        if op == "list":
            scope = str(clean_args.get("scope", "third-party"))
            if scope not in ("third-party", "system", "all"):
                raise InstanceError("invalid_request_schema", "scope must be third-party, system, or all")
            return text_result(sanitize_research(ctrl.app_list(scope=scope)))
        if op == "info":
            pkg = _require_str(clean_args, "package")
            blocked = _check_not_protected_app_target(pkg)
            if blocked is not None:
                return text_result(blocked)
            return text_result(sanitize_research(ctrl.app_info(pkg)))
        raise InstanceError("invalid_request_schema", f"unsupported app_query op: {op}")

    if name == "xenoid_app_control":
        op = _require_str(clean_args, "op")
        ctrl = research(mutate=True)
        if op == "install":
            apk_path = _require_str(clean_args, "path")
            splits = tuple(str(x) for x in (clean_args.get("splitPaths") or ()))
            return text_result(
                sanitize_research(
                    ctrl.app_install(
                        apk_path,
                        split_paths=splits,
                        replace=_opt_bool(clean_args, "replace", True),
                        grant_permissions=_opt_bool(clean_args, "grantPermissions", False),
                    )
                )
            )
        if op == "launch":
            target = str(clean_args.get("component") or clean_args.get("package") or "").strip()
            if not target:
                raise InstanceError("invalid_request_schema", "launch requires component or package")
            blocked = _check_not_protected_app_target(target)
            if blocked is not None:
                return text_result(blocked)
            return text_result(
                sanitize_research(
                    ctrl.app_start(
                        target,
                        wait=_opt_bool(clean_args, "wait", False),
                        debug=_opt_bool(clean_args, "debug", False),
                    )
                )
            )
        pkg = _require_str(clean_args, "package")
        blocked = _check_not_protected_app_target(pkg)
        if blocked is not None:
            return text_result(blocked)
        if op == "uninstall":
            return text_result(sanitize_research(ctrl.app_uninstall(pkg, keep_data=_opt_bool(clean_args, "keepData", False))))
        if op == "stop":
            return text_result(sanitize_research(ctrl.app_stop(pkg)))
        if op == "clear":
            return text_result(sanitize_research(ctrl.app_clear(pkg)))
        if op == "grant":
            return text_result(sanitize_research(ctrl.app_grant(pkg, _require_str(clean_args, "permission"))))
        if op == "revoke":
            return text_result(sanitize_research(ctrl.app_revoke(pkg, _require_str(clean_args, "permission"))))
        raise InstanceError("invalid_request_schema", f"unsupported app_control op: {op}")

    # --- Device, Location, Proxy, Camera, Snapshot, Network, Google ---
    if name == "xenoid_device":
        op = _require_str(clean_args, "op")
        if op == "archetypes":
            return text_result({
                "ok": True,
                "default": DEFAULT_ARCHETYPE,
                "archetypes": [a.summary() for a in list_archetypes(ctx.project_root)],
            })
        if op == "collect":
            return text_result(rdc().collect_fingerprint())
        if op == "set":
            field_name = _require_str(clean_args, "field")
            value = _require_str(clean_args, "value", allow_empty=True)
            key = identity_field_key(field_name)
            if key is not None:
                validate_identity_value(key, value)
            result = edc().set_fingerprint_field(field_name, value)
            if key is not None and result.get("ok") is True:
                state = DeviceIdentityStore(ctx).update_field(field_name, value)
                result = {"ok": True, "daemon": result, "identity": public_identity_state(state)}
            return text_result(result)
        if op == "apply":
            profile = read_json_file(_require_str(clean_args, "profilePath"))
            keep_unique = _opt_bool(clean_args, "keepUnique", False)
            instance_identity = _opt_bool(clean_args, "instanceIdentity", False)
            client = edc()
            keep_existing = keep_unique and not instance_identity
            legacy_keep = keep_existing and DeviceIdentityStore(ctx).load() is None
            requested = (
                validate_instance_profile(client, profile)
                if legacy_keep
                else stage_instance_profile_apply(
                    ctx,
                    mgr,
                    client,
                    profile,
                    rotate_stable=not keep_unique and not instance_identity,
                )
            )
            if requested.get("ok") is not True:
                return text_result(requested)
            bootstrap = mgr.reconcile_bootstrap()
            if (
                not isinstance(bootstrap, dict)
                or bootstrap.get("transportReady") is not True
                or bootstrap.get("controlReady") is not True
            ):
                return text_result({
                    "ok": False,
                    "error": _bootstrap_error(bootstrap),
                    "bootstrap": bootstrap,
                })
            if legacy_keep:
                return text_result(client.apply_fingerprint(profile, regenerate_unique=False))
            result = converge_instance_identity(ctx, mgr, client, profile)
            if result.get("ok") is True:
                result["rotated"] = requested["rotated"]
                result["adopted"] = requested["adopted"]
            return text_result(result)
        if op == "regenerate":
            dry_run = _opt_bool(clean_args, "dryRun", False)
            mode = clean_args.get("googleIdentityMode")
            if mode is not None and mode not in GOOGLE_IDENTITY_MODES:
                raise InstanceError("invalid_request_schema", "invalid googleIdentityMode")
            try:
                if dry_run:
                    return text_result(_regeneration_dry_run_result(RegenerationJournal(ctx).load()))
                ns = SimpleNamespace(
                    context=ctx,
                    config=cfg,
                    lease=lease,
                    project_root=ctx.project_root,
                    instance_name=ctx.instance_name,
                    google_identity_mode=mode,
                    operation_id=None,
                    _operation_lock_held=True,
                )
                return text_result(_execute_device_regeneration(ns))
            except (IdentityError, InstanceError, LocationError, StorageError) as exc:
                return text_result(_regeneration_exception_result(ctx, exc))
        raise InstanceError("invalid_request_schema", f"unsupported device op: {op}")

    if name == "xenoid_location":
        op = _require_str(clean_args, "op")
        store = LocationStateStore(ctx.state_root, cfg.network_dns_servers)
        if op == "list":
            try:
                state = store.load()
            except LocationError:
                state = None
            active = state.get("active") if isinstance(state, Mapping) else None
            return text_result({
                "ok": True,
                "defaultCountry": DEFAULT_COUNTRY,
                "desiredCountry": state.get("desiredCountry") if isinstance(state, Mapping) else None,
                "activeCountry": active.get("country") if isinstance(active, Mapping) else None,
                "countries": supported_countries(),
            })
        if op == "status":
            try:
                state = store.load()
                host = public_summary(state)
                cid = mgr.location_runtime_container_id()
                epoch = location_runtime_epoch(cid) if cid else ""
                android: dict[str, Any] = {"ok": False, "error": "runtime_not_running"}
                if epoch:
                    try:
                        android = masked_android_status(rdc().location_status())
                    except Exception:
                        android = {"ok": False, "error": "daemon_unreachable"}
                checked = True
                if _opt_bool(clean_args, "check", False):
                    active = state.get("active") if isinstance(state, Mapping) else None
                    checked = bool(
                        isinstance(active, Mapping)
                        and android.get("ok") is True
                        and android.get("state") == "active"
                        and android.get("profileDigest") == active.get("profileDigest")
                        and epoch
                        and android.get("runtimeEpoch") == epoch
                    )
                return text_result({"ok": bool(checked), "host": host, "android": android})
            except (CellularError, LocationError) as exc:
                return text_result(_location_failure(exc.code))
        if op == "set_country":
            try:
                target = normalize_country(_require_str(clean_args, "country"))
                store.ensure(ctx.instance_id, target)
                store.set_desired(target)
                stage_only = _opt_bool(clean_args, "stage", False)
                if stage_only or mgr.location_runtime_container_id() is None:
                    return text_result({
                        "ok": True,
                        "pending": True,
                        "staged": stage_only,
                        "host": public_summary(store.load()),
                    })
                with command_timeout(UP_TIMEOUT_SECONDS):
                    converged = ConvergenceExecutor(mgr).run(skip_build=True)
                res: dict[str, Any] = {
                    "ok": converged.get("ok") is True,
                    "identity": public_summary(store.load()),
                    "convergence": converged,
                }
                if not res["ok"]:
                    res["error"] = str(converged.get("error") or "location_convergence_failed")
                return text_result(res)
            except (CellularError, LocationError) as exc:
                return text_result(_location_failure(exc.code))
        if op == "set_coords":
            lat = clean_args.get("latitude")
            lon = clean_args.get("longitude")
            if not isinstance(lat, (int, float)) or isinstance(lat, bool) or not isinstance(lon, (int, float)) or isinstance(lon, bool):
                raise InstanceError("invalid_request_schema", "latitude and longitude must be numbers")
            ns = SimpleNamespace(
                context=ctx,
                latitude=float(lat),
                longitude=float(lon),
                altitude=float(clean_args.get("altitude", 0.0)),
                accuracy=float(clean_args.get("accuracy", 5.0)),
            )
            return text_result(_location_set_coords_result(ns, mgr, lambda: edc()))
        raise InstanceError("invalid_request_schema", f"unsupported location op: {op}")

    if name == "xenoid_proxy":
        op = _require_str(clean_args, "op")
        read_only = op in {"status", "list"} and not _opt_bool(clean_args, "check", False)
        client = rdc() if read_only else edc()
        controller = ProxyController(ctx, cfg, lease, mgr, client)
        if op == "status":
            return text_result(_sanitize_proxy_result(controller.status(check=_opt_bool(clean_args, "check", False))))
        if op == "list":
            # Strictly read-only observation (never converge/quarantine under read scope).
            res = _sanitize_proxy_result(controller.status(check=False))
            report = res.get("report") if isinstance(res.get("report"), Mapping) else {}
            nodes = [n for n in (report.get("nodes") or []) if isinstance(n, str)]
            return text_result({
                "ok": bool(res.get("ok", True)),
                "nodeCount": int(report.get("nodeCount") or len(nodes)),
                "selectedNode": str(report.get("selectedNode") or ""),
                "nodes": nodes,
            })
        if op == "on":
            return text_result(_sanitize_proxy_result(controller.set_enabled(True)))
        if op == "off":
            return text_result(_sanitize_proxy_result(controller.set_enabled(False)))
        if op == "select":
            return text_result(_sanitize_proxy_result(controller.select(_require_str(clean_args, "node"))))
        if op == "clear":
            return text_result(_sanitize_proxy_result(controller.clear(discard_unreadable_state=_opt_bool(clean_args, "discardUnreadableState", False))))
        raise InstanceError("invalid_request_schema", f"unsupported proxy op: {op}")

    if name == "xenoid_camera":
        op = _require_str(clean_args, "op")
        if op == "status":
            return text_result(_sanitize_camera_result(rdc().camera_status()))
        if op == "mode":
            mode = _require_str(clean_args, "mode")
            if mode not in ("naturalized", "faithful"):
                raise InstanceError("invalid_request_schema", "mode must be naturalized or faithful")
            return text_result(_sanitize_camera_result(edc().camera_settings(mode)))
        if op == "clear":
            kind = _require_str(clean_args, "kind")
            if kind not in ("photo", "video", "all"):
                raise InstanceError("invalid_request_schema", "kind must be photo, video, or all")
            return text_result(_sanitize_camera_result(edc().camera_clear(kind)))
        if op == "self_test":
            client = edc()
            started = _start_camera_self_test(mgr, client)
            if started.get("ok") is not True:
                return text_result(_sanitize_camera_result(started))
            run_id = started["runId"]
            deadline = time.monotonic() + 90.0
            while time.monotonic() < deadline:
                status = client.camera_self_test_status(timeout=min(5.0, max(0.5, deadline - time.monotonic())))
                if isinstance(status, dict) and status.get("runId") == run_id and status.get("state") in {"success", "error"}:
                    return text_result(_sanitize_camera_result(status))
                time.sleep(0.5)
            return text_result({"ok": False, "runId": run_id, "state": "error", "error": "camera self-test timed out"})
        raise InstanceError("invalid_request_schema", f"unsupported camera op: {op}")

    if name == "xenoid_snapshot":
        op = _require_str(clean_args, "op")
        store = SnapshotStore(mgr)
        if op == "list":
            return text_result(store.list())
        snap_name = _require_str(clean_args, "name")
        if op == "create":
            return text_result(store.create(snap_name, description=str(clean_args.get("description") or "")))
        if op == "restore":
            return text_result(store.restore(snap_name))
        if op == "delete":
            return text_result(store.delete(snap_name))
        raise InstanceError("invalid_request_schema", f"unsupported snapshot op: {op}")

    if name == "xenoid_network_shaping":
        op = _require_str(clean_args, "op")
        iface = str(clean_args.get("interface") or "auto")
        if op == "status":
            return text_result(sanitize_research(research(mutate=False).network_shape_status(interface=iface)))
        ctrl = research(mutate=True)
        if op == "clear":
            return text_result(sanitize_research(ctrl.network_shape_clear(interface=iface)))
        if op == "profile":
            profile = _require_str(clean_args, "profile")
            return text_result(
                sanitize_research(
                    ctrl.network_shape_apply(
                        profile,
                        interface=iface,
                        delay_ms=_opt_int(clean_args, "delayMs", 0, minimum=0),
                        jitter_ms=_opt_int(clean_args, "jitterMs", 0, minimum=0),
                        loss_pct=float(clean_args.get("lossPct", 0.0)),
                        rate_kbps=_opt_int(clean_args, "rateKbps", 0, minimum=0),
                        burst_bytes=_opt_int(clean_args, "burstBytes", 0, minimum=0),
                        tbf_latency_ms=_opt_int(clean_args, "tbfLatencyMs", 400, minimum=1),
                        offline=_opt_bool(clean_args, "offline", False),
                    )
                )
            )
        raise InstanceError("invalid_request_schema", f"unsupported network_shaping op: {op}")

    if name == "xenoid_google_services":
        op = _require_str(clean_args, "op")
        if op == "status":
            return text_result(mgr.google_services_status(require_runtime=_opt_bool(clean_args, "requireRuntime", False)))
        if op == "rollback_store":
            return text_result(mgr.rollback_google_play_store())
        ns = SimpleNamespace(
            context=ctx,
            config=cfg,
            lease=lease,
            release=str(clean_args.get("release") or MICROG_PLAY_RELEASE),
            _operation_lock_held=True,
        )
        if op == "enable":
            return text_result(_google_services_enable_result(ns))
        if op == "disable":
            return text_result(_google_services_disable_result(ns))
        raise InstanceError("invalid_request_schema", f"unsupported google_services op: {op}")

    # --- Explicit Security Inspection & Root ---
    if name == "xenoid_inspect":
        op = _require_str(clean_args, "op")
        if op == "status":
            return text_result(sanitize_research(_inspect_status(research(mutate=False))))
        if op == "ca_list":
            return text_result(sanitize_research(research(mutate=False).ca_list()))
        ctrl = research(mutate=True)
        if op == "cleanup":
            return text_result(sanitize_research(_inspect_cleanup(ctrl)))
        if op == "ca_install":
            propagate = _opt_bool(clean_args, "propagateNamespaces", True)
            if clean_args.get("certPem") is not None:
                return text_result(sanitize_research(_install_ca_from_pem(runtime, ctrl, _require_str(clean_args, "certPem"), propagate)))
            return text_result(sanitize_research(ctrl.ca_install(_require_str(clean_args, "certPath"), propagate_namespaces=propagate)))
        if op == "ca_clear":
            if clean_args.get("cert"):
                return text_result(sanitize_research(ctrl.ca_remove(_require_str(clean_args, "cert"), rollback_if_empty=True)))
            return text_result(sanitize_research(ctrl.ca_rollback(restart_runtime=_opt_bool(clean_args, "restart", False))))
        raise InstanceError("invalid_request_schema", f"unsupported inspect op: {op}")

    if name == "xenoid_frida":
        op = _require_str(clean_args, "op")
        if op == "status":
            return text_result(sanitize_research(research(mutate=False).frida_session_status()))
        ctrl = research(mutate=True)
        if op == "start":
            port = clean_args.get("port")
            if port is not None and type(port) is not int:
                raise InstanceError("invalid_request_schema", "port must be integer")
            return text_result(
                sanitize_research(
                    ctrl.frida_session_start(
                        opt_in=True,
                        port=port,
                        random_port=_opt_bool(clean_args, "randomPort", False),
                        host_forward=_opt_bool(clean_args, "hostForward", True),
                    )
                )
            )
        if op == "stop":
            return text_result(sanitize_research(_frida_stop_with_research(ctrl, restart=_opt_bool(clean_args, "restart", False))))
        if op == "load_script":
            return text_result(
                mgr.load_frida_script(
                    _require_str(clean_args, "package"),
                    _require_str(clean_args, "scriptPath"),
                    spawn=_opt_bool(clean_args, "spawn", False),
                    oneshot=_opt_bool(clean_args, "oneshot", False),
                )
            )
        raise InstanceError("invalid_request_schema", f"unsupported frida op: {op}")

    if name == "xenoid_capture":
        op = _require_str(clean_args, "op")
        if op == "status":
            res = sanitize_research(research(mutate=False).capture_status())
            if isinstance(res, dict) and "active" not in res:
                res["active"] = bool(res.get("running") or res.get("state") == "running")
            return text_result(res)
        ctrl = research(mutate=True)
        if op == "start":
            return text_result(
                sanitize_research(
                    ctrl.capture_start(
                        interface=str(clean_args.get("interface") or "auto"),
                        duration_sec=_opt_int(clean_args, "durationSec", 60, minimum=1, maximum=MAX_CAPTURE_DURATION_SECONDS),
                        max_mb=_opt_int(clean_args, "maxMb", 64, minimum=1, maximum=MAX_CAPTURE_MB),
                        bpf=str(clean_args.get("bpf") or ""),
                    )
                )
            )
        if op == "stop":
            return text_result(
                sanitize_research(
                    ctrl.capture_stop(
                        capture_id=clean_args.get("captureId"),
                        out_path=clean_args.get("outPath"),
                        purge_engine=_opt_bool(clean_args, "purgeEngine", False),
                    )
                )
            )
        if op == "purge":
            return text_result(sanitize_research(ctrl.capture_purge(capture_id=clean_args.get("captureId"))))
        raise InstanceError("invalid_request_schema", f"unsupported capture op: {op}")

    if name == "xenoid_root_exec":
        return text_result(edc().root_exec(_require_str(clean_args, "command")))

    raise ValueError(f"unknown tool: {name}")


def _is_read_only_call(name: str, arguments: Mapping[str, Any]) -> bool:
    if name in {"xenoid_status", "xenoid_doctor", "xenoid_screenshot", "xenoid_ui_dump", "xenoid_logcat", "xenoid_app_query"}:
        return True
    op = arguments.get("op")
    if name == "xenoid_ui_action":
        return op in _UI_READ_ACTIONS
    if name == "xenoid_automation_job":
        return op in {"list", "status"}
    if name == "xenoid_device":
        return op in {"collect", "archetypes"} or (op == "regenerate" and bool(arguments.get("dryRun", False)))
    if name == "xenoid_location":
        return op in {"list", "status"}
    if name == "xenoid_proxy":
        return op in {"status", "list"} and not bool(arguments.get("check", False))
    if name == "xenoid_camera":
        return op == "status"
    if name == "xenoid_snapshot":
        return op == "list"
    if name == "xenoid_network_shaping":
        return op == "status"
    if name == "xenoid_google_services":
        return op == "status"
    if name == "xenoid_inspect":
        return op in {"status", "ca_list"}
    if name == "xenoid_frida":
        return op == "status"
    if name == "xenoid_capture":
        return op == "status"
    if name == "xenoid_up":
        return bool(arguments.get("dryRun", False))
    return False


def _refresh_stdio_runtime(
    runtime: Optional[MCPRuntime],
    *,
    instance_name: Optional[str] = None,
    project_root: Optional[Path] = None,
) -> MCPRuntime:
    resolved_project = (
        runtime.context.project_root
        if runtime is not None
        else (project_root or resolve_project_root())
    )
    resolved_name = (
        select_instance_name(instance_name)
        if instance_name is not None
        else (runtime.context.instance_name if runtime is not None else select_instance_name(None))
    )
    state_home = getattr(runtime.context, "registry_root", None) if runtime is not None else None
    context, config, lease = resolve_instance(
        resolved_name,
        project_root=resolved_project,
        state_home=state_home,
    )
    manager = RuntimeManager(context, config, lease)
    daemon = DaemonClient(context, lease, manager.docker_base_cmd())
    return MCPRuntime(
        context,
        config,
        lease,
        manager,
        daemon,
        operation_lock_timeout_seconds=runtime.operation_lock_timeout_seconds if runtime is not None else None,
    )


def _call_stdio_tool(
    runtime: Optional[MCPRuntime],
    name: str,
    arguments: dict[str, Any],
    cancellation: Event | None = None,
    *,
    project_root: Optional[Path] = None,
) -> Any:
    if name not in _TOOL_NAMES:
        raise ValueError(f"unknown tool: {name}")
    resolved_project = (
        runtime.context.project_root
        if runtime is not None
        else (project_root or resolve_project_root())
    )
    state_home = getattr(runtime.context, "registry_root", None) if runtime is not None else None
    if name == "xenoid_instances":
        return text_result(_call_instances_project_tool(resolved_project, arguments, state_home=state_home))
    if name == "xenoid_fleet":
        return text_result(call_fleet_tool(resolved_project, arguments, state_home=state_home))

    requested_instance = arguments.get("instance")
    if requested_instance is not None and not isinstance(requested_instance, str):
        raise InstanceError("invalid_request_schema", "instance must be a string")

    initial = _refresh_stdio_runtime(runtime, instance_name=requested_instance, project_root=resolved_project)
    if (
        runtime is not None
        and requested_instance is None
        and initial.context.instance_id != runtime.context.instance_id
    ):
        raise InstanceError("instance_identity_mismatch", "configured MCP instance identity changed")
    initial.manager.cancellation_event = cancellation

    if _is_read_only_call(name, arguments):
        return call_tool(initial, name, arguments)

    with instance_operation_lock(initial.context.state_root):
        current = _refresh_stdio_runtime(initial)
        current.manager.cancellation_event = cancellation
        if current.context.instance_id != initial.context.instance_id:
            raise InstanceError("instance_identity_mismatch", "instance identity changed during an operation")
        locked = replace(current, operation_lock_held=True)
        locked.manager.cancellation_event = cancellation
        locked.manager.operation_lock_held = True
        op = arguments.get("op")
        is_regeneration = name == "xenoid_device" and op == "regenerate"
        is_snapshot_mutation = name == "xenoid_snapshot" and op in {"create", "restore", "delete"}
        if name != "xenoid_up" and not is_regeneration:
            if not is_snapshot_mutation and not bool(arguments.get("dryRun", False)):
                SnapshotStore.assert_runtime_mutation_allowed(locked.manager)
            try:
                regeneration = RegenerationJournal(locked.context).load()
            except IdentityError as exc:
                return text_result(exc.as_dict())
            if regeneration is not None:
                return text_result({
                    "ok": False,
                    "error": "device_regeneration_pending",
                    "phase": regeneration["phase"],
                })
        if not bool(arguments.get("dryRun", False)):
            locked.manager.migrate_legacy_token_state()
        return call_tool(locked, name, arguments)


def respond(id_: Any, result: Any = None, error: Optional[dict[str, Any]] = None) -> None:
    payload: dict[str, Any] = {"jsonrpc": "2.0", "id": id_}
    if error is not None:
        payload["error"] = error
    else:
        payload["result"] = result
    line = json.dumps(payload, ensure_ascii=False) + "\n"
    with _RESPONSE_LOCK:
        sys.stdout.write(line)
        sys.stdout.flush()


def _negotiate_protocol_version(params: Any) -> str:
    requested = params.get("protocolVersion") if isinstance(params, Mapping) else None
    if isinstance(requested, str) and requested in STDIO_PROTOCOL_VERSIONS:
        return requested
    return DEFAULT_STDIO_PROTOCOL_VERSION


def handle(
    runtime: Optional[MCPRuntime],
    req: dict[str, Any],
    *,
    project_root: Optional[Path] = None,
) -> None:
    method = req.get("method")
    id_ = req.get("id")
    if method == "initialize":
        respond(
            id_,
            {
                "protocolVersion": _negotiate_protocol_version(req.get("params")),
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "xenoid", "version": __version__},
                "instructions": (
                    "Xenoid clean-room ARM64 Android runtime MCP. Call xenoid_instances(op='list') "
                    "to see available instances, xenoid_up to start/converge an instance, and "
                    "xenoid_screenshot / xenoid_ui_dump / xenoid_ui_action / xenoid_input to drive apps."
                ),
            },
        )
    elif method == "notifications/initialized":
        return
    elif method == "ping":
        respond(id_, {})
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
                    project_root=project_root,
                ),
            )
        except InstanceError as exc:
            respond(id_, error={"code": -32000, "message": exc.code, "data": exc.as_dict()})
        except Exception as exc:
            respond(id_, error={"code": -32000, "message": str(exc)})
    else:
        respond(id_, error={"code": -32601, "message": f"method not found: {method}"})


def main() -> int:
    # Lazy resolution: never crash before MCP `initialize` even if `default` is not initialized yet.
    project_root = resolve_project_root()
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
                    None,
                    name,
                    arguments,
                    cancellation,
                    project_root=project_root,
                ),
            )
        except InstanceError as exc:
            respond(request_id, error={"code": -32000, "message": exc.code, "data": exc.as_dict()})
        except Exception as exc:
            respond(request_id, error={"code": -32000, "message": str(exc)})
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
                        respond(request_id, error={"code": -32600, "message": "invalid request id"})
                        continue
                    params = request.get("params")
                    params = params if isinstance(params, dict) else {}
                    name = params.get("name")
                    arguments = params.get("arguments")
                    if not isinstance(name, str) or not isinstance(arguments or {}, dict):
                        respond(request_id, error={"code": -32602, "message": "invalid tool arguments"})
                        continue
                    cancellation = Event()
                    with pending_lock:
                        if request_id in pending:
                            respond(request_id, error={"code": -32600, "message": "duplicate request id"})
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
                    request_id = params.get("requestId") if isinstance(params, dict) else None
                    with pending_lock:
                        operation = pending.get(request_id)
                    if operation is not None:
                        operation[1].set()
                        operation[0].cancel()
                    continue
                handle(None, request, project_root=project_root)
            except Exception as exc:
                respond(None, error={"code": -32700, "message": str(exc)})
    finally:
        with pending_lock:
            operations = list(pending.values())
        for _, cancellation in operations:
            cancellation.set()
        executor.shutdown(wait=True, cancel_futures=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
