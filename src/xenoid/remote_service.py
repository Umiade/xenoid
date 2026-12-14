from __future__ import annotations

import argparse
import base64
import binascii
import fcntl
import hashlib
import hmac
import ipaddress
import json
import math
import os
import re
import secrets
import socket
import ssl
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import webbrowser
from collections import OrderedDict, deque
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping, Optional, Sequence, Union
from urllib.parse import parse_qsl, urlsplit

from . import __version__
from .backend import RuntimeManager
from .config import (
    INSTANCE_NAME_RE,
    InstanceContext,
    InstanceError,
    delete_instance_record,
    initialize_instance,
    list_instances,
    resolve_instance,
    resolve_project_root,
    validate_instance_name,
)
from .cellular import CellularError
from .daemon_client import PROXY_MAX_SOURCE_BYTES, DaemonClient
from .device_identity import IdentityError, RegenerationJournal
from .fleet import FLEET_SCHEMA
from .google_services import PROVIDER_NONE
from .location import LocationError, LocationStateStore, normalize_country
from .mcp_server import (
    MCPRuntime,
    call_tool,
    call_fleet_tool,
    tools as local_tools,
)
from .operation_lock import instance_operation_lock as shared_operation_lock
from .proxy_controller import ProxyController
from .research import ResearchController, ResearchError
from .snapshots import SnapshotError, SnapshotStore
from .util import command_timeout, which


PROTOCOL_VERSION = "2025-06-18"
SUPPORTED_PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
SERVER_INFO = {"name": "xenoid-service", "version": __version__}
ACCESS_SCHEMA_VERSION = 1
MAX_REQUEST_BYTES = 1024 * 1024
DEFAULT_REQUESTS_PER_MINUTE = 120
DEFAULT_CONSOLE_REQUESTS_PER_MINUTE = 600
DEFAULT_MAX_CONCURRENCY = 8
DEFAULT_CONSOLE_MAX_CONCURRENCY = 16
DEFAULT_MAX_STREAMS = 32
TOKEN_PREFIX = "xnd_"

MAX_APK_UPLOAD_BYTES = 1024 * 1024 * 1024
MAX_CAMERA_PHOTO_UPLOAD_BYTES = 64 * 1024 * 1024
MAX_CAMERA_VIDEO_UPLOAD_BYTES = 1024 * 1024 * 1024
MAX_PROXY_JSON_BYTES = PROXY_MAX_SOURCE_BYTES + 4096
MAX_SCREENSHOT_BYTES = 4 * 1024 * 1024
MAX_CAPTURE_DOWNLOAD_BYTES = 128 * 1024 * 1024
MAX_AUTOMATION_SCRIPT_BYTES = 512 * 1024
MAX_REMOTE_LOGCAT_LINES = 2000
UPLOAD_CHUNK_BYTES = 1024 * 1024
_PCAP_MAGICS = (
    b"\xd4\xc3\xb2\xa1",
    b"\xa1\xb2\xc3\xd4",
    b"\x4d\x3c\xb2\xa1",
    b"\xa1\xb2\x3c\x4d",
    b"\x0a\x0d\x0d\x0a",
)
_LOGCAT_LEVELS = frozenset({"V", "D", "I", "W", "E", "F"})

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
WS_PROTOCOL_VERSION = "xenoid.v1"
WS_TOKEN_PROTOCOL_PREFIX = "xenoid.token."
WS_MAX_CONTROL_MESSAGE_BYTES = 64 * 1024
WS_MAX_CONTROL_FRAME_PAYLOAD = 125
WS_STREAM_IO_TIMEOUT_SECONDS = 1.0
WS_STREAM_IDLE_TIMEOUT_SECONDS = 45.0
WS_STREAM_AUTH_REVALIDATE_SECONDS = 1.0

XNDS_MAGIC = b"XNDS"
XNDS_HEADER_BYTES = 20
XNDS_MAX_PAYLOAD_BYTES = 4 * 1024 * 1024
XNDS_VALID_FRAME_TYPES = frozenset({1, 2, 3, 4, 5, 6})

WEB_UI_CSP = (
    "default-src 'self'; "
    "img-src 'self' blob: data:; "
    "media-src 'self' blob:; "
    "connect-src 'self' ws: wss:; "
    "frame-ancestors 'none'"
)
_WEB_ASSET_ROOT = Path(__file__).resolve().parent / "web"
_WEB_ASSETS: dict[str, tuple[str, str]] = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "application/javascript; charset=utf-8"),
    "/styles.css": ("styles.css", "text/css; charset=utf-8"),
}
_WEB_ASSET_MAX_BYTES = 4 * 1024 * 1024

_TOKEN_NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
_HOST_RE = re.compile(r"^(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\])(?::[0-9]{1,5})?$")
_BASE64_SENTINEL_RE = re.compile(r"^=\?base64\?([A-Za-z0-9+/]*={0,2})\?=$")
_JOB_ID_RE = re.compile(r"^[0-9a-f]{32}$")
_SNAPSHOT_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}$")
_APK_GUEST_STAGE_RE = re.compile(r"^/data/local/tmp/\.apk-upload-[0-9a-f]{32}\.apk$")
_KNOWN_SCOPES = frozenset({"read", "control", "root", "inspect", "admin"})

_REMOTE_INSTANCE_OVERRIDE_FIELDS = frozenset(
    {
        "gpu_mode",
        "display_refresh_hz",
        "memory_mb",
        "cpus",
        "shm_size_mb",
        "pids_limit",
        "google_services_provider",
        "google_services_release",
    }
)
_REMOTE_FLEET_ACTIONS = frozenset(
    {"status", "up", "stop", "location", "run", "snapshot"}
)
_PROJECT_SCOPED_TOOLS = frozenset({"xenoid_instances", "xenoid_fleet"})
_PROXY_ENDPOINT_SCHEMES = frozenset({"http", "https", "socks5", "socks5h"})
_PROXY_URI_SCHEMES = frozenset(
    {
        "anytls",
        "hysteria",
        "hysteria2",
        "http",
        "https",
        "hy2",
        "mierus",
        "shadowsocks",
        "socks",
        "socks5",
        "socks5h",
        "ss",
        "ssr",
        "trojan",
        "tuic",
        "vless",
        "vmess",
    }
)
_PROXY_CLASH_KEYS = frozenset({"proxies", "proxy-groups", "proxy-providers"})
_LINUX_KEYCODES: dict[str, int] = {
    "KEY_POWER": 116,
    "KEY_VOLUMEUP": 115,
    "KEY_VOLUMEDOWN": 114,
    "KEY_BACK": 158,
    "KEY_HOMEPAGE": 172,
    "KEY_APPSELECT": 580,
    "KEY_ENTER": 28,
    "KEY_BACKSPACE": 14,
}


@dataclass(frozen=True)
class OpPolicy:
    scope: str
    mutating: bool
    destructive: bool = False


@dataclass(frozen=True)
class RemoteToolPolicy:
    scope: str
    mutating: bool
    destructive: bool = False
    schema_properties: Optional[frozenset[str]] = None
    op_policies: Optional[Mapping[str, OpPolicy]] = None
    project_scoped: bool = False

    def allowed_ops(self, grant: "AccessGrant") -> Optional[list[str]]:
        if not self.op_policies:
            return None
        return [
            op
            for op, op_pol in self.op_policies.items()
            if grant.permits_scope(op_pol.scope)
        ]

    def effective_for_args(self, arguments: Mapping[str, Any]) -> OpPolicy:
        if self.op_policies:
            op = arguments.get("op")
            if isinstance(op, str) and op in self.op_policies:
                return self.op_policies[op]
        return OpPolicy(self.scope, self.mutating, self.destructive)


def _op(scope: str, mutating: bool, *, destructive: bool = False) -> OpPolicy:
    return OpPolicy(scope, mutating, destructive=destructive)


def _remote_policy(
    scope: str,
    mutating: bool,
    *properties: str,
    destructive: bool = False,
    op_policies: Optional[Mapping[str, OpPolicy]] = None,
    project_scoped: bool = False,
) -> RemoteToolPolicy:
    return RemoteToolPolicy(
        scope,
        mutating,
        destructive=destructive,
        schema_properties=frozenset(properties),
        op_policies=op_policies,
        project_scoped=project_scoped,
    )


# Unified 24+1 declarative Action Registry for remote MCP & Workbench.
# Excludes all unrestricted host file paths (install APK, upload camera, and
# import proxy credentials use dedicated streaming/secret /v1/ routes).
REMOTE_TOOL_POLICIES: dict[str, RemoteToolPolicy] = {
    "xenoid_instances": _remote_policy(
        "read",
        False,
        "op",
        "name",
        "archetype",
        "allowIsaMismatch",
        "source",
        "snapshot",
        "country",
        "noGoogleServices",
        "keepDeviceIdentity",
        "cpus",
        "memoryMb",
        "gpuMode",
        "dryRun",
        project_scoped=True,
        op_policies={
            "list": _op("read", False),
            "create": _op("admin", True),
            "clone": _op("admin", True),
            "delete": _op("admin", True, destructive=True),
        },
    ),
    "xenoid_fleet": _remote_policy(
        "read",
        False,
        "op",
        "instances",
        "allInstances",
        "concurrency",
        "skipBuild",
        "dryRun",
        "countryCode",
        "converge",
        "script",
        "name",
        "timeoutMs",
        "operation",
        "snapshotName",
        "description",
        project_scoped=True,
        op_policies={
            "status": _op("read", False),
            "up": _op("control", True),
            "stop": _op("control", True, destructive=True),
            "location": _op("control", True),
            "run": _op("control", True),
            "snapshot": _op("control", True),
        },
    ),
    "xenoid_up": _remote_policy("control", True, "skipBuild", "dryRun"),
    "xenoid_stop": _remote_policy("control", True, destructive=True),
    "xenoid_status": _remote_policy("read", False),
    "xenoid_doctor": _remote_policy("read", False, "full", "requireRuntime"),
    "xenoid_screenshot": _remote_policy("read", False, "maxSize", "format", "quality"),
    "xenoid_ui_dump": _remote_policy("read", False),
    "xenoid_logcat": _remote_policy("read", False, "package", "tag", "level", "lines"),
    "xenoid_ui_action": _remote_policy(
        "read",
        False,
        "op",
        "selector",
        "text",
        "direction",
        "durationMs",
        "timeoutMs",
        op_policies={
            "find": _op("read", False),
            "exists": _op("read", False),
            "waitFor": _op("read", False),
            "tap": _op("control", True),
            "longPress": _op("control", True),
            "inputText": _op("control", True),
            "scroll": _op("control", True),
        },
    ),
    "xenoid_input": _remote_policy(
        "control",
        True,
        "op",
        "x",
        "y",
        "x1",
        "y1",
        "x2",
        "y2",
        "cx",
        "cy",
        "startRadius",
        "endRadius",
        "durationMs",
        "keyCode",
        "text",
        op_policies={
            "tap": _op("control", True),
            "swipe": _op("control", True),
            "longpress": _op("control", True),
            "pinch": _op("control", True),
            "key": _op("control", True),
            "text": _op("control", True),
        },
    ),
    "xenoid_automation_job": _remote_policy(
        "read",
        False,
        "op",
        "jobId",
        "name",
        "script",
        "timeoutMs",
        op_policies={
            "list": _op("read", False),
            "status": _op("read", False),
            "start": _op("control", True),
            "cancel": _op("control", True),
        },
    ),
    "xenoid_app_query": _remote_policy(
        "read",
        False,
        "op",
        "scope",
        "package",
        op_policies={
            "list": _op("read", False),
            "info": _op("read", False),
        },
    ),
    "xenoid_app_control": _remote_policy(
        "control",
        True,
        "op",
        "package",
        "component",
        "keepData",
        "wait",
        "debug",
        "permission",
        op_policies={
            "uninstall": _op("control", True, destructive=True),
            "launch": _op("control", True),
            "stop": _op("control", True),
            "clear": _op("control", True, destructive=True),
            "grant": _op("control", True),
            "revoke": _op("control", True),
        },
    ),
    "xenoid_device": _remote_policy(
        "read",
        False,
        "op",
        "field",
        "value",
        "dryRun",
        "googleIdentityMode",
        op_policies={
            "archetypes": _op("read", False),
            "collect": _op("read", False),
            "set": _op("control", True),
            "regenerate": _op("control", True, destructive=True),
        },
    ),
    "xenoid_location": _remote_policy(
        "read",
        False,
        "op",
        "country",
        "stage",
        "check",
        "latitude",
        "longitude",
        "altitude",
        "accuracy",
        op_policies={
            "list": _op("read", False),
            "status": _op("read", False),
            "set_country": _op("control", True),
            "set_coords": _op("control", True),
        },
    ),
    "xenoid_proxy": _remote_policy(
        "read",
        False,
        "op",
        "check",
        "node",
        "discardUnreadableState",
        op_policies={
            "status": _op("read", False),
            "list": _op("read", False),
            "on": _op("control", True),
            "off": _op("control", True),
            "select": _op("control", True),
            "clear": _op("control", True, destructive=True),
        },
    ),
    "xenoid_camera": _remote_policy(
        "read",
        False,
        "op",
        "mode",
        "kind",
        op_policies={
            "status": _op("read", False),
            "mode": _op("control", True),
            "clear": _op("control", True, destructive=True),
            "self_test": _op("control", True),
        },
    ),
    "xenoid_snapshot": _remote_policy(
        "read",
        False,
        "op",
        "name",
        "description",
        op_policies={
            "list": _op("read", False),
            "create": _op("control", True),
            "restore": _op("control", True, destructive=True),
            "delete": _op("control", True, destructive=True),
        },
    ),
    "xenoid_network_shaping": _remote_policy(
        "read",
        False,
        "op",
        "profile",
        "delayMs",
        "jitterMs",
        "lossPct",
        "rateKbps",
        "burstBytes",
        "tbfLatencyMs",
        "offline",
        op_policies={
            "status": _op("read", False),
            "profile": _op("control", True),
            "clear": _op("control", True),
        },
    ),
    "xenoid_google_services": _remote_policy(
        "read",
        False,
        "op",
        "release",
        "requireRuntime",
        op_policies={
            "status": _op("read", False),
            "enable": _op("control", True),
            "disable": _op("control", True, destructive=True),
            "rollback_store": _op("control", True),
        },
    ),
    "xenoid_inspect": _remote_policy(
        "read",
        False,
        "op",
        "certPem",
        "cert",
        "propagateNamespaces",
        "restart",
        op_policies={
            "status": _op("read", False),
            "ca_list": _op("read", False),
            "cleanup": _op("inspect", True),
            "ca_install": _op("inspect", True),
            "ca_clear": _op("inspect", True),
        },
    ),
    "xenoid_frida": _remote_policy(
        "read",
        False,
        "op",
        "port",
        "randomPort",
        "hostForward",
        "restart",
        op_policies={
            "status": _op("read", False),
            "start": _op("inspect", True),
            "stop": _op("inspect", True),
        },
    ),
    "xenoid_capture": _remote_policy(
        "read",
        False,
        "op",
        "bpf",
        "durationSec",
        "maxMb",
        "captureId",
        "purgeEngine",
        op_policies={
            "status": _op("read", False),
            "start": _op("inspect", True),
            "stop": _op("inspect", True),
            "purge": _op("inspect", True),
        },
    ),
    "xenoid_root_exec": _remote_policy("root", True, "command", destructive=True),
}
_OPTIONAL_REMOTE_TOOL_POLICIES: dict[str, RemoteToolPolicy] = {}


class ServiceError(RuntimeError):
    def __init__(
        self,
        code: str,
        message: Optional[str] = None,
        *,
        http_status: int = 400,
        rpc_code: int = -32602,
        data: Optional[dict[str, Any]] = None,
    ):
        self.code = code
        self.http_status = http_status
        self.rpc_code = rpc_code
        self.data = data
        super().__init__(message or code)


@dataclass(frozen=True)
class AccessGrant:
    name: str
    scopes: frozenset[str]
    instance_bindings: Mapping[str, str]
    created_at: str

    @property
    def effective_scopes(self) -> frozenset[str]:
        values = set(self.scopes)
        if values:
            values.add("read")
        if "admin" in values:
            values.add("control")
        return frozenset(values)

    def permits_scope(self, scope: str) -> bool:
        return scope in self.effective_scopes

    def permits_instance_name(self, instance_name: str) -> bool:
        return (
            self.instance_bindings.get("*") == "*"
            or instance_name in self.instance_bindings
        )

    def permits_instance(self, context: InstanceContext) -> bool:
        if self.instance_bindings.get("*") == "*":
            return True
        return hmac.compare_digest(
            self.instance_bindings.get(context.instance_name, ""),
            context.instance_id,
        )

    def public_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "scopes": sorted(self.scopes),
            "instances": sorted(self.instance_bindings),
            "createdAt": self.created_at,
        }


class AccessStore:
    """Private, project-scoped bearer-token digests and instance ACLs."""

    def __init__(
        self,
        project_root: Path,
        *,
        state_home: Optional[Path] = None,
    ):
        self.project_root = Path(project_root).resolve()
        self.state_home = Path(state_home).resolve() if state_home else None
        self.root = self.project_root / ".xenoid" / "service"
        self.path = self.root / "access.json"
        self.lock_path = self.root / "access.lock"
        self._ephemeral_lock = threading.Lock()
        self._ephemeral_entries: list[tuple[str, AccessGrant]] = []

    def _ensure_root(self) -> None:
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            info = self.root.lstat()
        except OSError as exc:
            raise ServiceError("access_store_unavailable") from exc
        if (
            not stat.S_ISDIR(info.st_mode)
            or stat.S_ISLNK(info.st_mode)
            or info.st_uid != os.getuid()
        ):
            raise ServiceError("access_store_permissions_invalid")
        os.chmod(self.root, 0o700)

    @contextmanager
    def _locked(self) -> Iterator[None]:
        self._ensure_root()
        flags = os.O_CREAT | os.O_RDWR
        flags |= getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(self.lock_path, flags, 0o600)
        except OSError as exc:
            raise ServiceError("access_store_unavailable") from exc
        try:
            os.fchmod(fd, 0o600)
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
                raise ServiceError("access_store_permissions_invalid")
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)

    @staticmethod
    def _entry_to_grant(entry: Mapping[str, Any]) -> AccessGrant:
        name = entry.get("name")
        digest = entry.get("digest")
        scopes = entry.get("scopes")
        bindings = entry.get("instanceBindings")
        created_at = entry.get("createdAt")
        if (
            not isinstance(name, str)
            or not _TOKEN_NAME_RE.fullmatch(name)
            or not isinstance(digest, str)
            or not re.fullmatch(r"[0-9a-f]{64}", digest)
            or not isinstance(scopes, list)
            or not scopes
            or any(not isinstance(value, str) or value not in _KNOWN_SCOPES for value in scopes)
            or len(set(scopes)) != len(scopes)
            or not isinstance(bindings, dict)
            or not bindings
            or not isinstance(created_at, str)
        ):
            raise ServiceError("access_store_invalid")
        if "*" in bindings:
            if bindings != {"*": "*"}:
                raise ServiceError("access_store_invalid")
        else:
            for instance, instance_id in bindings.items():
                if (
                    not isinstance(instance, str)
                    or not INSTANCE_NAME_RE.fullmatch(instance)
                    or not isinstance(instance_id, str)
                    or not re.fullmatch(
                        r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}",
                        instance_id,
                    )
                ):
                    raise ServiceError("access_store_invalid")
        return AccessGrant(
            name=name,
            scopes=frozenset(scopes),
            instance_bindings=dict(bindings),
            created_at=created_at,
        )

    def _read_unlocked(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        flags = os.O_RDONLY
        flags |= getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0)
        descriptor = -1
        try:
            descriptor = os.open(self.path, flags)
            info = os.fstat(descriptor)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.getuid()
                or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) & 0o077
            ):
                raise ServiceError("access_store_permissions_invalid")
            stream = os.fdopen(descriptor, "r", encoding="utf-8")
            descriptor = -1
            with stream:
                document = json.load(stream)
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise ServiceError("access_store_invalid") from exc
        finally:
            if descriptor >= 0:
                os.close(descriptor)
        if (
            not isinstance(document, dict)
            or set(document) != {"schemaVersion", "tokens"}
            or document.get("schemaVersion") != ACCESS_SCHEMA_VERSION
            or not isinstance(document.get("tokens"), list)
        ):
            raise ServiceError("access_store_invalid")
        entries = document["tokens"]
        grants = [self._entry_to_grant(entry) for entry in entries if isinstance(entry, dict)]
        if len(grants) != len(entries) or len({grant.name for grant in grants}) != len(grants):
            raise ServiceError("access_store_invalid")
        return [dict(entry) for entry in entries]

    def _write_unlocked(self, entries: list[dict[str, Any]]) -> None:
        payload = json.dumps(
            {"schemaVersion": ACCESS_SCHEMA_VERSION, "tokens": entries},
            ensure_ascii=True,
            indent=2,
            sort_keys=True,
        ) + "\n"
        fd, raw_path = tempfile.mkstemp(prefix=".access.", dir=self.root)
        temporary = Path(raw_path)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self.path)
            dir_fd = os.open(self.root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        finally:
            try:
                temporary.unlink()
            except FileNotFoundError:
                pass

    def create(
        self,
        name: str,
        *,
        scopes: list[str],
        instances: Optional[list[str]] = None,
        all_instances: bool = False,
    ) -> tuple[AccessGrant, str]:
        if not _TOKEN_NAME_RE.fullmatch(name or ""):
            raise ServiceError("access_name_invalid")
        normalized_scopes = sorted(set(scopes))
        if (
            not normalized_scopes
            or len(normalized_scopes) != len(scopes)
            or any(scope not in _KNOWN_SCOPES for scope in normalized_scopes)
        ):
            raise ServiceError("access_scopes_invalid")
        selected = list(dict.fromkeys(instances or []))
        if all_instances == bool(selected):
            raise ServiceError("access_instances_invalid")
        if all_instances:
            bindings = {"*": "*"}
        else:
            bindings: dict[str, str] = {}
            for instance in selected:
                validate_instance_name(instance)
                context, _, _ = resolve_instance(
                    instance,
                    project_root=self.project_root,
                    state_home=self.state_home,
                )
                bindings[instance] = context.instance_id
        secret = TOKEN_PREFIX + secrets.token_urlsafe(32)
        digest = hashlib.sha256(secret.encode("ascii")).hexdigest()
        created_at = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
        entry = {
            "name": name,
            "digest": digest,
            "scopes": normalized_scopes,
            "instanceBindings": bindings,
            "createdAt": created_at,
        }
        with self._locked():
            entries = self._read_unlocked()
            if any(item.get("name") == name for item in entries):
                raise ServiceError("access_name_conflict")
            entries.append(entry)
            entries.sort(key=lambda item: str(item.get("name")))
            self._write_unlocked(entries)
        return self._entry_to_grant(entry), secret

    def revoke(self, name: str) -> bool:
        if not _TOKEN_NAME_RE.fullmatch(name or ""):
            raise ServiceError("access_name_invalid")
        removed_persisted = False
        with self._locked():
            entries = self._read_unlocked()
            kept = [entry for entry in entries if entry.get("name") != name]
            if len(kept) != len(entries):
                self._write_unlocked(kept)
                removed_persisted = True
        removed_ephemeral = False
        with self._ephemeral_lock:
            before = len(self._ephemeral_entries)
            self._ephemeral_entries = [
                pair for pair in self._ephemeral_entries if pair[1].name != name
            ]
            removed_ephemeral = len(self._ephemeral_entries) != before
        return removed_persisted or removed_ephemeral

    def list_public(self) -> list[dict[str, Any]]:
        with self._locked():
            return [
                self._entry_to_grant(entry).public_dict()
                for entry in self._read_unlocked()
            ]

    def mint_ephemeral(
        self,
        name: str = "console-session",
        *,
        scopes: Sequence[str] = ("read", "control", "admin"),
        instances: Optional[list[str]] = None,
        all_instances: bool = True,
    ) -> tuple[AccessGrant, str]:
        if not _TOKEN_NAME_RE.fullmatch(name or ""):
            raise ServiceError("access_name_invalid")
        scope_list = list(scopes)
        normalized_scopes = sorted(set(scope_list))
        if (
            not normalized_scopes
            or len(normalized_scopes) != len(scope_list)
            or any(scope not in _KNOWN_SCOPES for scope in normalized_scopes)
        ):
            raise ServiceError("access_scopes_invalid")
        selected = list(dict.fromkeys(instances or []))
        if all_instances == bool(selected):
            raise ServiceError("access_instances_invalid")
        if all_instances:
            bindings = {"*": "*"}
        else:
            bindings = {}
            for instance in selected:
                validate_instance_name(instance)
                context, _, _ = resolve_instance(
                    instance,
                    project_root=self.project_root,
                    state_home=self.state_home,
                )
                bindings[instance] = context.instance_id
        secret = TOKEN_PREFIX + secrets.token_urlsafe(32)
        digest = hashlib.sha256(secret.encode("ascii")).hexdigest()
        created_at = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
        grant = AccessGrant(
            name=name,
            scopes=frozenset(normalized_scopes),
            instance_bindings=bindings,
            created_at=created_at,
        )
        with self._ephemeral_lock:
            self._ephemeral_entries = [
                pair for pair in self._ephemeral_entries if pair[1].name != name
            ]
            self._ephemeral_entries.append((digest, grant))
        return grant, secret

    def has_grants(self) -> bool:
        with self._ephemeral_lock:
            if self._ephemeral_entries:
                return True
        return bool(self.list_public())

    def _cached_file_entries(self) -> list[dict[str, Any]]:
        try:
            info = os.lstat(self.path)
        except FileNotFoundError:
            with self._ephemeral_lock:
                self._cached_entries_stat = None
                self._cached_entries = []
            return []
        except OSError:
            with self._locked():
                return self._read_unlocked()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            with self._locked():
                return self._read_unlocked()
        fp = (
            info.st_dev,
            info.st_ino,
            info.st_size,
            info.st_mode,
            info.st_uid,
            info.st_mtime_ns,
            info.st_ctime_ns,
        )
        with self._ephemeral_lock:
            if getattr(self, "_cached_entries_stat", None) == fp:
                return list(getattr(self, "_cached_entries", []))
        with self._locked():
            entries = self._read_unlocked()
            try:
                post = os.lstat(self.path)
                post_fp = (
                    post.st_dev,
                    post.st_ino,
                    post.st_size,
                    post.st_mode,
                    post.st_uid,
                    post.st_mtime_ns,
                    post.st_ctime_ns,
                )
            except OSError:
                post_fp = None
        with self._ephemeral_lock:
            if post_fp is not None:
                self._cached_entries_stat = post_fp
                self._cached_entries = list(entries)
            else:
                self._cached_entries_stat = None
                self._cached_entries = []
        return entries

    def authenticate_digest(self, candidate: Optional[str]) -> Optional[AccessGrant]:
        if (
            not isinstance(candidate, str)
            or len(candidate) != 64
            or any(ch not in "0123456789abcdef" for ch in candidate)
        ):
            return None
        entries = self._cached_file_entries()
        with self._ephemeral_lock:
            ephemeral = list(self._ephemeral_entries)
        matched: Optional[AccessGrant] = None
        for entry in entries:
            digest = entry.get("digest")
            equal = isinstance(digest, str) and hmac.compare_digest(candidate, digest)
            if equal:
                matched = self._entry_to_grant(entry)
        for digest, grant in ephemeral:
            if hmac.compare_digest(candidate, digest):
                matched = grant
        return matched

    def authenticate_token(self, secret: Optional[str]) -> Optional[AccessGrant]:
        if (
            not isinstance(secret, str)
            or not secret.startswith(TOKEN_PREFIX)
            or len(secret) > 256
            or any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in secret)
        ):
            return None
        candidate = hashlib.sha256(secret.encode("ascii")).hexdigest()
        return self.authenticate_digest(candidate)

    def authenticate(self, authorization: Optional[str]) -> Optional[AccessGrant]:
        if not isinstance(authorization, str):
            return None
        scheme, separator, secret = authorization.partition(" ")
        if not separator or scheme.lower() != "bearer":
            return None
        return self.authenticate_token(secret)


def _server_meta() -> dict[str, Any]:
    return {"io.modelcontextprotocol/serverInfo": dict(SERVER_INFO)}


def _complete_result(value: Any, *, is_error: bool = False) -> dict[str, Any]:
    return {
        "resultType": "complete",
        "content": [
            {
                "type": "text",
                "text": json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True),
            }
        ],
        "structuredContent": value,
        "isError": is_error,
        "_meta": _server_meta(),
    }


def _rpc_result(id_: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": id_, "result": result}


def _rpc_error(
    id_: Any,
    code: int,
    message: str,
    data: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    error: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        error["data"] = data
    return {"jsonrpc": "2.0", "id": id_, "error": error}


_PRIVATE_RESULT_KEYS = {
    "accesskey",
    "apikey",
    "archive",
    "authorization",
    "bundle",
    "certificate",
    "command",
    "context",
    "cookie",
    "credential",
    "credentials",
    "endpoint",
    "env",
    "headers",
    "key",
    "password",
    "privatekey",
    "script",
    "secret",
    "source",
    "stderr",
    "stdout",
    "token",
    "uri",
    "url",
}


_GUEST_PATH_PREFIXES = (
    "/system/",
    "/product/",
    "/system_ext/",
    "/vendor/",
    "/odm/",
    "/apex/",
    "/data/app/",
    "/data/user/",
    "/data/user_de/",
    "/data/misc/",
)


def _sanitize_value(value: Any, private_roots: tuple[str, ...]) -> Any:
    if isinstance(value, dict):
        clean: dict[str, Any] = {}
        for raw_name, item in value.items():
            name = str(raw_name)
            normalized = "".join(ch for ch in name.lower() if ch.isalnum())
            if normalized in _PRIVATE_RESULT_KEYS:
                # Binding/storage lifecycle sources are fixed public enums.
                if normalized == "source" and isinstance(item, str) and item in {"fresh", "legacy"}:
                    clean[name] = item
                continue
            if (
                normalized.endswith("password")
                or normalized.endswith("secret")
                or normalized.endswith("token")
            ):
                continue
            if normalized.endswith("path"):
                # Android guest paths (e.g. Google services component codePath)
                # carry no host meaning; keep only exact guest-absolute values.
                if (
                    isinstance(item, str)
                    and item.startswith(_GUEST_PATH_PREFIXES)
                    and not any(root and root in item for root in private_roots)
                ):
                    clean[name] = item
                continue
            clean[name] = _sanitize_value(item, private_roots)
        return clean
    if isinstance(value, (list, tuple)):
        return [_sanitize_value(item, private_roots) for item in value]
    if isinstance(value, str):
        if any(root and root in value for root in private_roots):
            return "[redacted]"
        lowered = value.lower()
        if re.search(
            r"(?:authorization|api[_-]?key|access[_-]?key|token|secret|password|credential)\s*[:=]",
            lowered,
        ):
            return "[redacted]"
        if "://" in value:
            return "[redacted]"
        if Path(value).is_absolute() or re.search(
            r"(?:^|[\s\"'=])/(?:[^/\s]+/)*[^/\s]*", value
        ):
            return "[redacted]"
        return value
    return value


def _tool_result_to_value(result: Any) -> tuple[Any, bool]:
    if not isinstance(result, dict):
        return {"ok": False, "error": "remote_operation_failed"}, True
    content = result.get("content")
    if not isinstance(content, list) or not content:
        return result, result.get("ok") is False
    first = content[0]
    if not isinstance(first, dict) or not isinstance(first.get("text"), str):
        return {"ok": False, "error": "remote_operation_failed"}, True
    try:
        value = json.loads(first["text"])
    except json.JSONDecodeError:
        return {"ok": False, "error": "remote_operation_failed"}, True
    is_error = isinstance(value, dict) and value.get("ok") is False
    return value, is_error


def _sanitize_image_content_result(
    raw: Any,
    private_roots: tuple[str, ...],
) -> Optional[dict[str, Any]]:
    if not isinstance(raw, dict):
        return None
    content = raw.get("content")
    if not isinstance(content, list) or not content:
        return None
    if not any(isinstance(item, dict) and item.get("type") == "image" for item in content):
        return None
    clean_blocks: list[dict[str, Any]] = []
    structured: Any = None
    for item in content:
        if not isinstance(item, dict):
            return _complete_result({"ok": False, "error": "remote_operation_failed"}, is_error=True)
        kind = item.get("type")
        if kind == "image":
            mime = item.get("mimeType")
            encoded = item.get("data")
            if (
                mime not in {"image/png", "image/jpeg"}
                or not isinstance(encoded, str)
                or not encoded
                or len(encoded) > ((MAX_SCREENSHOT_BYTES + 2) // 3) * 4 + 4
            ):
                return _complete_result({"ok": False, "error": "remote_operation_failed"}, is_error=True)
            try:
                decoded = base64.b64decode(encoded.encode("ascii"), validate=True)
            except (binascii.Error, UnicodeEncodeError, ValueError):
                return _complete_result({"ok": False, "error": "remote_operation_failed"}, is_error=True)
            if not 0 < len(decoded) <= MAX_SCREENSHOT_BYTES:
                return _complete_result({"ok": False, "error": "response_too_large"}, is_error=True)
            valid_magic = (
                decoded.startswith(b"\x89PNG\r\n\x1a\n")
                if mime == "image/png"
                else decoded.startswith(b"\xff\xd8\xff")
            )
            if not valid_magic:
                return _complete_result({"ok": False, "error": "remote_operation_failed"}, is_error=True)
            clean_blocks.append(
                {
                    "type": "image",
                    "data": base64.b64encode(decoded).decode("ascii"),
                    "mimeType": mime,
                }
            )
        elif kind == "text" and isinstance(item.get("text"), str):
            try:
                parsed = json.loads(item["text"])
            except json.JSONDecodeError:
                sanitized_text = _sanitize_value(item["text"], private_roots)
                clean_blocks.append({"type": "text", "text": str(sanitized_text)})
            else:
                sanitized_obj = _sanitize_value(parsed, private_roots)
                if structured is None:
                    structured = sanitized_obj
                clean_blocks.append(
                    {
                        "type": "text",
                        "text": json.dumps(
                            sanitized_obj, ensure_ascii=False, indent=2, sort_keys=True
                        ),
                    }
                )
        else:
            return _complete_result({"ok": False, "error": "remote_operation_failed"}, is_error=True)
    result: dict[str, Any] = {
        "resultType": "complete",
        "content": clean_blocks,
        "isError": bool(raw.get("isError", False)),
        "_meta": _server_meta(),
    }
    if structured is not None:
        result["structuredContent"] = structured
    return result


def _remote_tool_catalog() -> dict[str, dict[str, Any]]:
    catalog = {entry["name"]: entry for entry in local_tools()}
    missing = sorted(set(REMOTE_TOOL_POLICIES) - set(catalog))
    if missing:
        raise ServiceError("remote_tool_contract_invalid", ",".join(missing))
    return catalog


def _format_logcat_lines(entries: Any) -> list[str]:
    if not isinstance(entries, list):
        return []
    lines: list[str] = []
    for item in entries:
        if not isinstance(item, Mapping):
            continue
        if isinstance(item.get("raw"), str):
            lines.append(item["raw"])
            continue
        ts = str(item.get("timestamp", "")).strip()
        pid = item.get("pid", "")
        tid = item.get("tid", "")
        lvl = str(item.get("level", "")).strip()
        tag = str(item.get("tag", "")).strip()
        msg = str(item.get("message", ""))
        lines.append(f"{ts} {pid} {tid} {lvl} {tag}: {msg}".strip())
    return lines


def _active_remote_tool_policies(
    catalog: Mapping[str, Mapping[str, Any]],
) -> dict[str, RemoteToolPolicy]:
    policies = dict(REMOTE_TOOL_POLICIES)
    for name, policy in _OPTIONAL_REMOTE_TOOL_POLICIES.items():
        if name in catalog:
            policies[name] = policy
    return policies


def _filtered_schema(
    base: dict[str, Any],
    policy: RemoteToolPolicy,
    grant: Optional[AccessGrant] = None,
) -> dict[str, Any]:
    schema = base.get("inputSchema")
    if not isinstance(schema, dict):
        raise ServiceError("remote_tool_contract_invalid")
    properties = schema.get("properties")
    if not isinstance(properties, dict):
        properties = {}
    allowed = policy.schema_properties
    copied: dict[str, Any] = {
        name: dict(definition) if isinstance(definition, dict) else {}
        for name, definition in properties.items()
        if allowed is None or name in allowed
    }
    if policy.op_policies is not None and "op" in copied:
        allowed_ops = (
            policy.allowed_ops(grant)
            if grant is not None
            else list(policy.op_policies.keys())
        )
        copied["op"] = {
            **copied["op"],
            "type": "string",
            "enum": list(allowed_ops or []),
        }
    required = [
        name
        for name in schema.get("required", [])
        if isinstance(name, str) and name in copied
    ]
    if not policy.project_scoped:
        copied["instance"] = {
            "type": "string",
            "pattern": r"^[a-z][a-z0-9-]{0,31}$",
            "description": "Initialized instance name in this Xenoid project",
        }
        if "instance" not in required:
            required.append("instance")
    return {
        "type": "object",
        "properties": copied,
        "required": required,
        "additionalProperties": False,
    }


def _validate_arguments(schema: Mapping[str, Any], arguments: Any) -> dict[str, Any]:
    if not isinstance(arguments, dict):
        raise ServiceError("invalid_tool_arguments")
    properties = schema.get("properties")
    required = schema.get("required")
    if not isinstance(properties, dict) or not isinstance(required, list):
        raise ServiceError("remote_tool_contract_invalid")
    unknown = set(arguments) - set(properties)
    missing = [name for name in required if name not in arguments]
    if unknown or missing:
        raise ServiceError("invalid_tool_arguments")
    for name, value in arguments.items():
        definition = properties[name]
        if not isinstance(definition, dict):
            continue
        expected = definition.get("type")
        valid = (
            expected is None
            or (expected == "string" and isinstance(value, str))
            or (expected == "boolean" and isinstance(value, bool))
            or (
                expected == "integer"
                and isinstance(value, int)
                and not isinstance(value, bool)
            )
            or (
                expected == "number"
                and isinstance(value, (int, float))
                and not isinstance(value, bool)
                and math.isfinite(value)
            )
            or (expected == "object" and isinstance(value, dict))
            or (expected == "array" and isinstance(value, list))
        )
        if not valid:
            raise ServiceError("invalid_tool_arguments")
        enum = definition.get("enum")
        if isinstance(enum, list) and value not in enum:
            raise ServiceError("invalid_tool_arguments")
        pattern = definition.get("pattern")
        if isinstance(pattern, str) and isinstance(value, str) and not re.fullmatch(pattern, value):
            raise ServiceError("invalid_tool_arguments")
    return dict(arguments)


@contextmanager
def _instance_operation_lock(context: InstanceContext) -> Iterator[None]:
    try:
        with shared_operation_lock(context.state_root, timeout_seconds=0):
            yield
    except InstanceError as exc:
        if exc.code != "instance_busy":
            raise
        raise ServiceError(
            "instance_busy", http_status=503, rpc_code=-32000
        ) from exc


def _unlink_quiet(path: Optional[Path]) -> None:
    if path is None:
        return
    try:
        os.unlink(path)
    except OSError:
        pass


def _parse_strict_int(
    value: Any,
    *,
    minimum: int,
    maximum: int,
    error: str = "invalid_request",
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ServiceError(error, http_status=400)
    if value < minimum or value > maximum:
        raise ServiceError(error, http_status=400)
    return value


def _parse_query_int(
    raw: str,
    *,
    minimum: int,
    maximum: int,
) -> int:
    if not raw or not raw.isdigit() or (len(raw) > 1 and raw.startswith("0")):
        raise ServiceError("invalid_request", http_status=400)
    parsed = int(raw)
    if parsed < minimum or parsed > maximum:
        raise ServiceError("invalid_request", http_status=400)
    return parsed


def _parse_allowlisted_query(
    raw_query: str,
    parsers: Mapping[str, Callable[[str], Any]],
) -> dict[str, Any]:
    if not raw_query:
        return {}
    if len(raw_query) > 1024:
        raise ServiceError("query_not_allowed", http_status=400)
    try:
        pairs = parse_qsl(raw_query, keep_blank_values=True, strict_parsing=True)
    except ValueError as exc:
        raise ServiceError("invalid_request", http_status=400) from exc
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key not in parsers:
            raise ServiceError("query_not_allowed", http_status=400)
        if key in result:
            raise ServiceError("invalid_request", http_status=400)
        result[key] = parsers[key](value)
    return result


def _parse_screenshot_query(raw_query: str) -> tuple[int, str, int]:
    def parse_format(val: str) -> str:
        if val not in {"png", "jpeg"}:
            raise ServiceError("invalid_request", http_status=400)
        return val

    parsed = _parse_allowlisted_query(
        raw_query,
        {
            "maxSize": lambda v: _parse_query_int(v, minimum=64, maximum=3120),
            "format": parse_format,
            "quality": lambda v: _parse_query_int(v, minimum=1, maximum=100),
        },
    )
    return (
        int(parsed.get("maxSize", 1080)),
        str(parsed.get("format", "png")),
        int(parsed.get("quality", 85)),
    )


def _parse_stream_query(raw_query: str) -> str:
    if not raw_query:
        return ""
    parsed = _parse_allowlisted_query(
        raw_query,
        {
            "maxSize": lambda v: _parse_query_int(v, minimum=240, maximum=2160),
            "fps": lambda v: _parse_query_int(v, minimum=1, maximum=60),
            "bitrate": lambda v: _parse_query_int(
                v, minimum=250000, maximum=20000000
            ),
            "audio": lambda v: _parse_query_int(v, minimum=0, maximum=1),
        },
    )
    parts: list[str] = []
    for key in ("maxSize", "fps", "bitrate", "audio"):
        if key in parsed:
            parts.append(f"{key}={parsed[key]}")
    return "&".join(parts)


def _parse_stream_config_message(msg: Mapping[str, Any]) -> str:
    allowed = {"type", "maxSize", "fps", "bitrate", "audio"}
    if set(msg) - allowed:
        raise _WSClose(1008, "invalid_stream_config")
    try:
        max_size = _parse_strict_int(
            msg.get("maxSize", 1080), minimum=240, maximum=2160
        )
        fps = _parse_strict_int(msg.get("fps", 60), minimum=1, maximum=60)
        bitrate = _parse_strict_int(
            msg.get("bitrate", 4000000), minimum=250000, maximum=20000000
        )
    except ServiceError as exc:
        raise _WSClose(1008, "invalid_stream_config") from exc
    raw_audio = msg.get("audio", False)
    if isinstance(raw_audio, bool):
        audio = 1 if raw_audio else 0
    elif isinstance(raw_audio, int) and raw_audio in (0, 1):
        audio = raw_audio
    else:
        raise _WSClose(1008, "invalid_stream_config")
    return f"maxSize={max_size}&fps={fps}&bitrate={bitrate}&audio={audio}"


def _uri_lines_kind(text: str) -> Optional[str]:
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines:
        return None
    parsed_lines = []
    for line in lines:
        try:
            parsed = urlsplit(line)
        except ValueError:
            return None
        scheme = parsed.scheme.lower()
        if (
            scheme not in _PROXY_URI_SCHEMES
            or not line.lower().startswith(f"{scheme}://")
        ):
            return None
        parsed_lines.append((scheme, parsed))
    if len(parsed_lines) == 1:
        scheme, parsed = parsed_lines[0]
        if scheme in {"http", "https"}:
            if parsed.path not in ("", "/") or parsed.query:
                return "subscription"
            return "endpoint"
        if scheme in {"socks5", "socks5h"} and parsed.path in ("", "/") and not parsed.query:
            return "endpoint"
    return "uri_list"


def _infer_proxy_kind(text: str) -> Optional[str]:
    stripped = text.lstrip("\ufeff \t\r\n")
    if not stripped:
        return None
    try:
        parsed_json = json.loads(stripped)
    except (json.JSONDecodeError, ValueError):
        parsed_json = None
    if isinstance(parsed_json, dict) and any(
        key in parsed_json for key in _PROXY_CLASH_KEYS
    ):
        return "clash"
    top_level_keys: set[str] = set()
    for line in stripped.splitlines():
        if not line or line[0].isspace() or ":" not in line:
            continue
        key = line.split(":", 1)[0].strip()
        if key:
            top_level_keys.add(key)
    if top_level_keys.intersection(_PROXY_CLASH_KEYS):
        return "clash"
    direct = _uri_lines_kind(stripped)
    if direct is not None:
        return direct
    compact = "".join(stripped.split())
    if compact and all(ch.isalnum() or ch in "+/=_-" for ch in compact):
        standard = compact.replace("-", "+").replace("_", "/")
        standard += "=" * ((-len(standard)) % 4)
        try:
            decoded = base64.b64decode(standard, validate=True).decode("utf-8")
        except (binascii.Error, UnicodeError, ValueError):
            decoded = ""
        if _uri_lines_kind(decoded) is not None:
            return "uri_list"
    return None


def _read_static_web_asset(path_key: str) -> tuple[bytes, str]:
    spec = _WEB_ASSETS.get(path_key)
    if spec is None:
        raise ServiceError("endpoint_not_found", http_status=404)
    filename, content_type = spec
    asset_path = _WEB_ASSET_ROOT / filename
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = -1
    try:
        fd = os.open(asset_path, flags)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > _WEB_ASSET_MAX_BYTES:
            raise ServiceError("web_asset_unavailable", http_status=500)
        with os.fdopen(fd, "rb") as stream:
            fd = -1
            payload = stream.read(_WEB_ASSET_MAX_BYTES + 1)
    except OSError as exc:
        raise ServiceError("web_asset_unavailable", http_status=404) from exc
    finally:
        if fd >= 0:
            os.close(fd)
    if len(payload) > _WEB_ASSET_MAX_BYTES:
        raise ServiceError("web_asset_unavailable", http_status=500)
    return payload, content_type


class _WSClose(Exception):
    def __init__(self, code: int, reason: str = ""):
        self.code = code
        self.reason = reason
        super().__init__(reason or str(code))


def _ws_accept_key(sec_key: str) -> str:
    candidate = sec_key.strip()
    if not candidate or len(candidate) > 64:
        raise ServiceError("websocket_key_invalid", http_status=400)
    try:
        raw = base64.b64decode(candidate.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError, ValueError) as exc:
        raise ServiceError("websocket_key_invalid", http_status=400) from exc
    if len(raw) != 16:
        raise ServiceError("websocket_key_invalid", http_status=400)
    digest = hashlib.sha1((candidate + WS_GUID).encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


def _ws_extract_token_protocol(header_values: Sequence[str]) -> Optional[str]:
    if not header_values:
        return None
    tokens: list[str] = []
    for raw in header_values:
        for part in raw.split(","):
            item = part.strip()
            if not item:
                return None
            tokens.append(item)
    saw_version = False
    secret: Optional[str] = None
    for item in tokens:
        if item == WS_PROTOCOL_VERSION:
            if saw_version:
                return None
            saw_version = True
        elif item.startswith(WS_TOKEN_PROTOCOL_PREFIX):
            if secret is not None:
                return None
            candidate = item[len(WS_TOKEN_PROTOCOL_PREFIX) :]
            if not candidate:
                return None
            secret = candidate
        else:
            return None
    if not saw_version or secret is None:
        return None
    return secret


def _ws_unmask(payload: bytes, mask_key: bytes) -> bytes:
    if not payload:
        return b""
    length = len(payload)
    repeated = mask_key * ((length + 3) // 4)
    return (
        int.from_bytes(payload, "big") ^ int.from_bytes(repeated[:length], "big")
    ).to_bytes(length, "big")


def _ws_encode_frame(opcode: int, payload: bytes = b"", *, fin: bool = True) -> bytes:
    first = (0x80 if fin else 0x00) | (opcode & 0x0F)
    length = len(payload)
    if length < 126:
        header = struct.pack("!BB", first, length)
    elif length <= 65535:
        header = struct.pack("!BBH", first, 126, length)
    else:
        header = struct.pack("!BBQ", first, 127, length)
    return header + payload


def _ws_encode_close(code: int = 1000, reason: str = "") -> bytes:
    reason_bytes = reason.encode("utf-8")[:123]
    payload = struct.pack("!H", code) + reason_bytes
    return _ws_encode_frame(0x8, payload, fin=True)


def _ws_valid_close_code(code: int) -> bool:
    if 1000 <= code <= 1011 and code not in {1004, 1005, 1006}:
        return True
    if 3000 <= code <= 4999:
        return True
    return False


def _recv_exact_buffered(
    sock: socket.socket,
    prefetch: bytearray,
    length: int,
    stop_event: threading.Event,
    *,
    idle_timeout: float,
    on_idle: Optional[Callable[[], None]] = None,
    on_tick: Optional[Callable[[], None]] = None,
) -> Optional[bytes]:
    if length == 0:
        return b""
    buf = bytearray()
    if prefetch:
        take = min(length, len(prefetch))
        buf.extend(prefetch[:take])
        del prefetch[:take]
    last_activity = time.monotonic()
    ping_sent = False
    while len(buf) < length:
        if stop_event.is_set():
            return None
        try:
            chunk = sock.recv(length - len(buf))
        except socket.timeout:
            if stop_event.is_set():
                return None
            if on_tick is not None:
                on_tick()
            elapsed = time.monotonic() - last_activity
            if on_idle is not None and not buf and not ping_sent and elapsed >= idle_timeout / 2.0:
                ping_sent = True
                try:
                    on_idle()
                except OSError:
                    return None
                continue
            if elapsed >= idle_timeout:
                raise _WSClose(1001, "idle_timeout") from None
            continue
        except OSError:
            if not buf:
                return None
            raise _WSClose(1002, "read_failed") from None
        if not chunk:
            if not buf:
                return None
            raise _WSClose(1002, "truncated_frame")
        buf.extend(chunk)
        last_activity = time.monotonic()
        ping_sent = False
    return bytes(buf)


def _drain_rfile_prefetch(rfile: Any, sock: socket.socket) -> bytearray:
    """Drain any bytes already buffered in rfile without poisoning SocketIO timeouts."""
    prefetched = bytearray()
    read1 = getattr(rfile, "read1", None)
    if not callable(read1):
        return prefetched
    previous_timeout = sock.gettimeout()
    try:
        sock.setblocking(False)
        while len(prefetched) < WS_MAX_CONTROL_MESSAGE_BYTES:
            try:
                chunk = read1(65536)
            except (BlockingIOError, ssl.SSLWantReadError):
                break
            if not chunk:
                break
            prefetched.extend(chunk)
    except OSError:
        pass
    finally:
        sock.settimeout(previous_timeout)
    return prefetched


def _recv_exact_socket(
    sock: socket.socket,
    length: int,
    stop_event: threading.Event,
    *,
    is_current: Callable[[], bool],
    idle_timeout: float,
    on_tick: Optional[Callable[[], None]] = None,
) -> Optional[bytes]:
    if length == 0:
        return b""
    buf = bytearray()
    last_activity = time.monotonic()
    while len(buf) < length:
        if stop_event.is_set() or not is_current():
            return None
        try:
            chunk = sock.recv(length - len(buf))
        except socket.timeout:
            if stop_event.is_set() or not is_current():
                return None
            if on_tick is not None:
                on_tick()
            if time.monotonic() - last_activity >= idle_timeout:
                raise TimeoutError("stream_idle_timeout") from None
            continue
        if not chunk:
            return None
        buf.extend(chunk)
        last_activity = time.monotonic()
    return bytes(buf)


def _ws_read_frame(
    sock: socket.socket,
    prefetch: bytearray,
    stop_event: threading.Event,
    *,
    max_payload: int = WS_MAX_CONTROL_MESSAGE_BYTES,
    idle_timeout: float = WS_STREAM_IDLE_TIMEOUT_SECONDS,
    on_idle: Optional[Callable[[], None]] = None,
    on_tick: Optional[Callable[[], None]] = None,
) -> Optional[tuple[bool, int, bytes]]:
    header = _recv_exact_buffered(
        sock,
        prefetch,
        2,
        stop_event,
        idle_timeout=idle_timeout,
        on_idle=on_idle,
        on_tick=on_tick,
    )
    if header is None:
        return None
    b0, b1 = header[0], header[1]
    fin = bool(b0 & 0x80)
    rsv = b0 & 0x70
    opcode = b0 & 0x0F
    masked = bool(b1 & 0x80)
    length = b1 & 0x7F
    if rsv != 0:
        raise _WSClose(1002, "rsv_not_supported")
    if not masked:
        raise _WSClose(1002, "client_frame_unmasked")
    if opcode >= 0x8:
        if opcode not in {0x8, 0x9, 0xA}:
            raise _WSClose(1002, "unknown_control_opcode")
        if not fin or length > WS_MAX_CONTROL_FRAME_PAYLOAD:
            raise _WSClose(1002, "invalid_control_frame")
    elif opcode not in {0x0, 0x1, 0x2}:
        raise _WSClose(1002, "unknown_data_opcode")
    if length == 126:
        ext = _recv_exact_buffered(
            sock, prefetch, 2, stop_event, idle_timeout=idle_timeout
        )
        if ext is None:
            raise _WSClose(1002, "truncated_length")
        (length,) = struct.unpack("!H", ext)
        if length < 126:
            raise _WSClose(1002, "noncanonical_length")
    elif length == 127:
        ext = _recv_exact_buffered(
            sock, prefetch, 8, stop_event, idle_timeout=idle_timeout
        )
        if ext is None:
            raise _WSClose(1002, "truncated_length")
        (length,) = struct.unpack("!Q", ext)
        if length & (1 << 63) or length < 65536:
            raise _WSClose(1002, "invalid_length")
    if length > max_payload:
        raise _WSClose(1009, "message_too_big")
    mask_key = _recv_exact_buffered(
        sock, prefetch, 4, stop_event, idle_timeout=idle_timeout
    )
    if mask_key is None:
        raise _WSClose(1002, "truncated_mask")
    raw_payload = _recv_exact_buffered(
        sock, prefetch, length, stop_event, idle_timeout=idle_timeout
    )
    if raw_payload is None:
        raise _WSClose(1002, "truncated_payload")
    return fin, opcode, _ws_unmask(raw_payload, mask_key)


def _ws_read_message(
    sock: socket.socket,
    prefetch: bytearray,
    send_frame: Callable[[int, bytes], None],
    stop_event: threading.Event,
    *,
    max_message_bytes: int = WS_MAX_CONTROL_MESSAGE_BYTES,
    idle_timeout: float = WS_STREAM_IDLE_TIMEOUT_SECONDS,
    on_tick: Optional[Callable[[], None]] = None,
) -> Optional[tuple[int, bytes]]:
    frag_opcode: Optional[int] = None
    frag_chunks: list[bytes] = []
    frag_size = 0
    while not stop_event.is_set():
        frame = _ws_read_frame(
            sock,
            prefetch,
            stop_event,
            max_payload=max_message_bytes,
            idle_timeout=idle_timeout,
            on_idle=(lambda: send_frame(0x9, b"keepalive")) if frag_opcode is None else None,
            on_tick=on_tick,
        )
        if frame is None:
            return None
        fin, opcode, payload = frame
        if opcode == 0x9:
            send_frame(0xA, payload)
            continue
        if opcode == 0xA:
            continue
        if opcode == 0x8:
            if len(payload) == 1:
                raise _WSClose(1002, "invalid_close_payload")
            close_code = 1000
            if len(payload) >= 2:
                (close_code,) = struct.unpack("!H", payload[:2])
                if not _ws_valid_close_code(close_code):
                    raise _WSClose(1002, "invalid_close_code")
                try:
                    payload[2:].decode("utf-8")
                except UnicodeDecodeError as exc:
                    raise _WSClose(1007, "invalid_close_reason") from exc
            try:
                send_frame(0x8, struct.pack("!H", close_code))
            except OSError:
                pass
            return None
        if opcode in {0x1, 0x2}:
            if frag_opcode is not None:
                raise _WSClose(1002, "overlapping_fragment")
            if fin:
                if opcode == 0x1:
                    try:
                        payload.decode("utf-8")
                    except UnicodeDecodeError as exc:
                        raise _WSClose(1007, "invalid_utf8") from exc
                return opcode, payload
            frag_opcode = opcode
            frag_chunks = [payload]
            frag_size = len(payload)
            continue
        if opcode == 0x0:
            if frag_opcode is None:
                raise _WSClose(1002, "unexpected_continuation")
            if frag_size + len(payload) > max_message_bytes:
                raise _WSClose(1009, "message_too_big")
            frag_chunks.append(payload)
            frag_size += len(payload)
            if fin:
                assembled = b"".join(frag_chunks)
                done_opcode = frag_opcode
                frag_opcode = None
                frag_chunks = []
                frag_size = 0
                if done_opcode == 0x1:
                    try:
                        assembled.decode("utf-8")
                    except UnicodeDecodeError as exc:
                        raise _WSClose(1007, "invalid_utf8") from exc
                return done_opcode, assembled
    return None


def _coerce_key_code(msg: Mapping[str, Any]) -> int:
    raw = msg.get("keyCode") if "keyCode" in msg else msg.get("keycode")
    if raw is not None:
        return _parse_strict_int(raw, minimum=1, maximum=767)
    name = msg.get("name")
    if isinstance(name, str) and name in _LINUX_KEYCODES:
        return _LINUX_KEYCODES[name]
    raise ServiceError("invalid_request", http_status=400)


_INPUT_COORDINATE = (None, 0, 4096)
_INPUT_WIRE_SPECS = {
    "tap": ("tap", {"x": _INPUT_COORDINATE, "y": _INPUT_COORDINATE}),
    "swipe": ("swipe", {"x1": _INPUT_COORDINATE, "y1": _INPUT_COORDINATE,
                          "x2": _INPUT_COORDINATE, "y2": _INPUT_COORDINATE,
                          "durationMs": (300, 16, 15000)}),
    "longpress": ("longpress", {"x": _INPUT_COORDINATE, "y": _INPUT_COORDINATE,
                                "durationMs": (800, 200, 15000)}),
    "pinch": ("pinch", {"cx": _INPUT_COORDINATE, "cy": _INPUT_COORDINATE,
                        "startRadius": (None, 10, 2000), "endRadius": (None, 10, 2000),
                        "durationMs": (400, 50, 15000)}),
    "pointerDown": ("down", {"slot": (0, 0, 9), "x": _INPUT_COORDINATE,
                              "y": _INPUT_COORDINATE, "pressure": (50, 0, 255)}),
    "pointerMove": ("move", {"slot": (0, 0, 9), "x": _INPUT_COORDINATE,
                              "y": _INPUT_COORDINATE, "pressure": (50, 0, 255)}),
    "pointerUp": ("up", {"slot": (0, 0, 9)}),
}


def _input_wire_command(kind: str, payload: Mapping[str, Any]) -> bytes:
    if kind == "key":
        if any(key not in {"type", "keyCode", "keycode", "name"} for key in payload):
            raise ServiceError("invalid_request")
        code = _coerce_key_code(payload)
        if code not in _LINUX_KEYCODES.values():
            raise ServiceError("invalid_request")
        return f"key {code}\n".encode("ascii")
    if kind == "text":
        text = payload.get("text")
        if any(key not in {"type", "text"} for key in payload) or not isinstance(text, str) or not text or "\0" in text:
            raise ServiceError("invalid_request")
        try:
            encoded = text.encode("utf-8")
        except UnicodeError as exc:
            raise ServiceError("invalid_request") from exc
        if len(encoded) > 2048:
            raise ServiceError("invalid_request")
        return b"text " + base64.b64encode(encoded) + b"\n"
    spec = _INPUT_WIRE_SPECS.get(kind)
    if spec is None:
        raise ServiceError("invalid_request")
    command, fields = spec
    extras = {"type", "x", "y", "pressure"} if kind == "pointerUp" else {"type"}
    if any(key not in fields and key not in extras for key in payload):
        raise ServiceError("invalid_request")
    values = " ".join(
        str(_parse_strict_int(payload.get(name, default), minimum=low, maximum=high))
        for name, (default, low, high) in fields.items()
    )
    if kind == "pinch" and payload["startRadius"] == payload["endRadius"]:
        raise ServiceError("invalid_request")
    return f"{command} {values}\n".encode("ascii")


class _WSInputBridge:
    """One bounded, acknowledged native input session per controlling WebSocket."""

    def __init__(self, daemon: Any) -> None:
        self.daemon = daemon
        self.socket: Optional[socket.socket] = None
        self.closed = False
        self.lock = threading.Lock()

    def send(self, kind: str, payload: Mapping[str, Any]) -> None:
        command = _input_wire_command(kind, payload)
        try:
            if self.socket is None:
                opened = self.daemon.open_input()
                opened.settimeout(2.0)
                with self.lock:
                    if self.closed:
                        opened.close()
                        raise _WSClose(1011, "input_disconnected")
                    self.socket = opened
            sock = self.socket
            if sock is None:
                raise _WSClose(1011, "input_disconnected")
            action_timeout_ms = 2000
            if kind in {"swipe", "longpress", "pinch"}:
                action_timeout_ms = min(
                    20000,
                    max(action_timeout_ms, int(payload.get("durationMs", 0)) + 2000),
                )
            sock.settimeout(action_timeout_ms / 1000)
            sock.sendall(command)
            reply = bytearray()
            deadline = time.monotonic() + action_timeout_ms / 1000
            while not reply.endswith(b"\n"):
                remaining = deadline - time.monotonic()
                if remaining <= 0 or len(reply) >= 4096:
                    raise _WSClose(1011, "input_response_invalid")
                sock.settimeout(remaining)
                chunk = sock.recv(min(512, 4096 - len(reply)))
                if not chunk:
                    raise _WSClose(1011, "input_disconnected")
                reply.extend(chunk)
            result = json.loads(reply.decode("utf-8"))
            if not isinstance(result, dict) or result.get("ok") is not True:
                raise _WSClose(1011, "input_failed")
        except (InstanceError, OSError) as exc:
            raise _WSClose(1011, "input_unavailable") from exc
        except (ValueError, UnicodeError) as exc:
            raise _WSClose(1011, "input_response_invalid") from exc

    def close(self) -> None:
        with self.lock:
            self.closed = True
            sock, self.socket = self.socket, None
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            sock.close()


class ServiceApplication:
    def __init__(
        self,
        project_root: Path,
        *,
        state_home: Optional[Path] = None,
        tool_caller: Callable[[MCPRuntime, str, dict[str, Any]], Any] = call_tool,
        runtime_resolver: Optional[Callable[[str], MCPRuntime]] = None,
        fleet_caller: Callable[..., Any] = call_fleet_tool,
        research_factory: Optional[Callable[[MCPRuntime], Any]] = None,
    ):
        self.project_root = Path(project_root).resolve()
        self.state_home = Path(state_home).resolve() if state_home else None
        self.access = AccessStore(self.project_root, state_home=self.state_home)
        self._tool_caller = tool_caller
        self._runtime_resolver = runtime_resolver
        self._fleet_caller = fleet_caller
        self._research_factory = research_factory
        self._thread_locks: dict[str, threading.RLock] = {}
        self._thread_locks_guard = threading.Lock()

    def _make_research_controller(self, runtime: MCPRuntime) -> Any:
        if self._research_factory is not None:
            return self._research_factory(runtime)
        return ResearchController(
            runtime.manager,
            daemon_factory=lambda _timeout: runtime.daemon,
        )

    def _private_roots(
        self,
        context: Optional[InstanceContext] = None,
    ) -> tuple[str, ...]:
        roots = [str(self.project_root), str(Path.home())]
        if self.state_home is not None:
            roots.append(str(self.state_home))
        if context is not None:
            roots.append(str(context.project_root))
            roots.append(str(context.state_root))
        return tuple(dict.fromkeys(r for r in roots if r))

    def sanitize(
        self,
        value: Any,
        context: Optional[InstanceContext] = None,
    ) -> Any:
        return _sanitize_value(value, self._private_roots(context))

    def _thread_lock(self, instance_id: str) -> threading.RLock:
        with self._thread_locks_guard:
            return self._thread_locks.setdefault(instance_id, threading.RLock())

    @contextmanager
    def _thread_operation_lock(self, instance_id: str) -> Iterator[None]:
        lock = self._thread_lock(instance_id)
        if not lock.acquire(blocking=False):
            raise ServiceError("instance_busy", http_status=503, rpc_code=-32000)
        try:
            yield
        finally:
            lock.release()

    def _resolve_runtime(self, instance: str) -> MCPRuntime:
        if self._runtime_resolver is not None:
            return self._runtime_resolver(instance)
        context, config, lease = resolve_instance(
            instance,
            project_root=self.project_root,
            state_home=self.state_home,
        )
        manager = RuntimeManager(context, config, lease)
        daemon = DaemonClient(context, lease, manager.docker_base_cmd())
        # Feature tools use MCPRuntime's shared bootstrap prerequisite; explicit
        # observational tools such as health/status remain non-converging.
        return MCPRuntime(
            context,
            config,
            lease,
            manager,
            daemon,
            operation_lock_timeout_seconds=0,
        )

    def resolve_authorized_runtime(
        self,
        grant: AccessGrant,
        instance: str,
        *,
        required_scope: str,
    ) -> MCPRuntime:
        if not grant.permits_scope(required_scope):
            raise ServiceError(
                "insufficient_scope", http_status=403, rpc_code=-32001
            )
        if not isinstance(instance, str) or not INSTANCE_NAME_RE.fullmatch(instance):
            raise ServiceError("instance_invalid", http_status=400)
        if not grant.permits_instance_name(instance):
            raise ServiceError("instance_not_available", http_status=404)
        try:
            runtime = self._resolve_runtime(instance)
        except (InstanceError, OSError) as exc:
            raise ServiceError("instance_not_available", http_status=404) from exc
        if (
            runtime.context.project_root.resolve() != self.project_root
            or not grant.permits_instance(runtime.context)
        ):
            raise ServiceError("instance_not_available", http_status=404)
        return runtime

    @contextmanager
    def locked_authorized_runtime(
        self,
        grant: AccessGrant,
        instance: str,
        *,
        required_scope: str,
        check_regeneration: bool = True,
        migrate_legacy: bool = True,
        check_snapshot: bool = True,
    ) -> Iterator[MCPRuntime]:
        initial = self.resolve_authorized_runtime(
            grant, instance, required_scope=required_scope
        )
        with self._thread_operation_lock(initial.context.instance_id):
            with _instance_operation_lock(initial.context):
                try:
                    current = self._resolve_runtime(instance)
                except (InstanceError, OSError) as exc:
                    raise ServiceError(
                        "instance_not_available", http_status=404
                    ) from exc
                if (
                    current.context.instance_id != initial.context.instance_id
                    or current.context.project_root.resolve() != self.project_root
                    or not grant.permits_instance(current.context)
                ):
                    raise ServiceError("instance_not_available", http_status=404)
                current = replace(current, operation_lock_held=True)
                current.manager.operation_lock_held = True
                if check_snapshot:
                    try:
                        SnapshotStore.assert_runtime_mutation_allowed(current.manager)
                    except SnapshotError as exc:
                        raise ServiceError(exc.code, http_status=409) from exc
                if check_regeneration:
                    try:
                        regeneration = RegenerationJournal(current.context).load()
                    except IdentityError as exc:
                        raise ServiceError(exc.code, http_status=409) from exc
                    if regeneration is not None:
                        raise ServiceError(
                            "device_regeneration_pending",
                            http_status=409,
                            data={"phase": regeneration["phase"]},
                        )
                if migrate_legacy:
                    migrate_fn = getattr(
                        current.manager, "migrate_legacy_token_state", None
                    )
                    if callable(migrate_fn):
                        migrate_fn()
                yield current

    def authorized_instances(self, grant: AccessGrant) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for row in list_instances(
            project_root=self.project_root,
            state_home=self.state_home,
        ):
            name = row.get("instanceName")
            if not isinstance(name, str):
                continue
            try:
                context, cfg, lease = resolve_instance(
                    name,
                    project_root=self.project_root,
                    state_home=self.state_home,
                    migrate_legacy=False,
                )
            except InstanceError:
                continue
            if (
                context.project_root.resolve() == self.project_root
                and grant.permits_instance(context)
            ):
                from .archetypes import ArchetypeError, DEFAULT_ARCHETYPE, load_archetype
                arch_name = getattr(cfg, "device_archetype", DEFAULT_ARCHETYPE)
                row_data: dict[str, Any] = {
                    **context.public_dict(),
                    "slot": lease.slot,
                    "state": lease.state,
                    "archetype": arch_name,
                }
                try:
                    arch = load_archetype(arch_name, self.project_root)
                except ArchetypeError:
                    try:
                        arch = load_archetype(arch_name, Path(__file__).resolve().parents[2])
                    except ArchetypeError:
                        arch = None
                if arch is not None:
                    row_data["archetype"] = arch.archetype_id
                    row_data["display"] = {
                        "width": arch.display_width,
                        "height": arch.display_height,
                    }
                rows.append(row_data)
        return rows

    def _authorized_fleet_targets(
        self,
        grant: AccessGrant,
        instances: Optional[Any],
        all_instances: bool,
        *,
        require_explicit: bool = False,
    ) -> list[str]:
        authorized = {
            row["instanceName"]: row for row in self.authorized_instances(grant)
        }
        has_explicit = instances is not None and not (
            isinstance(instances, str) and not instances.strip()
        )
        if all_instances and has_explicit:
            raise ServiceError("ambiguous_targets", http_status=400)
        if not has_explicit and not all_instances:
            if require_explicit:
                raise ServiceError("no_targets_selected", http_status=400)
            return sorted(authorized)
        if all_instances:
            return sorted(authorized)
        raw_items: list[str]
        if isinstance(instances, str):
            raw_items = [part.strip() for part in instances.split(",")]
        elif isinstance(instances, list):
            raw_items = []
            for item in instances:
                if not isinstance(item, str):
                    raise ServiceError("invalid_instance_name", http_status=400)
                raw_items.append(item.strip())
        else:
            raise ServiceError("invalid_instance_name", http_status=400)
        if not raw_items:
            raise ServiceError("no_targets_selected", http_status=400)
        selected: list[str] = []
        seen: set[str] = set()
        for name in raw_items:
            if not INSTANCE_NAME_RE.fullmatch(name):
                raise ServiceError("invalid_instance_name", http_status=400)
            if name in seen:
                raise ServiceError("duplicate_instance_target", http_status=400)
            if name not in authorized:
                raise ServiceError("instance_not_available", http_status=404)
            seen.add(name)
            selected.append(name)
        return selected

    def _call_fleet(
        self,
        grant: AccessGrant,
        arguments: dict[str, Any],
        *,
        allowed_instances: list[str],
    ) -> dict[str, Any]:
        if self._fleet_caller is call_fleet_tool:
            raw = call_fleet_tool(
                self.project_root,
                arguments,
                state_home=self.state_home,
                allowed_instances=allowed_instances,
            )
            return self.sanitize(raw)
        raw = self._fleet_caller(
            self.project_root,
            arguments,
            state_home=self.state_home,
            allowed_instances=allowed_instances,
        )
        if isinstance(raw, dict) and "content" in raw:
            value, _ = _tool_result_to_value(raw)
            return self.sanitize(value)
        return self.sanitize(raw)

    def fleet_status(
        self,
        grant: AccessGrant,
        *,
        instances: Optional[Any] = None,
        all_instances: bool = False,
        concurrency: int = 4,
    ) -> dict[str, Any]:
        if not grant.permits_scope("read"):
            raise ServiceError(
                "insufficient_scope", http_status=403, rpc_code=-32001
            )
        workers = _parse_strict_int(concurrency, minimum=1, maximum=8, error="invalid_concurrency")
        targets = self._authorized_fleet_targets(grant, instances, all_instances)
        if not targets:
            return {
                "ok": True,
                "schema": FLEET_SCHEMA,
                "action": "status",
                "summary": {"total": 0, "succeeded": 0, "failed": 0},
                "results": [],
            }
        if len(targets) > 32:
            raise ServiceError("fleet_target_limit", http_status=400)
        return self._call_fleet(
            grant,
            {"op": "status", "instances": targets, "allInstances": False, "concurrency": workers},
            allowed_instances=targets,
        )

    def fleet_execute(
        self,
        grant: AccessGrant,
        payload: Mapping[str, Any],
    ) -> dict[str, Any]:
        policy = REMOTE_TOOL_POLICIES["xenoid_fleet"]
        op = payload.get("op")
        if not isinstance(op, str) or not policy.op_policies or op not in policy.op_policies:
            raise ServiceError("invalid_tool_arguments", http_status=400)
        op_pol = policy.op_policies[op]
        if not grant.permits_scope(op_pol.scope):
            raise ServiceError("insufficient_scope", http_status=403, rpc_code=-32001)
        schema = _filtered_schema(_remote_tool_catalog()["xenoid_fleet"], policy, grant)
        validated = _validate_arguments(schema, payload)
        if op == "snapshot" and validated.get("operation") not in ("create", "list"):
            raise ServiceError(
                "invalid_tool_arguments",
                http_status=400,
                data={"detail": "remote fleet snapshot only permits create or list"},
            )
        targets = self._authorized_fleet_targets(
            grant,
            validated.get("instances"),
            validated.get("allInstances", False),
            require_explicit=(op != "status"),
        )
        if op == "status" and not targets:
            return {
                "ok": True,
                "schema": FLEET_SCHEMA,
                "action": "status",
                "summary": {"total": 0, "succeeded": 0, "failed": 0},
                "results": [],
            }
        if not targets:
            raise ServiceError("no_targets_selected", http_status=400)
        if len(targets) > 32:
            raise ServiceError("fleet_target_limit", http_status=400)
        return self._call_fleet(
            grant,
            {**validated, "instances": targets, "allInstances": False},
            allowed_instances=targets,
        )

    def create_or_clone_instance(
        self,
        grant: AccessGrant,
        payload: Mapping[str, Any],
    ) -> dict[str, Any]:
        if not grant.permits_scope("admin"):
            raise ServiceError(
                "insufficient_scope", http_status=403, rpc_code=-32001
            )
        if not isinstance(payload, Mapping):
            raise ServiceError("invalid_request", http_status=400)
        allowed = {
            "name",
            "archetype",
            "allowIsaMismatch",
            "fromInstance",
            "cloneData",
            "fromSnapshot",
            "keepDeviceIdentity",
            "country",
            "noGoogleServices",
            "overrides",
        }
        if set(payload) - allowed:
            raise ServiceError("invalid_request", http_status=400)
        requested_archetype: Optional[str] = None
        if payload.get("archetype") is not None:
            raw_arch = payload.get("archetype")
            if not isinstance(raw_arch, str) or not raw_arch.strip():
                raise ServiceError("archetype_invalid", http_status=400)
            from .archetypes import ArchetypeError, load_archetype

            try:
                arch = load_archetype(raw_arch, self.project_root)
            except ArchetypeError as exc:
                raise ServiceError(exc.code, http_status=400) from exc
            requested_archetype = arch.archetype_id
        staged_country: Optional[str] = None
        if payload.get("country") is not None:
            raw_country = payload.get("country")
            if not isinstance(raw_country, str):
                raise ServiceError("invalid_request", http_status=400)
            try:
                staged_country = normalize_country(raw_country)
            except (CellularError, LocationError) as exc:
                raise ServiceError(exc.code, http_status=400) from exc
        no_google = payload.get("noGoogleServices", False)
        if not isinstance(no_google, bool):
            raise ServiceError("invalid_request", http_status=400)
        name = payload.get("name")
        if not isinstance(name, str) or not INSTANCE_NAME_RE.fullmatch(name):
            raise ServiceError("instance_invalid", http_status=400)
        if not grant.permits_instance_name(name):
            raise ServiceError("instance_not_authorized", http_status=403)
        from_instance = payload.get("fromInstance")
        if from_instance is not None and (
            not isinstance(from_instance, str)
            or not INSTANCE_NAME_RE.fullmatch(from_instance)
        ):
            raise ServiceError("instance_invalid", http_status=400)
        clone_data = payload.get("cloneData", False)
        if not isinstance(clone_data, bool):
            raise ServiceError("invalid_request", http_status=400)
        from_snapshot = payload.get("fromSnapshot")
        if from_snapshot is not None and (
            not isinstance(from_snapshot, str)
            or not _SNAPSHOT_NAME_RE.fullmatch(from_snapshot)
        ):
            raise ServiceError("invalid_snapshot_name", http_status=400)
        keep_identity = payload.get("keepDeviceIdentity", False)
        if not isinstance(keep_identity, bool):
            raise ServiceError("invalid_request", http_status=400)
        raw_overrides = payload.get("overrides")
        overrides: Optional[dict[str, Any]] = None
        if raw_overrides is not None:
            if not isinstance(raw_overrides, Mapping):
                raise ServiceError("invalid_request", http_status=400)
            if set(raw_overrides) - _REMOTE_INSTANCE_OVERRIDE_FIELDS:
                raise ServiceError("invalid_request", http_status=400)
            overrides = dict(raw_overrides)
        if requested_archetype is not None:
            from .archetypes import host_isa_compatible, load_archetype

            arch = load_archetype(requested_archetype, self.project_root)
            allow_isa = bool(payload.get("allowIsaMismatch", False))
            if not host_isa_compatible(arch) and not allow_isa:
                raise ServiceError("archetype_isa_mismatch", http_status=400)
            overrides = {
                "image": arch.base_image,
                "display_refresh_hz": arch.display_refresh_hz,
                **(overrides or {}),
                "device_archetype": arch.archetype_id,
                **({"allow_isa_mismatch": True} if allow_isa else {}),
            }
        if no_google:
            overrides = {
                **(overrides or {}),
                "google_services_provider": PROVIDER_NONE,
                "google_services_release": PROVIDER_NONE,
            }
        if (clone_data or from_snapshot is not None) and from_instance is None:
            raise ServiceError("invalid_request", http_status=400)
        if from_instance is not None and from_instance == name:
            raise ServiceError("resource_conflict", http_status=409)

        try:
            if from_instance is not None and (clone_data or from_snapshot is not None):
                with self.locked_authorized_runtime(
                    grant,
                    from_instance,
                    required_scope="admin",
                    check_regeneration=True,
                    migrate_legacy=False,
                    check_snapshot=False,
                ) as source_runtime:
                    store = SnapshotStore(
                        source_runtime.manager, state_home=self.state_home
                    )
                    cloned = store.clone(
                        name,
                        source_snapshot=from_snapshot,
                        keep_device_identity=keep_identity,
                        overrides=overrides,
                    )
                new_ctx, new_cfg, new_lease = resolve_instance(
                    name,
                    project_root=self.project_root,
                    state_home=self.state_home,
                    migrate_legacy=False,
                )
                if new_ctx.project_root.resolve() != self.project_root:
                    raise ServiceError("instance_identity_mismatch", http_status=500)
                if staged_country is not None:
                    loc = LocationStateStore(new_ctx.state_root, new_cfg.network_dns_servers)
                    loc.ensure(new_ctx.instance_id, staged_country)
                    loc.set_desired(staged_country)
                return self.sanitize(
                    {
                        "ok": True,
                        "cloned": True,
                        "cloneData": True,
                        "instance": new_ctx.public_dict(),
                        "slot": new_lease.slot,
                        "state": new_lease.state,
                        "sourceInstance": from_instance,
                        "sourceSnapshot": from_snapshot,
                        **({"stagedCountry": staged_country} if staged_country else {}),
                        "regenerateOnFirstUp": bool(
                            cloned.get("regenerateOnFirstUp", not keep_identity)
                        ),
                    },
                    new_ctx,
                )
            if from_instance is not None:
                # Verify source belongs to fixed project and caller grant.
                self.resolve_authorized_runtime(
                    grant, from_instance, required_scope="admin"
                )
            context, cfg, lease = initialize_instance(
                name,
                project_root=self.project_root,
                state_home=self.state_home,
                overrides=overrides,
                from_instance=from_instance,
            )
            if context.project_root.resolve() != self.project_root:
                raise ServiceError("instance_identity_mismatch", http_status=500)
            if staged_country is not None:
                loc = LocationStateStore(context.state_root, cfg.network_dns_servers)
                loc.ensure(context.instance_id, staged_country)
                loc.set_desired(staged_country)
            result: dict[str, Any] = {
                "ok": True,
                "cloned": from_instance is not None,
                "cloneData": False,
                "instance": context.public_dict(),
                "slot": lease.slot,
                "state": lease.state,
                **({"stagedCountry": staged_country} if staged_country else {}),
            }
            if from_instance is not None:
                result["sourceInstance"] = from_instance
            return self.sanitize(result, context)
        except SnapshotError as exc:
            status = (
                404
                if exc.code == "snapshot_not_found"
                else (
                    409
                    if exc.code
                    in {
                        "snapshot_clone_destination_exists",
                        "snapshot_clone_identity_conflict",
                        "snapshot_recovery_required",
                    }
                    else (503 if exc.code == "engine_unavailable" else 400)
                )
            )
            raise ServiceError(exc.code, http_status=status) from exc
        except InstanceError as exc:
            status = (
                409
                if exc.code in {"resource_conflict", "resource_pool_exhausted"}
                else (503 if exc.code in {"instance_busy", "engine_unavailable"} else 400)
            )
            raise ServiceError(exc.code, http_status=status) from exc

    def delete_instance(
        self,
        grant: AccessGrant,
        instance: str,
        *,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        with self.locked_authorized_runtime(
            grant,
            instance,
            required_scope="admin",
            check_regeneration=False,
            migrate_legacy=False,
        ) as current:
            engine = current.manager.delete_owned_runtime(dry_run=dry_run)
            if not isinstance(engine, Mapping) or engine.get("ok") is not True:
                code = (
                    str(engine.get("error") or "resource_conflict")
                    if isinstance(engine, Mapping)
                    else "resource_conflict"
                )
                status = 503 if code == "engine_unavailable" else 409
                raise ServiceError(code, http_status=status)
            if dry_run:
                return self.sanitize(
                    {
                        "schema": "dev.xenoid.instance-delete/v1",
                        "ok": True,
                        "dryRun": True,
                        "instance": current.context.public_dict(),
                        "engine": dict(engine),
                        "record": {
                            "slot": current.lease.slot,
                            "configPresent": current.context.config_path.is_file(),
                            "statePresent": current.context.state_root.is_dir(),
                        },
                    },
                    current.context,
                )
            try:
                record = delete_instance_record(current.context)
            except InstanceError as exc:
                raise ServiceError(exc.code, http_status=409) from exc
            return self.sanitize(
                {
                    "schema": "dev.xenoid.instance-delete/v1",
                    "ok": True,
                    "dryRun": False,
                    "instance": current.context.public_dict(),
                    "engine": dict(engine),
                    "record": record,
                },
                current.context,
            )

    def take_screenshot(
        self,
        grant: AccessGrant,
        instance: str,
        *,
        max_size: int = 1080,
        fmt: str = "png",
        quality: int = 85,
    ) -> tuple[bytes, str]:
        runtime = self.resolve_authorized_runtime(
            grant, instance, required_scope="read"
        )
        try:
            with command_timeout(30.0):
                raw = runtime.daemon.screenshot(
                    max_size=max_size, fmt=fmt, quality=quality
                )
        except InstanceError as exc:
            status = (
                400
                if exc.code == "invalid_request"
                else (413 if exc.code == "response_too_large" else 503)
            )
            raise ServiceError(exc.code, http_status=status) from exc
        except Exception as exc:
            raise ServiceError("screenshot_failed", http_status=502) from exc
        if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_SCREENSHOT_BYTES:
            raise ServiceError("daemon_response_invalid", http_status=502)
        valid_magic = (
            raw.startswith(b"\x89PNG\r\n\x1a\n")
            if fmt == "png"
            else raw.startswith(b"\xff\xd8\xff")
        )
        if not valid_magic:
            raise ServiceError("daemon_response_invalid", http_status=502)
        return raw, ("image/png" if fmt == "png" else "image/jpeg")

    def install_uploaded_apk(
        self,
        grant: AccessGrant,
        instance: str,
        host_stage: Path,
    ) -> dict[str, Any]:
        with self.locked_authorized_runtime(
            grant, instance, required_scope="control"
        ) as current:
            remote_path = f"/data/local/tmp/.apk-upload-{secrets.token_hex(16)}.apk"
            if not _APK_GUEST_STAGE_RE.fullmatch(remote_path):
                raise ServiceError("apk_staging_invalid", http_status=500)
            try:
                upload = current.manager.adb(["push", str(host_stage), remote_path])
                if not isinstance(upload, Mapping) or upload.get("ok") is not True:
                    raise ServiceError("apk_upload_failed", http_status=502)
                install = current.daemon.app_install(remote_path)
            except ServiceError:
                raise
            except InstanceError as exc:
                raise ServiceError(exc.code, http_status=502) from exc
            except Exception as exc:
                raise ServiceError("apk_install_failed", http_status=502) from exc
            finally:
                try:
                    current.manager.adb(["shell", "rm", "-f", remote_path])
                except Exception:
                    pass
            if not isinstance(install, Mapping):
                raise ServiceError("daemon_response_invalid", http_status=502)
            return self.sanitize(dict(install), current.context)

    def upload_camera_media(
        self,
        grant: AccessGrant,
        instance: str,
        kind: str,
        host_stage: Path,
    ) -> dict[str, Any]:
        if kind not in {"photo", "video"}:
            raise ServiceError("endpoint_not_found", http_status=404)
        with self.locked_authorized_runtime(
            grant, instance, required_scope="control"
        ) as current:
            staging_path: Optional[str] = None
            try:
                staged = current.manager.stage_camera_source(str(host_stage))
                if not isinstance(staged, Mapping) or staged.get("ok") is not True:
                    raise ServiceError("camera_upload_failed", http_status=502)
                staging_path = staged.get("stagingPath")
                size = staged.get("size")
                digest = staged.get("sha256")
                if (
                    not isinstance(staging_path, str)
                    or not isinstance(size, int)
                    or isinstance(size, bool)
                    or not isinstance(digest, str)
                ):
                    raise ServiceError("camera_upload_failed", http_status=502)
                result = current.daemon.camera_source(kind, staging_path, size, digest)
            except ServiceError:
                raise
            except InstanceError as exc:
                raise ServiceError(exc.code, http_status=502) from exc
            except Exception as exc:
                raise ServiceError("camera_source_failed", http_status=502) from exc
            finally:
                if staging_path is not None:
                    try:
                        current.manager.cleanup_camera_staging(staging_path)
                    except Exception:
                        pass
            if not isinstance(result, Mapping):
                raise ServiceError("daemon_response_invalid", http_status=502)
            return self.sanitize(dict(result), current.context)

    def import_proxy_source(
        self,
        grant: AccessGrant,
        instance: str,
        *,
        source: str,
        kind: Optional[str] = None,
        enable: bool = True,
        selected_node: str = "",
        udp_allowed: Optional[bool] = None,
        allow_insecure_http: bool = False,
        ipv6_allowed: bool = True,
    ) -> dict[str, Any]:
        if not isinstance(source, str) or not source.strip():
            raise ServiceError("source_invalid", http_status=400)
        try:
            source_bytes = len(source.encode("utf-8"))
        except UnicodeError as exc:
            raise ServiceError("source_invalid", http_status=400) from exc
        if not 0 < source_bytes <= PROXY_MAX_SOURCE_BYTES:
            raise ServiceError(
                "source_too_large"
                if source_bytes > PROXY_MAX_SOURCE_BYTES
                else "source_invalid",
                http_status=413 if source_bytes > PROXY_MAX_SOURCE_BYTES else 400,
            )
        resolved_kind = kind or _infer_proxy_kind(source)
        if resolved_kind not in {"endpoint", "uri_list", "clash", "subscription"}:
            raise ServiceError("source_invalid", http_status=400)
        if (
            not isinstance(enable, bool)
            or not isinstance(selected_node, str)
            or len(selected_node) > 128
            or "\0" in selected_node
            or not isinstance(allow_insecure_http, bool)
            or not isinstance(ipv6_allowed, bool)
        ):
            raise ServiceError("invalid_request", http_status=400)
        if udp_allowed is None:
            stripped = source.strip().lower()
            effective_udp = not (
                resolved_kind == "endpoint"
                and (stripped.startswith("http://") or stripped.startswith("https://"))
            )
        elif isinstance(udp_allowed, bool):
            effective_udp = udp_allowed
        else:
            raise ServiceError("invalid_request", http_status=400)

        with self.locked_authorized_runtime(
            grant, instance, required_scope="control"
        ) as current:
            try:
                controller = ProxyController(
                    current.context,
                    current.config,
                    current.lease,
                    current.manager,
                    current.daemon,
                )
                result = controller.set_source(
                    resolved_kind,
                    source,
                    enable,
                    selected_node=selected_node,
                    udp_allowed=effective_udp,
                    allow_insecure_http=allow_insecure_http,
                    ipv6_allowed=ipv6_allowed,
                )
            except InstanceError as exc:
                raise ServiceError(exc.code, http_status=400) from exc
            except Exception as exc:
                raise ServiceError("proxy_import_failed", http_status=502) from exc
            if not isinstance(result, Mapping):
                raise ServiceError("daemon_response_invalid", http_status=502)
            return self.sanitize(dict(result), current.context)

    def ui_hierarchy(self, grant: AccessGrant, instance: str) -> dict[str, Any]:
        runtime = self.resolve_authorized_runtime(
            grant, instance, required_scope="read"
        )
        try:
            with command_timeout(30.0):
                result = runtime.daemon.ui_hierarchy()
        except InstanceError as exc:
            raise ServiceError(exc.code, http_status=502) from exc
        except Exception as exc:
            raise ServiceError("ui_hierarchy_failed", http_status=502) from exc
        if not isinstance(result, Mapping):
            raise ServiceError("daemon_response_invalid", http_status=502)
        return self.sanitize(dict(result), runtime.context)

    def ui_action(
        self,
        grant: AccessGrant,
        instance: str,
        payload: Mapping[str, Any],
    ) -> dict[str, Any]:
        if not isinstance(payload, Mapping):
            raise ServiceError("invalid_request", http_status=400)
        allowed = {"op", "selector", "text", "durationMs", "direction", "timeoutMs"}
        if set(payload) - allowed or not isinstance(payload.get("op"), str):
            raise ServiceError("invalid_request", http_status=400)
        with self.locked_authorized_runtime(
            grant, instance, required_scope="control"
        ) as current:
            try:
                result = current.daemon.ui_action(dict(payload))
            except InstanceError as exc:
                raise ServiceError(exc.code, http_status=502) from exc
            except Exception as exc:
                raise ServiceError("ui_action_failed", http_status=502) from exc
            if not isinstance(result, Mapping):
                raise ServiceError("daemon_response_invalid", http_status=502)
            return self.sanitize(dict(result), current.context)

    def automation_jobs_list(
        self, grant: AccessGrant, instance: str
    ) -> dict[str, Any]:
        runtime = self.resolve_authorized_runtime(
            grant, instance, required_scope="read"
        )
        try:
            result = runtime.daemon.automation_jobs()
        except InstanceError as exc:
            raise ServiceError(exc.code, http_status=502) from exc
        except Exception as exc:
            raise ServiceError("automation_jobs_failed", http_status=502) from exc
        if not isinstance(result, Mapping):
            raise ServiceError("daemon_response_invalid", http_status=502)
        return self.sanitize(dict(result), runtime.context)

    def automation_job_start(
        self,
        grant: AccessGrant,
        instance: str,
        payload: Mapping[str, Any],
    ) -> dict[str, Any]:
        if not isinstance(payload, Mapping):
            raise ServiceError("invalid_request", http_status=400)
        if set(payload) - {"name", "script", "timeoutMs"}:
            raise ServiceError("invalid_request", http_status=400)
        name = payload.get("name", "console-task.js")
        script = payload.get("script")
        timeout_ms = _parse_strict_int(
            payload.get("timeoutMs", 60000), minimum=1000, maximum=1800000
        )
        if (
            not isinstance(name, str)
            or not name.strip()
            or len(name) > 128
            or not isinstance(script, str)
            or not script.strip()
            or len(script.encode("utf-8")) > MAX_AUTOMATION_SCRIPT_BYTES
        ):
            raise ServiceError("invalid_request", http_status=400)
        with self.locked_authorized_runtime(
            grant, instance, required_scope="control"
        ) as current:
            try:
                result = current.daemon.automation_job_start(
                    name.strip(), script, timeout_ms
                )
            except InstanceError as exc:
                raise ServiceError(exc.code, http_status=502) from exc
            except Exception as exc:
                raise ServiceError("automation_job_start_failed", http_status=502) from exc
            if not isinstance(result, Mapping):
                raise ServiceError("daemon_response_invalid", http_status=502)
            return self.sanitize(dict(result), current.context)

    def automation_job_status(
        self, grant: AccessGrant, instance: str, job_id: str
    ) -> dict[str, Any]:
        if not _JOB_ID_RE.fullmatch(job_id or ""):
            raise ServiceError("invalid_request", http_status=400)
        runtime = self.resolve_authorized_runtime(
            grant, instance, required_scope="read"
        )
        try:
            result = runtime.daemon.automation_job_status(job_id)
        except InstanceError as exc:
            raise ServiceError(exc.code, http_status=502) from exc
        except Exception as exc:
            raise ServiceError("automation_job_status_failed", http_status=502) from exc
        if not isinstance(result, Mapping):
            raise ServiceError("daemon_response_invalid", http_status=502)
        return self.sanitize(dict(result), runtime.context)

    def automation_job_cancel(
        self, grant: AccessGrant, instance: str, job_id: str
    ) -> dict[str, Any]:
        if not _JOB_ID_RE.fullmatch(job_id or ""):
            raise ServiceError("invalid_request", http_status=400)
        runtime = self.resolve_authorized_runtime(
            grant, instance, required_scope="control"
        )
        try:
            result = runtime.daemon.automation_job_cancel(job_id)
        except InstanceError as exc:
            raise ServiceError(exc.code, http_status=502) from exc
        except Exception as exc:
            raise ServiceError("automation_job_cancel_failed", http_status=502) from exc
        if not isinstance(result, Mapping):
            raise ServiceError("daemon_response_invalid", http_status=502)
        return self.sanitize(dict(result), runtime.context)

    def remote_input(
        self, grant: AccessGrant, instance: str, kind: str, payload: Mapping[str, Any]
    ) -> dict[str, Any]:
        with self.locked_authorized_runtime(
            grant, instance, required_scope="control"
        ) as runtime:
            return self._remote_input_unlocked(runtime, kind, payload)

    def _remote_input_unlocked(
        self, runtime: MCPRuntime, kind: str, payload: Mapping[str, Any]
    ) -> dict[str, Any]:
        if not isinstance(payload, Mapping):
            raise ServiceError("invalid_request", http_status=400)
        try:
            if kind == "tap":
                if set(payload) != {"x", "y"}:
                    raise ServiceError("invalid_request", http_status=400)
                result = runtime.daemon.tap(
                    _parse_strict_int(payload["x"], minimum=0, maximum=4096),
                    _parse_strict_int(payload["y"], minimum=0, maximum=4096),
                )
            elif kind == "swipe":
                if set(payload) - {"x1", "y1", "x2", "y2", "durationMs"} or not {
                    "x1",
                    "y1",
                    "x2",
                    "y2",
                }.issubset(payload):
                    raise ServiceError("invalid_request", http_status=400)
                result = runtime.daemon.swipe(
                    _parse_strict_int(payload["x1"], minimum=0, maximum=4096),
                    _parse_strict_int(payload["y1"], minimum=0, maximum=4096),
                    _parse_strict_int(payload["x2"], minimum=0, maximum=4096),
                    _parse_strict_int(payload["y2"], minimum=0, maximum=4096),
                    _parse_strict_int(
                        payload.get("durationMs", 300), minimum=16, maximum=15000
                    ),
                )
            elif kind == "longpress":
                if set(payload) - {"x", "y", "durationMs"} or not {"x", "y"}.issubset(
                    payload
                ):
                    raise ServiceError("invalid_request", http_status=400)
                result = runtime.daemon.longpress(
                    _parse_strict_int(payload["x"], minimum=0, maximum=4096),
                    _parse_strict_int(payload["y"], minimum=0, maximum=4096),
                    _parse_strict_int(
                        payload.get("durationMs", 800), minimum=200, maximum=15000
                    ),
                )
            elif kind == "pinch":
                required = {"cx", "cy", "startRadius", "endRadius"}
                if set(payload) - (required | {"durationMs"}) or not required.issubset(
                    payload
                ):
                    raise ServiceError("invalid_request", http_status=400)
                start_r = _parse_strict_int(
                    payload["startRadius"], minimum=10, maximum=2000
                )
                end_r = _parse_strict_int(
                    payload["endRadius"], minimum=10, maximum=2000
                )
                if start_r == end_r:
                    raise ServiceError("invalid_request", http_status=400)
                result = runtime.daemon.pinch(
                    _parse_strict_int(payload["cx"], minimum=0, maximum=4096),
                    _parse_strict_int(payload["cy"], minimum=0, maximum=4096),
                    start_r,
                    end_r,
                    _parse_strict_int(
                        payload.get("durationMs", 400), minimum=50, maximum=15000
                    ),
                )
            elif kind == "key":
                if set(payload) - {"keyCode", "keycode", "name"}:
                    raise ServiceError("invalid_request", http_status=400)
                result = runtime.daemon.input_key(_coerce_key_code(payload))
            elif kind == "text":
                if set(payload) != {"text"}:
                    raise ServiceError("invalid_request", http_status=400)
                text = payload["text"]
                if (
                    not isinstance(text, str)
                    or not 1 <= len(text) <= 4096
                    or "\0" in text
                ):
                    raise ServiceError("invalid_request", http_status=400)
                result = runtime.daemon.input_text(text)
            else:
                raise ServiceError("endpoint_not_found", http_status=404)
        except ServiceError:
            raise
        except InstanceError as exc:
            raise ServiceError(exc.code, http_status=502) from exc
        except Exception as exc:
            raise ServiceError("input_failed", http_status=502) from exc
        if not isinstance(result, Mapping):
            raise ServiceError("daemon_response_invalid", http_status=502)
        return self.sanitize(dict(result), runtime.context)

    def read_logcat(
        self,
        grant: AccessGrant,
        instance: str,
        *,
        package: Optional[str] = None,
        tag: Optional[str] = None,
        level: str = "V",
        lines: int = 200,
    ) -> dict[str, Any]:
        runtime = self.resolve_authorized_runtime(
            grant, instance, required_scope="read"
        )
        line_count = _parse_strict_int(
            lines, minimum=1, maximum=MAX_REMOTE_LOGCAT_LINES
        )
        if not isinstance(level, str) or level not in _LOGCAT_LEVELS:
            raise ServiceError("invalid_request", http_status=400)
        clean_pkg = package.strip() if isinstance(package, str) and package.strip() else None
        clean_tag = tag.strip() if isinstance(tag, str) and tag.strip() else None
        try:
            with command_timeout(30.0):
                raw = self._make_research_controller(runtime).logcat_read(
                    package=clean_pkg,
                    tag=clean_tag,
                    min_level=level,
                    lines=line_count,
                )
        except (InstanceError, ResearchError) as exc:
            raise ServiceError(exc.code, http_status=400) from exc
        except Exception as exc:
            raise ServiceError("logcat_read_failed", http_status=502) from exc
        if not isinstance(raw, Mapping):
            raise ServiceError("daemon_response_invalid", http_status=502)
        payload = dict(raw)
        if "lines" not in payload:
            payload["lines"] = _format_logcat_lines(payload.get("entries"))
        return self.sanitize(payload, runtime.context)

    def prepare_capture_download(
        self,
        grant: AccessGrant,
        instance: str,
    ) -> tuple[Optional[Path], Optional[bytes]]:
        with self.locked_authorized_runtime(
            grant,
            instance,
            required_scope="inspect",
            check_regeneration=False,
            migrate_legacy=False,
        ) as current:
            reader = getattr(current.manager, "capture_read_bytes", None)
            if callable(reader):
                try:
                    raw = reader()
                except InstanceError as exc:
                    raise ServiceError(exc.code, http_status=404) from exc
                except Exception as exc:
                    raise ServiceError("capture_download_failed", http_status=502) from exc
                if (
                    not isinstance(raw, bytes)
                    or not 24 <= len(raw) <= MAX_CAPTURE_DOWNLOAD_BYTES
                    or raw[:4] not in _PCAP_MAGICS
                ):
                    raise ServiceError("capture_not_available", http_status=404)
                return None, raw

            uploads_dir = current.context.state_root / "uploads"
            uploads_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            try:
                dir_info = uploads_dir.lstat()
            except OSError as exc:
                raise ServiceError("capture_download_failed", http_status=500) from exc
            if (
                not stat.S_ISDIR(dir_info.st_mode)
                or stat.S_ISLNK(dir_info.st_mode)
                or dir_info.st_uid != os.getuid()
            ):
                raise ServiceError("capture_download_failed", http_status=500)
            os.chmod(uploads_dir, 0o700)

            stage_path = uploads_dir / f".pcap-download-{secrets.token_hex(16)}.pcap"
            try:
                controller = self._make_research_controller(current)
                # Strictly read-only export: never stop or purge a capture on HTTP GET.
                res = controller.capture_export(stage_path)
                if not isinstance(res, Mapping) or res.get("ok") is not True:
                    code = (
                        str(res.get("errorCode") or res.get("error") or "capture_not_available")
                        if isinstance(res, Mapping)
                        else "capture_not_available"
                    )
                    status = (
                        409
                        if code == "capture_still_running"
                        else (
                            404
                            if code in {"capture_not_found", "capture_file_missing", "capture_not_available"}
                            else (
                                413
                                if code == "capture_too_large"
                                else (503 if code == "host_privilege_required" else 502)
                            )
                        )
                    )
                    raise ServiceError(code, http_status=status)
                info = stage_path.lstat()
                if (
                    stat.S_ISLNK(info.st_mode)
                    or not stat.S_ISREG(info.st_mode)
                    or not 24 <= info.st_size <= MAX_CAPTURE_DOWNLOAD_BYTES
                ):
                    raise ServiceError("capture_download_failed", http_status=502)
                with stage_path.open("rb") as fh:
                    magic = fh.read(4)
                if magic not in _PCAP_MAGICS:
                    raise ServiceError("capture_download_failed", http_status=502)
                return stage_path, None
            except ServiceError:
                _unlink_quiet(stage_path)
                raise
            except (InstanceError, ResearchError) as exc:
                _unlink_quiet(stage_path)
                raise ServiceError(exc.code, http_status=502) from exc
            except Exception as exc:
                _unlink_quiet(stage_path)
                raise ServiceError("capture_download_failed", http_status=502) from exc

    def download_capture(
        self,
        grant: AccessGrant,
        instance: str,
    ) -> bytes:
        stage_path, raw = self.prepare_capture_download(grant, instance)
        if raw is not None:
            return raw
        assert stage_path is not None
        try:
            return stage_path.read_bytes()
        finally:
            _unlink_quiet(stage_path)

    def remote_tools(self, grant: AccessGrant) -> list[dict[str, Any]]:
        catalog = _remote_tool_catalog()
        active_policies = _active_remote_tool_policies(catalog)
        result: list[dict[str, Any]] = []
        for name in sorted(active_policies):
            policy = active_policies[name]
            if policy.op_policies:
                allowed_ops = policy.allowed_ops(grant) or []
                if not allowed_ops:
                    continue
                any_mutating = any(policy.op_policies[o].mutating for o in allowed_ops)
                any_destructive = any(policy.op_policies[o].destructive for o in allowed_ops)
            else:
                if not grant.permits_scope(policy.scope):
                    continue
                any_mutating = policy.mutating
                any_destructive = policy.destructive or policy.mutating
            base = catalog[name]
            suffix = "" if policy.project_scoped else "; requires an explicit authorized instance"
            result.append(
                {
                    "name": name,
                    "description": base.get("description", name) + suffix,
                    "inputSchema": _filtered_schema(base, policy, grant),
                    "annotations": {
                        "readOnlyHint": not any_mutating,
                        "destructiveHint": any_destructive,
                        "idempotentHint": not any_mutating,
                    },
                }
            )
        return result

    def initialize_result(self, params: Mapping[str, Any]) -> dict[str, Any]:
        requested = params.get("protocolVersion") if isinstance(params, Mapping) else None
        negotiated = (
            requested
            if isinstance(requested, str) and requested in SUPPORTED_PROTOCOL_VERSIONS
            else PROTOCOL_VERSION
        )
        return {
            "protocolVersion": negotiated,
            "capabilities": {"tools": {}},
            "serverInfo": dict(SERVER_INFO),
            "instructions": (
                "Call xenoid_instances(op='list') first. Every instance-scoped tool "
                "requires an explicit authorized instance. xenoid_up is the production "
                "convergence operation."
            ),
        }

    def _execute_instances_tool(
        self,
        grant: AccessGrant,
        arguments: Any,
    ) -> dict[str, Any]:
        policy = REMOTE_TOOL_POLICIES["xenoid_instances"]
        if not isinstance(arguments, dict) or not isinstance(arguments.get("op"), str):
            raise ServiceError("invalid_tool_arguments")
        op = arguments["op"]
        if not policy.op_policies or op not in policy.op_policies:
            raise ServiceError("invalid_tool_arguments")
        op_pol = policy.op_policies[op]
        if not grant.permits_scope(op_pol.scope):
            raise ServiceError("insufficient_scope", http_status=403, rpc_code=-32001)
        schema = _filtered_schema(_remote_tool_catalog()["xenoid_instances"], policy, grant)
        validated = _validate_arguments(schema, arguments)
        if op == "list":
            return _complete_result({"ok": True, "instances": self.authorized_instances(grant)})
        if op in {"create", "clone"}:
            payload: dict[str, Any] = {"name": validated.get("name")}
            if op == "clone":
                payload["fromInstance"] = validated.get("source")
                payload["cloneData"] = True
                if validated.get("snapshot") is not None:
                    payload["fromSnapshot"] = validated["snapshot"]
                if validated.get("keepDeviceIdentity") is not None:
                    payload["keepDeviceIdentity"] = validated["keepDeviceIdentity"]
            if validated.get("country") is not None:
                payload["country"] = validated["country"]
            if validated.get("noGoogleServices") is not None:
                payload["noGoogleServices"] = validated["noGoogleServices"]
            overrides: dict[str, Any] = {}
            if validated.get("cpus") is not None:
                overrides["cpus"] = validated["cpus"]
            if validated.get("memoryMb") is not None:
                overrides["memory_mb"] = validated["memoryMb"]
            if validated.get("gpuMode") is not None:
                overrides["gpu_mode"] = validated["gpuMode"]
            if overrides:
                payload["overrides"] = overrides
            try:
                value = self.create_or_clone_instance(grant, payload)
                return _complete_result(value, is_error=value.get("ok") is False)
            except ServiceError as exc:
                if exc.code == "insufficient_scope":
                    raise
                return _complete_result({"ok": False, "error": exc.code}, is_error=True)
        if op == "delete":
            target = validated.get("name")
            if not isinstance(target, str):
                raise ServiceError("invalid_tool_arguments")
            try:
                value = self.delete_instance(grant, target, dry_run=bool(validated.get("dryRun", False)))
                return _complete_result(value, is_error=value.get("ok") is False)
            except ServiceError as exc:
                if exc.code == "insufficient_scope":
                    raise
                return _complete_result({"ok": False, "error": exc.code}, is_error=True)
        raise ServiceError("invalid_tool_arguments")

    def _execute_tool(
        self,
        grant: AccessGrant,
        name: str,
        arguments: Any,
    ) -> dict[str, Any]:
        if name == "xenoid_instances":
            return self._execute_instances_tool(grant, arguments)
        if name == "xenoid_fleet":
            try:
                value = self.fleet_execute(grant, arguments if isinstance(arguments, Mapping) else {})
                return _complete_result(value, is_error=value.get("ok") is False)
            except ServiceError as exc:
                if exc.code in {"insufficient_scope", "invalid_tool_arguments"}:
                    raise
                return _complete_result({"ok": False, "error": exc.code}, is_error=True)

        catalog = _remote_tool_catalog()
        active_policies = _active_remote_tool_policies(catalog)
        policy = active_policies.get(name)
        if policy is None:
            raise ServiceError("unknown_tool", f"Unknown tool: {name}")
        if not isinstance(arguments, dict):
            raise ServiceError("invalid_tool_arguments")
        if policy.op_policies:
            raw_op = arguments.get("op")
            if not isinstance(raw_op, str) or raw_op not in policy.op_policies:
                raise ServiceError("invalid_tool_arguments")
            op_pol = policy.op_policies[raw_op]
            if not grant.permits_scope(op_pol.scope):
                raise ServiceError("insufficient_scope", http_status=403, rpc_code=-32001)
        else:
            op_pol = OpPolicy(policy.scope, policy.mutating, policy.destructive)
            if not grant.permits_scope(op_pol.scope):
                raise ServiceError("insufficient_scope", http_status=403, rpc_code=-32001)

        base = catalog[name]
        schema = _filtered_schema(base, policy, grant)
        validated = _validate_arguments(schema, arguments)
        instance = validated.pop("instance")

        # Proxy check records a fresh proof and may quarantine; enforce control scope + lock.
        if name == "xenoid_proxy" and validated.get("op") == "status" and bool(validated.get("check", False)):
            if not grant.permits_scope("control"):
                raise ServiceError("insufficient_scope", http_status=403, rpc_code=-32001)
            op_pol = OpPolicy("control", True, False)
        if name == "xenoid_up" and bool(validated.get("dryRun", False)):
            op_pol = OpPolicy("read", False, False)
        if name == "xenoid_device" and validated.get("op") == "regenerate" and bool(validated.get("dryRun", False)):
            op_pol = OpPolicy("read", False, False)

        if not grant.permits_instance_name(instance):
            return _complete_result({"ok": False, "error": "instance_not_available"}, is_error=True)
        try:
            initial = self._resolve_runtime(instance)
        except (InstanceError, OSError):
            return _complete_result({"ok": False, "error": "instance_not_available"}, is_error=True)
        if (
            initial.context.project_root.resolve() != self.project_root
            or not grant.permits_instance(initial.context)
        ):
            return _complete_result({"ok": False, "error": "instance_not_available"}, is_error=True)

        def invoke(runtime: MCPRuntime) -> dict[str, Any]:
            private_roots = self._private_roots(runtime.context)
            try:
                execution_timeout = (
                    7200.0
                    if name == "xenoid_up"
                    else (900.0 if op_pol.mutating else 60.0)
                )
                with command_timeout(execution_timeout):
                    raw = self._tool_caller(runtime, name, validated)
                image_result = _sanitize_image_content_result(raw, private_roots)
                if image_result is not None:
                    return image_result
                value, is_error = _tool_result_to_value(raw)
                if (
                    name == "xenoid_logcat"
                    and isinstance(value, dict)
                    and "lines" not in value
                    and isinstance(value.get("entries"), list)
                ):
                    value = {**value, "lines": _format_logcat_lines(value["entries"])}
                elif (
                    name == "xenoid_capture"
                    and validated.get("op") == "status"
                    and isinstance(value, dict)
                    and "active" not in value
                ):
                    value = {
                        **value,
                        "active": bool(value.get("running") or value.get("state") == "running"),
                    }
            except ServiceError:
                raise
            except subprocess.TimeoutExpired:
                value, is_error = {"ok": False, "error": "remote_operation_timeout"}, True
            except (InstanceError, ResearchError) as exc:
                value, is_error = {"ok": False, "error": exc.code}, True
            except Exception:
                value, is_error = {"ok": False, "error": "remote_operation_failed"}, True
            sanitized = _sanitize_value(value, private_roots)
            return _complete_result(sanitized, is_error=is_error)

        if not op_pol.mutating:
            return invoke(initial)

        with self._thread_operation_lock(initial.context.instance_id):
            with _instance_operation_lock(initial.context):
                try:
                    current = self._resolve_runtime(instance)
                except (InstanceError, OSError):
                    return _complete_result({"ok": False, "error": "instance_not_available"}, is_error=True)
                if (
                    current.context.instance_id != initial.context.instance_id
                    or current.context.project_root.resolve() != self.project_root
                    or not grant.permits_instance(current.context)
                ):
                    return _complete_result({"ok": False, "error": "instance_not_available"}, is_error=True)
                current = replace(current, operation_lock_held=True)
                current.manager.operation_lock_held = True
                is_regeneration = name == "xenoid_device" and validated.get("op") == "regenerate"
                is_snapshot_mut = name == "xenoid_snapshot" and validated.get("op") in {"create", "restore", "delete"}
                if name != "xenoid_up" and not is_snapshot_mut and not is_regeneration:
                    try:
                        SnapshotStore.assert_runtime_mutation_allowed(current.manager)
                    except SnapshotError as exc:
                        return _complete_result({"ok": False, "error": exc.code}, is_error=True)
                if name != "xenoid_up" and not is_regeneration:
                    try:
                        regeneration = RegenerationJournal(current.context).load()
                    except IdentityError as exc:
                        return _complete_result({"ok": False, "error": exc.code}, is_error=True)
                    if regeneration is not None:
                        return _complete_result(
                            {
                                "ok": False,
                                "error": "device_regeneration_pending",
                                "phase": regeneration["phase"],
                            },
                            is_error=True,
                        )
                if not bool(validated.get("dryRun", False)):
                    current.manager.migrate_legacy_token_state()
                return invoke(current)

    def dispatch(
        self,
        grant: AccessGrant,
        request: Mapping[str, Any],
    ) -> dict[str, Any]:
        if request.get("jsonrpc") != "2.0" or "id" not in request:
            raise ServiceError("invalid_request", rpc_code=-32600)
        id_ = request.get("id")
        if (
            isinstance(id_, bool)
            or id_ is None
            or not isinstance(id_, (str, int, float))
        ):
            raise ServiceError("invalid_request", rpc_code=-32600)
        method = request.get("method")
        params = request.get("params", {})
        if not isinstance(method, str) or not isinstance(params, dict):
            raise ServiceError("invalid_request", rpc_code=-32600)
        if method == "initialize":
            return _rpc_result(id_, self.initialize_result(params))
        if method == "ping":
            return _rpc_result(id_, {})
        if method == "tools/list":
            meta = {**_server_meta(), "scopes": sorted(grant.scopes)}
            return _rpc_result(
                id_,
                {
                    "tools": self.remote_tools(grant),
                    "_meta": meta,
                },
            )
        if method == "tools/call":
            name = params.get("name")
            if not isinstance(name, str) or not name:
                raise ServiceError("invalid_tool_name")
            return _rpc_result(
                id_,
                self._execute_tool(grant, name, params.get("arguments", {})),
            )
        raise ServiceError(
            "method_not_found",
            f"Method not found: {method}",
            http_status=404,
            rpc_code=-32601,
        )


class RateLimiter:
    def __init__(
        self,
        requests_per_minute: int,
        *,
        max_principals: int = 4096,
    ):
        self.limit = requests_per_minute
        self.max_principals = max(1, max_principals)
        self._events: OrderedDict[str, deque[float]] = OrderedDict()
        self._lock = threading.Lock()

    def allow(self, principal: str) -> bool:
        now = time.monotonic()
        floor = now - 60.0
        with self._lock:
            events = self._events.pop(principal, None)
            if events is None:
                while len(self._events) >= self.max_principals:
                    self._events.popitem(last=False)
                events = deque()
            while events and events[0] <= floor:
                events.popleft()
            self._events[principal] = events
            if len(events) >= self.limit:
                return False
            events.append(now)
            return True


@dataclass(frozen=True)
class HTTPSettings:
    allowed_origins: frozenset[str]
    allowed_hosts: frozenset[str]
    max_request_bytes: int = MAX_REQUEST_BYTES
    request_timeout_seconds: int = 30
    verbose: bool = False
    enable_web_ui: bool = False


class XenoidHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 128

    def __init__(
        self,
        address: tuple[str, int],
        application: ServiceApplication,
        settings: HTTPSettings,
        *,
        max_concurrency: int,
        requests_per_minute: int,
        max_streams: int = DEFAULT_MAX_STREAMS,
    ):
        self.application = application
        self.settings = settings
        self.capacity = threading.BoundedSemaphore(max_concurrency)
        self.max_streams = max_streams
        self.stream_capacity = threading.BoundedSemaphore(max_streams)
        self._active_streams = 0
        self.requests_per_minute = requests_per_minute
        self.rate_limiter = RateLimiter(requests_per_minute)
        self.auth_limiter = RateLimiter(requests_per_minute)
        self.inbound_limiter = RateLimiter(
            min(100000, requests_per_minute * max_concurrency),
            max_principals=1,
        )
        connection_limit = min(
            100000,
            requests_per_minute * max(2, max_concurrency),
        )
        self.connection_limiter = RateLimiter(
            connection_limit,
            max_principals=1,
        )
        self.connection_ip_limiter = RateLimiter(requests_per_minute)
        self.connection_loopback_limiter = RateLimiter(connection_limit)
        self.max_connections_per_principal = max(1, max_concurrency // 2)
        self.max_loopback_connections = max_concurrency
        self._active_connections: dict[str, int] = {}
        self._request_principals: dict[int, str] = {}
        self._active_connections_lock = threading.Lock()
        self.tls_context: Optional[ssl.SSLContext] = None
        self.address_family = socket.AF_INET6 if ":" in address[0] else socket.AF_INET
        super().__init__(address, XenoidRequestHandler)

    def _prepare_accepted_socket(self, request: Any) -> Any:
        context = self.tls_context
        if context is None:
            return request
        try:
            return context.wrap_socket(
                request,
                server_side=True,
                do_handshake_on_connect=False,
            )
        except Exception:
            request.close()
            raise

    def get_request(self) -> tuple[Any, Any]:
        request, client_address = self.socket.accept()
        return self._prepare_accepted_socket(request), client_address

    @staticmethod
    def _connection_principal(client_address: Any) -> str:
        raw = str(client_address[0])
        try:
            address = ipaddress.ip_address(raw)
        except ValueError:
            return raw
        if isinstance(address, ipaddress.IPv6Address):
            return str(ipaddress.ip_network(f"{address}/64", strict=False))
        return str(address)

    def _reserve_connection(self, client_address: Any) -> Optional[str]:
        principal = self._connection_principal(client_address)
        try:
            loopback = ipaddress.ip_address(str(client_address[0])).is_loopback
        except ValueError:
            loopback = False
        active_limit = (
            self.max_loopback_connections
            if loopback
            else self.max_connections_per_principal
        )
        with self._active_connections_lock:
            active = self._active_connections.get(principal, 0)
            if active >= active_limit:
                return None
            self._active_connections[principal] = active + 1
        # Local excess must not consume the global fairness budget. Reserve
        # per-principal concurrency first, then its rate share, then global.
        principal_limiter = (
            self.connection_loopback_limiter
            if loopback
            else self.connection_ip_limiter
        )
        if not principal_limiter.allow(principal):
            self._release_connection(principal)
            return None
        if not self.connection_limiter.allow("global"):
            self._release_connection(principal)
            return None
        return principal

    def _release_connection(self, principal: str) -> None:
        with self._active_connections_lock:
            active = self._active_connections.get(principal, 0)
            if active <= 1:
                self._active_connections.pop(principal, None)
            else:
                self._active_connections[principal] = active - 1

    def _release_request_slot(self, request: Any) -> None:
        with self._active_connections_lock:
            principal = self._request_principals.pop(id(request), None)
        if isinstance(principal, str):
            self.capacity.release()
            self._release_connection(principal)

    def promote_request_to_stream(self, request: Any) -> bool:
        """Move an authenticated WebSocket out of the HTTP pool into stream_capacity."""
        if not self.stream_capacity.acquire(blocking=False):
            # Brief handoff window when a full wall switches pages and closing
            # streams are releasing slots concurrently.
            if not self.stream_capacity.acquire(timeout=0.25):
                return False
        with self._active_connections_lock:
            self._active_streams += 1
        self._release_request_slot(request)
        return True

    def release_stream_slot(self) -> None:
        with self._active_connections_lock:
            self._active_streams = max(0, self._active_streams - 1)
        self.stream_capacity.release()

    def process_request(self, request: Any, client_address: Any) -> None:
        principal = self._reserve_connection(client_address)
        if principal is None:
            self.shutdown_request(request)
            return
        if not self.capacity.acquire(blocking=False):
            self._release_connection(principal)
            self.shutdown_request(request)
            return
        with self._active_connections_lock:
            self._request_principals[id(request)] = principal
        try:
            super().process_request(request, client_address)
        except Exception:
            self._release_request_slot(request)
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._release_request_slot(request)


def _normalize_origin(value: str) -> str:
    try:
        parsed = urlsplit(value)
    except ValueError as exc:
        raise ServiceError("origin_invalid") from exc
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.netloc
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
    ):
        raise ServiceError("origin_invalid")
    host = parsed.hostname
    if not host:
        raise ServiceError("origin_invalid")
    try:
        parsed_port = parsed.port
    except ValueError as exc:
        raise ServiceError("origin_invalid") from exc
    port = f":{parsed_port}" if parsed_port is not None else ""
    rendered_host = f"[{host.lower()}]" if ":" in host else host.lower()
    return f"{parsed.scheme.lower()}://{rendered_host}{port}"


def _normalize_allowed_host(value: str) -> str:
    candidate = value.strip().lower()
    if not candidate or not _HOST_RE.fullmatch(candidate):
        raise ServiceError("host_invalid")
    port = ""
    if candidate.startswith("["):
        closing = candidate.find("]")
        port = candidate[closing + 1 :]
    elif candidate.count(":") == 1:
        _, port = candidate.rsplit(":", 1)
        port = f":{port}"
    if port:
        try:
            parsed_port = int(port[1:])
        except ValueError as exc:
            raise ServiceError("host_invalid") from exc
        if not 1 <= parsed_port <= 65535:
            raise ServiceError("host_invalid")
    return candidate


def _validate_protocol_headers(
    headers: Mapping[str, str],
    request: Mapping[str, Any],
) -> None:
    """Validate optional standard MCP-Protocol-Version header when provided."""
    version = headers.get("MCP-Protocol-Version")
    if version is not None and version not in SUPPORTED_PROTOCOL_VERSIONS:
        raise ServiceError(
            "unsupported_protocol_version",
            http_status=400,
            rpc_code=-32022,
            data={"supported": list(SUPPORTED_PROTOCOL_VERSIONS), "requested": version},
        )


class XenoidRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "XenoidService/0.1"
    sys_version = ""

    @property
    def xserver(self) -> XenoidHTTPServer:
        return self.server  # type: ignore[return-value]

    def setup(self) -> None:
        super().setup()
        self.connection.settimeout(
            min(5, self.xserver.settings.request_timeout_seconds)
        )

    def handle_one_request(self) -> None:
        timer = threading.Timer(
            min(5, self.xserver.settings.request_timeout_seconds),
            self._expire_request_read,
        )
        timer.daemon = True
        self._request_read_timer = timer
        timer.start()
        try:
            super().handle_one_request()
        finally:
            timer.cancel()

    def _expire_request_read(self) -> None:
        try:
            self.connection.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def _cancel_request_read_deadline(self) -> None:
        timer = getattr(self, "_request_read_timer", None)
        if timer is not None:
            timer.cancel()
        self.connection.settimeout(self.xserver.settings.request_timeout_seconds)

    def log_message(self, format_: str, *args: Any) -> None:
        if self.xserver.settings.verbose:
            path = urlsplit(self.path).path
            sys.stderr.write(f"xenoid-service {self.command} {path}\n")

    def _header_values(self, name: str) -> list[str]:
        return list(self.headers.get_all(name, []))

    def _single_header(self, name: str, *, required: bool = False) -> Optional[str]:
        values = self._header_values(name)
        if len(values) > 1 or (required and len(values) != 1):
            raise ServiceError(
                "request_headers_invalid", http_status=400, rpc_code=-32600
            )
        return values[0] if values else None

    def _origin_headers(self) -> dict[str, str]:
        origin = self.headers.get("Origin")
        if origin is None:
            return {}
        try:
            normalized = _normalize_origin(origin)
        except ServiceError:
            return {}
        if normalized not in self.xserver.settings.allowed_origins:
            return {}
        return {
            "Access-Control-Allow-Origin": normalized,
            "Vary": "Origin",
        }

    def _send_json(
        self,
        status_code: int,
        body: Any,
        *,
        headers: Optional[Mapping[str, str]] = None,
    ) -> None:
        payload = json.dumps(
            body, ensure_ascii=False, separators=(",", ":")
        ).encode("utf-8")
        self.close_connection = True
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Connection", "close")
        for name, value in self._origin_headers().items():
            self.send_header(name, value)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    def _send_empty(
        self,
        status_code: int,
        *,
        headers: Optional[Mapping[str, str]] = None,
    ) -> None:
        self.close_connection = True
        self.send_response(status_code)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        for name, value in self._origin_headers().items():
            self.send_header(name, value)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()

    def _send_bytes(
        self,
        status_code: int,
        payload: bytes,
        content_type: str,
        *,
        headers: Optional[Mapping[str, str]] = None,
    ) -> None:
        self.close_connection = True
        self.send_response(status_code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Connection", "close")
        for name, value in self._origin_headers().items():
            self.send_header(name, value)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    def _send_file_stream(
        self,
        status_code: int,
        file_path: Path,
        content_type: str,
        *,
        headers: Optional[Mapping[str, str]] = None,
    ) -> None:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        fd = -1
        try:
            fd = os.open(file_path, flags)
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size < 0:
                raise ServiceError("capture_download_failed", http_status=502)
            size = info.st_size
            # The open descriptor owns the download now; remove staging before
            # headers so response completion never races its cleanup.
            os.unlink(file_path)
            self.close_connection = True
            self.send_response(status_code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(size))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Connection", "close")
            for name, value in self._origin_headers().items():
                self.send_header(name, value)
            for name, value in (headers or {}).items():
                self.send_header(name, value)
            self.end_headers()
            if self.command != "HEAD":
                with os.fdopen(fd, "rb") as stream:
                    fd = -1
                    remaining = size
                    while remaining > 0:
                        chunk = stream.read(min(UPLOAD_CHUNK_BYTES, remaining))
                        if not chunk:
                            break
                        self.wfile.write(chunk)
                        remaining -= len(chunk)
        finally:
            if fd >= 0:
                os.close(fd)

    @staticmethod
    def _path_segments(raw_path: str) -> Optional[list[str]]:
        if not raw_path.startswith("/"):
            return None
        lowered = raw_path.lower()
        if (
            "\0" in raw_path
            or "\\" in raw_path
            or "//" in raw_path
            or "%2f" in lowered
            or "%5c" in lowered
        ):
            return None
        if raw_path == "/":
            return []
        if raw_path.endswith("/"):
            return None
        segments = raw_path[1:].split("/")
        if any(seg in {"", ".", ".."} for seg in segments):
            return None
        return segments

    def _parse_content_length(
        self,
        *,
        max_bytes: int,
        allow_empty: bool = False,
    ) -> int:
        if self._header_values("Transfer-Encoding"):
            raise ServiceError(
                "request_framing_invalid", http_status=400, rpc_code=-32600
            )
        raw_len = self._single_header("Content-Length", required=not allow_empty)
        if raw_len is None:
            return 0
        stripped = raw_len.strip()
        if not stripped or not stripped.isdigit():
            raise ServiceError(
                "request_length_invalid", http_status=400, rpc_code=-32600
            )
        length = int(stripped)
        if length == 0:
            if allow_empty:
                return 0
            raise ServiceError(
                "request_length_invalid", http_status=400, rpc_code=-32600
            )
        if length > max_bytes:
            raise ServiceError(
                "request_too_large", http_status=413, rpc_code=-32600
            )
        return length

    def _media_type(self, *, required: bool = True) -> str:
        raw = self._single_header("Content-Type", required=required)
        if raw is None:
            return ""
        return raw.split(";", 1)[0].strip().lower()

    def _read_json_body(
        self,
        *,
        max_bytes: Optional[int] = None,
        allow_empty: bool = False,
    ) -> dict[str, Any]:
        limit = (
            self.xserver.settings.max_request_bytes
            if max_bytes is None
            else max_bytes
        )
        length = self._parse_content_length(max_bytes=limit, allow_empty=allow_empty)
        if length == 0:
            self._cancel_request_read_deadline()
            return {}
        content_type = self._media_type(required=True)
        if content_type != "application/json":
            raise ServiceError(
                "content_type_invalid", http_status=415, rpc_code=-32600
            )
        try:
            raw = self.rfile.read(length)
            self._cancel_request_read_deadline()
            if len(raw) != length:
                raise ServiceError(
                    "request_body_incomplete", http_status=400, rpc_code=-32600
                )
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ServiceError("parse_error", http_status=400, rpc_code=-32700) from exc
        if not isinstance(parsed, dict):
            raise ServiceError("invalid_request", http_status=400, rpc_code=-32600)
        return parsed

    def _stream_body_to_staging_file(
        self,
        staging_dir: Path,
        prefix: str,
        suffix: str,
        *,
        max_bytes: int,
        allowed_content_types: frozenset[str],
    ) -> tuple[Path, int]:
        length = self._parse_content_length(max_bytes=max_bytes, allow_empty=False)
        content_type = self._media_type(required=True)
        if content_type not in allowed_content_types:
            raise ServiceError(
                "content_type_invalid", http_status=415, rpc_code=-32600
            )
        staging_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            dir_info = staging_dir.lstat()
        except OSError as exc:
            raise ServiceError("upload_staging_unavailable", http_status=500) from exc
        if (
            not stat.S_ISDIR(dir_info.st_mode)
            or stat.S_ISLNK(dir_info.st_mode)
            or dir_info.st_uid != os.getuid()
        ):
            raise ServiceError("upload_staging_invalid", http_status=500)
        os.chmod(staging_dir, 0o700)

        stage_path = staging_dir / f"{prefix}{secrets.token_hex(16)}{suffix}"
        flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        fd = -1
        try:
            fd = os.open(stage_path, flags, 0o600)
            os.fchmod(fd, 0o600)
            self._cancel_request_read_deadline()
            remaining = length
            while remaining > 0:
                chunk = self.rfile.read(min(UPLOAD_CHUNK_BYTES, remaining))
                if not chunk:
                    raise ServiceError(
                        "request_body_incomplete", http_status=400, rpc_code=-32600
                    )
                view = memoryview(chunk)
                written = 0
                while written < len(chunk):
                    step = os.write(fd, view[written:])
                    if step <= 0:
                        raise ServiceError("upload_write_failed", http_status=500)
                    written += step
                remaining -= len(chunk)
            return stage_path, length
        except Exception:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
                fd = -1
            _unlink_quiet(stage_path)
            raise
        finally:
            if fd >= 0:
                os.close(fd)

    def _validate_host_and_origin(self) -> None:
        try:
            host = self._single_header("Host", required=True)
        except ServiceError as exc:
            raise ServiceError(
                "host_invalid", http_status=400, rpc_code=-32600
            ) from exc
        assert host is not None
        try:
            normalized_host = _normalize_allowed_host(host)
        except ServiceError as exc:
            raise ServiceError(
                "host_invalid", http_status=400, rpc_code=-32600
            ) from exc
        host_only = normalized_host
        if normalized_host.startswith("["):
            closing = normalized_host.find("]")
            host_only = normalized_host[: closing + 1] if closing >= 0 else normalized_host
        elif normalized_host.count(":") == 1:
            host_only = normalized_host.rsplit(":", 1)[0]
        if (
            normalized_host not in self.xserver.settings.allowed_hosts
            and host_only not in self.xserver.settings.allowed_hosts
        ):
            raise ServiceError("host_invalid", http_status=400, rpc_code=-32600)
        origin = self._single_header("Origin")
        if origin is not None:
            try:
                normalized = _normalize_origin(origin)
            except ServiceError as exc:
                raise ServiceError(
                    "origin_forbidden", http_status=403, rpc_code=-32001
                ) from exc
            if normalized not in self.xserver.settings.allowed_origins:
                raise ServiceError(
                    "origin_forbidden", http_status=403, rpc_code=-32001
                )

    def _admit_request(self) -> None:
        if not self.xserver.inbound_limiter.allow("global"):
            raise ServiceError(
                "rate_limit_exceeded", http_status=429, rpc_code=-32001
            )
        if not self.xserver.auth_limiter.allow(f"ip:{self.client_address[0]}"):
            raise ServiceError(
                "rate_limit_exceeded", http_status=429, rpc_code=-32001
            )

    def _authenticate(self) -> AccessGrant:
        try:
            authorization = self._single_header("Authorization", required=True)
        except ServiceError:
            authorization = None
        grant = self.xserver.application.access.authenticate(authorization)
        if grant is None:
            raise ServiceError(
                "unauthorized", http_status=401, rpc_code=-32001
            )
        if not self.xserver.rate_limiter.allow(grant.name):
            raise ServiceError(
                "rate_limit_exceeded", http_status=429, rpc_code=-32001
            )
        return grant

    def _handle_error(self, exc: ServiceError, id_: Any = None) -> None:
        headers: dict[str, str] = {}
        if exc.http_status == 401:
            headers["WWW-Authenticate"] = 'Bearer realm="xenoid-service"'
        if exc.http_status in {429, 503}:
            headers["Retry-After"] = "1"
        if exc.http_status == 426:
            headers["Sec-WebSocket-Version"] = "13"
        self._send_json(
            exc.http_status,
            _rpc_error(id_, exc.rpc_code, exc.code, exc.data),
            headers=headers,
        )

    def _handle_websocket_stream(self, instance: str, raw_query: str) -> None:
        initial_query = _parse_stream_query(raw_query)
        upgrade = (self._single_header("Upgrade") or "").strip().lower()
        connection_tokens = {
            token.strip().lower()
            for header in self._header_values("Connection")
            for token in header.split(",")
        }
        if upgrade != "websocket" or "upgrade" not in connection_tokens:
            raise ServiceError("websocket_upgrade_required", http_status=400)
        ws_version = (self._single_header("Sec-WebSocket-Version") or "").strip()
        if ws_version != "13":
            raise ServiceError("websocket_version_unsupported", http_status=426)
        sec_key = self._single_header("Sec-WebSocket-Key", required=True)
        assert sec_key is not None
        accept_key = _ws_accept_key(sec_key)
        raw_token = _ws_extract_token_protocol(
            self._header_values("Sec-WebSocket-Protocol")
        )
        grant = self.xserver.application.access.authenticate_token(raw_token)
        if grant is None:
            raise ServiceError("unauthorized", http_status=401, rpc_code=-32001)
        assert raw_token is not None
        token_digest = hashlib.sha256(raw_token.encode("ascii")).hexdigest()
        if not self.xserver.rate_limiter.allow(grant.name):
            raise ServiceError(
                "rate_limit_exceeded", http_status=429, rpc_code=-32001
            )
        runtime = self.xserver.application.resolve_authorized_runtime(
            grant, instance, required_scope="read"
        )
        # Never reuse a promoted WebSocket socket for keep-alive HTTP.
        self.close_connection = True
        if not self.xserver.promote_request_to_stream(self.request):
            raise ServiceError("stream_capacity_exceeded", http_status=503)
        try:
            self._run_promoted_websocket_stream(
                grant=grant,
                token_digest=token_digest,
                instance=instance,
                runtime=runtime,
                initial_query=initial_query,
                accept_key=accept_key,
            )
        finally:
            self.xserver.release_stream_slot()

    def _run_promoted_websocket_stream(
        self,
        *,
        grant: AccessGrant,
        token_digest: str,
        instance: str,
        runtime: Any,
        initial_query: str,
        accept_key: str,
    ) -> None:
        try:
            upstream_sock = runtime.daemon.open_stream(initial_query)
        except InstanceError as exc:
            raise ServiceError(exc.code, http_status=503) from exc
        except Exception as exc:
            raise ServiceError("stream_unavailable", http_status=503) from exc

        try:
            self.send_response(101, "Switching Protocols")
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.send_header("Sec-WebSocket-Accept", accept_key)
            self.send_header("Sec-WebSocket-Protocol", WS_PROTOCOL_VERSION)
            self.send_header("Cache-Control", "no-store")
            for name, value in self._origin_headers().items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.flush()
        except OSError:
            try:
                upstream_sock.close()
            except OSError:
                pass
            return

        stop_event = threading.Event()
        send_lock = threading.Lock()
        upstream_lock = threading.Lock()
        auth_lock = threading.Lock()
        auth_state: dict[str, Any] = {
            "grant": grant,
            "checked_at": time.monotonic(),
        }
        close_sent = {"done": False}
        upstream_state: dict[str, Any] = {
            "sock": upstream_sock,
            "gen": 0,
            "query": initial_query,
        }
        prefetch = _drain_rfile_prefetch(self.rfile, self.connection)
        io_timeout = min(
            WS_STREAM_IO_TIMEOUT_SECONDS, WS_STREAM_AUTH_REVALIDATE_SECONDS
        )
        try:
            self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            upstream_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        try:
            self.connection.settimeout(io_timeout)
            upstream_sock.settimeout(io_timeout)
        except OSError:
            pass
        input_bridge = _WSInputBridge(runtime.daemon)

        def revalidate_grant(
            *, required_scope: str = "read", force: bool = False
        ) -> AccessGrant:
            with auth_lock:
                now = time.monotonic()
                if (
                    not force
                    and (now - auth_state["checked_at"])
                    < WS_STREAM_AUTH_REVALIDATE_SECONDS
                ):
                    current_grant: AccessGrant = auth_state["grant"]
                else:
                    try:
                        fresh = self.xserver.application.access.authenticate_digest(
                            token_digest
                        )
                    except ServiceError as exc:
                        raise _WSClose(
                            1008 if exc.http_status < 500 else 1011, exc.code
                        ) from exc
                    if fresh is None:
                        raise _WSClose(1008, "unauthorized")
                    auth_state["grant"] = fresh
                    auth_state["checked_at"] = now
                    current_grant = fresh
            if not current_grant.permits_instance(runtime.context):
                raise _WSClose(1008, "instance_not_available")
            if not current_grant.permits_scope(required_scope):
                reason = (
                    "control_scope_required"
                    if required_scope == "control"
                    else "insufficient_scope"
                )
                raise _WSClose(1008, reason)
            return current_grant
        def send_ws_frame(opcode: int, payload: bytes = b"") -> None:
            with send_lock:
                if close_sent["done"]:
                    return
                if opcode == 0x8:
                    close_sent["done"] = True
                self.connection.sendall(_ws_encode_frame(opcode, payload, fin=True))

        def send_ws_close(code: int, reason: str = "") -> None:
            with send_lock:
                if close_sent["done"]:
                    return
                close_sent["done"] = True
                try:
                    self.connection.sendall(_ws_encode_close(code, reason))
                except OSError:
                    pass

        def close_upstream() -> None:
            with upstream_lock:
                sock = upstream_state["sock"]
                upstream_state["sock"] = None
            if sock is not None:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                try:
                    sock.close()
                except OSError:
                    pass

        def pump_upstream() -> None:
            try:
                while not stop_event.is_set():
                    with upstream_lock:
                        sock = upstream_state["sock"]
                        gen = upstream_state["gen"]
                    if sock is None:
                        break
                    is_current = lambda g=gen: (
                        not stop_event.is_set() and upstream_state["gen"] == g
                    )
                    try:
                        header = _recv_exact_socket(
                            sock,
                            XNDS_HEADER_BYTES,
                            stop_event,
                            is_current=is_current,
                            idle_timeout=WS_STREAM_IDLE_TIMEOUT_SECONDS,
                            on_tick=lambda: revalidate_grant(
                                required_scope="read", force=False
                            ),
                        )
                    except OSError:
                        if upstream_state["gen"] != gen and not stop_event.is_set():
                            continue
                        raise
                    if header is None:
                        if upstream_state["gen"] != gen and not stop_event.is_set():
                            continue
                        send_ws_close(1001, "stream_ended")
                        break
                    magic, frame_type, _flags, _reserved, _pts, payload_len = (
                        struct.unpack(">4sBBHQI", header)
                    )
                    if (
                        magic != XNDS_MAGIC
                        or frame_type not in XNDS_VALID_FRAME_TYPES
                        or payload_len > XNDS_MAX_PAYLOAD_BYTES
                    ):
                        send_ws_close(1011, "xnds_protocol_error")
                        break
                    try:
                        body = _recv_exact_socket(
                            sock,
                            payload_len,
                            stop_event,
                            is_current=is_current,
                            idle_timeout=WS_STREAM_IDLE_TIMEOUT_SECONDS,
                            on_tick=lambda: revalidate_grant(
                                required_scope="read", force=False
                            ),
                        )
                    except OSError:
                        if upstream_state["gen"] != gen and not stop_event.is_set():
                            continue
                        raise
                    if body is None:
                        if upstream_state["gen"] != gen and not stop_event.is_set():
                            continue
                        send_ws_close(1001, "stream_ended")
                        break
                    revalidate_grant(required_scope="read", force=False)
                    send_ws_frame(0x2, header + body)
            except _WSClose as exc:
                send_ws_close(exc.code, exc.reason)
            except TimeoutError:
                send_ws_close(1001, "stream_idle_timeout")
            except OSError:
                pass
            finally:
                stop_event.set()
                input_bridge.close()
                close_upstream()
                if not isinstance(self.connection, ssl.SSLSocket):
                    try:
                        self.connection.shutdown(socket.SHUT_RD)
                    except OSError:
                        pass

        pump = threading.Thread(
            target=pump_upstream,
            name=f"xenoid-ws-pump-{instance}",
            daemon=True,
        )
        pump.start()
        try:
            while not stop_event.is_set():
                message = _ws_read_message(
                    self.connection,
                    prefetch,
                    send_ws_frame,
                    stop_event,
                    max_message_bytes=WS_MAX_CONTROL_MESSAGE_BYTES,
                    idle_timeout=WS_STREAM_IDLE_TIMEOUT_SECONDS,
                    on_tick=lambda: revalidate_grant(
                        required_scope="read", force=False
                    ),
                )
                if message is None:
                    break
                _opcode, payload = message
                try:
                    data = json.loads(payload.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise _WSClose(1003, "invalid_control_message") from exc
                if not isinstance(data, dict):
                    raise _WSClose(1003, "invalid_control_message")
                msg_type = data.get("type")
                if msg_type == "requestIdr":
                    if set(data) != {"type"}:
                        raise _WSClose(1008, "invalid_control_message")
                    revalidate_grant(required_scope="read", force=True)
                    with upstream_lock:
                        sock = upstream_state["sock"]
                        if sock is not None:
                            sock.sendall(b"I")
                    continue
                if msg_type == "setStreamConfig":
                    revalidate_grant(required_scope="read", force=True)
                    new_query = _parse_stream_config_message(data)
                    if new_query != upstream_state["query"]:
                        try:
                            new_sock = runtime.daemon.open_stream(new_query)
                            new_sock.settimeout(io_timeout)
                        except Exception as exc:
                            raise _WSClose(1011, "stream_unavailable") from exc
                        with upstream_lock:
                            old_sock = upstream_state["sock"]
                            upstream_state["sock"] = new_sock
                            upstream_state["gen"] += 1
                            upstream_state["query"] = new_query
                        if old_sock is not None:
                            try:
                                old_sock.shutdown(socket.SHUT_RDWR)
                            except OSError:
                                pass
                            try:
                                old_sock.close()
                            except OSError:
                                pass
                    continue

                active_grant = revalidate_grant(required_scope="control", force=True)

                try:
                    if not active_grant.permits_instance(runtime.context):
                        raise _WSClose(1008, "instance_not_available")
                    if not runtime.context.config_path.exists():
                        raise _WSClose(1008, "instance_not_available")
                    try:
                        SnapshotStore.assert_runtime_mutation_allowed(runtime.manager)
                    except SnapshotError as exc:
                        raise ServiceError(exc.code, http_status=409) from exc
                    try:
                        regeneration = RegenerationJournal(runtime.context).load()
                    except IdentityError as exc:
                        raise ServiceError(exc.code, http_status=409) from exc
                    if regeneration is not None:
                        raise ServiceError(
                            "device_regeneration_pending",
                            http_status=409,
                            data={"phase": regeneration["phase"]},
                        )
                    input_bridge.send(msg_type, data)
                except ServiceError as exc:
                    if exc.http_status == 409:
                        # Lifecycle mutation (snapshot/regeneration) temporarily
                        # blocks input; ignore the frame without tearing down video.
                        continue
                    raise _WSClose(
                        1008 if exc.http_status < 500 else 1011, exc.code
                    ) from exc
                except (InstanceError, OSError) as exc:
                    raise _WSClose(1011, "input_failed") from exc
        except _WSClose as exc:
            send_ws_close(exc.code, exc.reason)
        except (OSError, socket.timeout):
            pass
        finally:
            stop_event.set()
            input_bridge.close()
            close_upstream()
            pump.join(timeout=2.0)

    def do_OPTIONS(self) -> None:
        self._cancel_request_read_deadline()
        try:
            self._admit_request()
            self._validate_host_and_origin()
        except ServiceError as exc:
            self._handle_error(exc)
            return
        raw_path = urlsplit(self.path).path
        if raw_path == "/mcp":
            self._send_empty(
                204,
                headers={
                    "Access-Control-Allow-Methods": "POST, OPTIONS",
                    "Access-Control-Allow-Headers": (
                        "Authorization, Content-Type, Accept, MCP-Protocol-Version"
                    ),
                    "Access-Control-Max-Age": "600",
                },
            )
            return
        if raw_path.startswith("/v1/"):
            self._send_empty(
                204,
                headers={
                    "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
                    "Access-Control-Allow-Headers": "Authorization, Content-Type, Accept",
                    "Access-Control-Max-Age": "600",
                },
            )
            return
        self._send_empty(404)

    def do_GET(self) -> None:
        self._cancel_request_read_deadline()
        try:
            self._admit_request()
            self._validate_host_and_origin()
            parsed = urlsplit(self.path)
            raw_path = parsed.path
            segments = self._path_segments(raw_path)
            if segments is None:
                self._send_empty(404)
                return

            if raw_path in _WEB_ASSETS:
                if not self.xserver.settings.enable_web_ui:
                    self._send_empty(404)
                    return
                if parsed.query:
                    raise ServiceError("query_not_allowed", http_status=400)
                payload, content_type = _read_static_web_asset(raw_path)
                self._send_bytes(
                    200,
                    payload,
                    content_type,
                    headers={
                        "Content-Security-Policy": WEB_UI_CSP,
                        "X-Frame-Options": "DENY",
                        "Referrer-Policy": "no-referrer",
                    },
                )
                return

            if (
                len(segments) == 4
                and segments[0] == "v1"
                and segments[1] == "instances"
                and segments[3] == "screenshot"
            ):
                grant = self._authenticate()
                max_size, fmt, quality = _parse_screenshot_query(parsed.query)
                raw_image, content_type = self.xserver.application.take_screenshot(
                    grant,
                    segments[2],
                    max_size=max_size,
                    fmt=fmt,
                    quality=quality,
                )
                self._send_bytes(200, raw_image, content_type)
                return

            if (
                len(segments) == 4
                and segments[0] == "v1"
                and segments[1] == "instances"
                and segments[3] == "stream"
            ):
                self._handle_websocket_stream(segments[2], parsed.query)
                return

            if segments == ["v1", "fleet", "status"]:
                grant = self._authenticate()
                query_params = _parse_allowlisted_query(
                    parsed.query,
                    {
                        "instances": lambda v: v,
                        "concurrency": lambda v: _parse_query_int(
                            v, minimum=1, maximum=8
                        ),
                    },
                )
                result = self.xserver.application.fleet_status(
                    grant,
                    instances=query_params.get("instances"),
                    all_instances="instances" not in query_params,
                    concurrency=int(query_params.get("concurrency", 4)),
                )
                self._send_json(200, result)
                return

            if parsed.query:
                raise ServiceError("query_not_allowed", http_status=400)
            if raw_path == "/healthz":
                self._send_json(200, {"ok": True, "service": "xenoid"})
                return
            if raw_path == "/mcp":
                self._send_empty(405, headers={"Allow": "POST, OPTIONS"})
                return
            if raw_path == "/v1/instances":
                grant = self._authenticate()
                if not grant.permits_scope("read"):
                    raise ServiceError(
                        "insufficient_scope", http_status=403, rpc_code=-32001
                    )
                value = {
                    "ok": True,
                    "instances": self.xserver.application.authorized_instances(grant),
                    "limits": {
                        "requestsPerMinute": self.xserver.requests_per_minute,
                        "maxStreams": self.xserver.max_streams,
                    },
                }
                self._send_json(200, value)
                return
            if (
                len(segments) == 5
                and segments[0] == "v1"
                and segments[1] == "instances"
                and segments[3] == "capture"
                and segments[4] == "download"
            ):
                grant = self._authenticate()
                stage_path: Optional[Path] = None
                try:
                    stage_path, raw_pcap = (
                        self.xserver.application.prepare_capture_download(
                            grant, segments[2]
                        )
                    )
                    dl_headers = {
                        "Content-Disposition": (
                            f'attachment; filename="{segments[2]}-capture.pcap"'
                        )
                    }
                    if raw_pcap is not None:
                        self._send_bytes(
                            200,
                            raw_pcap,
                            "application/vnd.tcpdump.pcap",
                            headers=dl_headers,
                        )
                    else:
                        assert stage_path is not None
                        self._send_file_stream(
                            200,
                            stage_path,
                            "application/vnd.tcpdump.pcap",
                            headers=dl_headers,
                        )
                finally:
                    _unlink_quiet(stage_path)
                return
            self._send_empty(404)
        except ServiceError as exc:
            self._handle_error(exc)
        except Exception:
            self._handle_error(
                ServiceError(
                    "service_request_failed", http_status=500, rpc_code=-32603
                )
            )

    def _handle_mcp_post(self) -> None:
        request_id: Any = None
        try:
            grant = self._authenticate()
            for name in (
                "MCP-Protocol-Version",
                "Content-Length",
                "Content-Type",
            ):
                if len(self._header_values(name)) > 1:
                    raise ServiceError(
                        "request_headers_invalid", http_status=400, rpc_code=-32600
                    )
            if self._header_values("Transfer-Encoding"):
                raise ServiceError(
                    "request_framing_invalid", http_status=400, rpc_code=-32600
                )
            try:
                length = int(self._single_header("Content-Length", required=True) or "")
            except ValueError as exc:
                raise ServiceError("request_length_invalid", rpc_code=-32600) from exc
            if length <= 0 or length > self.xserver.settings.max_request_bytes:
                raise ServiceError(
                    "request_too_large" if length > 0 else "request_length_invalid",
                    http_status=413 if length > 0 else 400,
                    rpc_code=-32600,
                )
            content_type = (
                (self._single_header("Content-Type", required=True) or "")
                .split(";", 1)[0]
                .strip()
                .lower()
            )
            if content_type != "application/json":
                raise ServiceError(
                    "content_type_invalid", http_status=415, rpc_code=-32600
                )
            raw_accept = ",".join(self._header_values("Accept")).strip()
            if raw_accept:
                accept = {
                    item.split(";", 1)[0].strip().lower()
                    for item in raw_accept.split(",")
                    if item.strip()
                }
                if not accept.intersection({"application/json", "*/*", "application/*"}):
                    raise ServiceError("accept_invalid", http_status=406, rpc_code=-32600)
            try:
                raw_request = self.rfile.read(length)
                self._cancel_request_read_deadline()
                if len(raw_request) != length:
                    raise ServiceError(
                        "request_body_incomplete",
                        http_status=400,
                        rpc_code=-32600,
                    )
                request = json.loads(raw_request.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ServiceError("parse_error", rpc_code=-32700) from exc
            if not isinstance(request, dict):
                raise ServiceError("invalid_request", rpc_code=-32600)
            request_id = request.get("id")
            _validate_protocol_headers(self.headers, request)
            if "id" not in request:
                if (
                    request.get("jsonrpc") != "2.0"
                    or not isinstance(request.get("method"), str)
                    or not request.get("method", "").startswith("notifications/")
                ):
                    raise ServiceError("invalid_request", rpc_code=-32600)
                self._send_empty(202)
                return
            response = self.xserver.application.dispatch(grant, request)
            self._send_json(200, response)
        except ServiceError as exc:
            self.close_connection = True
            self._handle_error(exc, request_id)
        except (OSError, socket.timeout):
            self.close_connection = True
        except Exception:
            self.close_connection = True
            self._handle_error(
                ServiceError(
                    "service_request_failed", http_status=500, rpc_code=-32603
                ),
                request_id,
            )

    def do_POST(self) -> None:
        try:
            self._admit_request()
            self._validate_host_and_origin()
            parsed = urlsplit(self.path)
            if parsed.query:
                raise ServiceError(
                    "endpoint_not_found", http_status=404, rpc_code=-32601
                )
            if parsed.path == "/mcp":
                self._handle_mcp_post()
                return
            segments = self._path_segments(parsed.path)
            if segments is None:
                raise ServiceError(
                    "endpoint_not_found", http_status=404, rpc_code=-32601
                )

            if segments == ["v1", "instances"]:
                grant = self._authenticate()
                if not grant.permits_scope("admin"):
                    raise ServiceError(
                        "insufficient_scope", http_status=403, rpc_code=-32001
                    )
                body = self._read_json_body()
                result = self.xserver.application.create_or_clone_instance(grant, body)
                self._send_json(201, result)
                return

            if (
                len(segments) == 4
                and segments[0] == "v1"
                and segments[1] == "instances"
                and segments[3] == "apk"
            ):
                grant = self._authenticate()
                instance = segments[2]
                runtime = self.xserver.application.resolve_authorized_runtime(
                    grant, instance, required_scope="control"
                )
                stage_path: Optional[Path] = None
                try:
                    stage_path, _ = self._stream_body_to_staging_file(
                        runtime.context.state_root / "uploads",
                        ".apk-upload-",
                        ".apk",
                        max_bytes=MAX_APK_UPLOAD_BYTES,
                        allowed_content_types=frozenset({"application/octet-stream"}),
                    )
                    result = self.xserver.application.install_uploaded_apk(
                        grant, instance, stage_path
                    )
                finally:
                    _unlink_quiet(stage_path)
                self._send_json(200 if result.get("ok") is not False else 400, result)
                return

            if (
                len(segments) == 5
                and segments[0] == "v1"
                and segments[1] == "instances"
                and segments[3] == "camera"
                and segments[4] in {"photo", "video"}
            ):
                grant = self._authenticate()
                instance = segments[2]
                kind = segments[4]
                runtime = self.xserver.application.resolve_authorized_runtime(
                    grant, instance, required_scope="control"
                )
                limit = (
                    MAX_CAMERA_PHOTO_UPLOAD_BYTES
                    if kind == "photo"
                    else MAX_CAMERA_VIDEO_UPLOAD_BYTES
                )
                stage_path = None
                try:
                    stage_path, _ = self._stream_body_to_staging_file(
                        runtime.context.state_root / "uploads",
                        ".camera-upload-",
                        ".bin",
                        max_bytes=limit,
                        allowed_content_types=frozenset({"application/octet-stream"}),
                    )
                    result = self.xserver.application.upload_camera_media(
                        grant, instance, kind, stage_path
                    )
                finally:
                    _unlink_quiet(stage_path)
                self._send_json(200 if result.get("ok") is not False else 400, result)
                return

            if (
                len(segments) == 4
                and segments[0] == "v1"
                and segments[1] == "instances"
                and segments[3] == "proxy-source"
            ):
                grant = self._authenticate()
                instance = segments[2]
                self.xserver.application.resolve_authorized_runtime(
                    grant, instance, required_scope="control"
                )
                if self._header_values("Transfer-Encoding"):
                    raise ServiceError(
                        "request_framing_invalid", http_status=400, rpc_code=-32600
                    )
                content_type = self._media_type(required=True)
                if content_type == "application/json":
                    body = self._read_json_body(max_bytes=MAX_PROXY_JSON_BYTES)
                    allowed = {
                        "source",
                        "value",
                        "kind",
                        "enable",
                        "selectedNode",
                        "udpAllowed",
                        "allowInsecureHttp",
                        "ipv6Allowed",
                    }
                    if set(body) - allowed or ("source" in body and "value" in body):
                        raise ServiceError("invalid_request", http_status=400)
                    raw_source = body.get("source") if "source" in body else body.get("value")
                    if not isinstance(raw_source, str):
                        raise ServiceError("source_invalid", http_status=400)
                    raw_kind = body.get("kind")
                    if raw_kind is not None and not isinstance(raw_kind, str):
                        raise ServiceError("invalid_request", http_status=400)
                    result = self.xserver.application.import_proxy_source(
                        grant,
                        instance,
                        source=raw_source,
                        kind=raw_kind,
                        enable=body.get("enable", True),
                        selected_node=body.get("selectedNode", ""),
                        udp_allowed=body.get("udpAllowed"),
                        allow_insecure_http=body.get("allowInsecureHttp", False),
                        ipv6_allowed=body.get("ipv6Allowed", True),
                    )
                elif content_type in {"text/plain", "application/octet-stream"}:
                    length = self._parse_content_length(
                        max_bytes=PROXY_MAX_SOURCE_BYTES, allow_empty=False
                    )
                    raw_bytes = self.rfile.read(length)
                    self._cancel_request_read_deadline()
                    if len(raw_bytes) != length:
                        raise ServiceError("request_body_incomplete", http_status=400)
                    try:
                        raw_source = raw_bytes.decode("utf-8")
                    except UnicodeDecodeError as exc:
                        raise ServiceError("source_invalid", http_status=400) from exc
                    result = self.xserver.application.import_proxy_source(
                        grant, instance, source=raw_source
                    )
                else:
                    raise ServiceError("content_type_invalid", http_status=415)
                self._send_json(200 if result.get("ok") is not False else 400, result)
                return

            raise ServiceError("endpoint_not_found", http_status=404, rpc_code=-32601)
        except ServiceError as exc:
            self.close_connection = True
            self._handle_error(exc)
        except (OSError, socket.timeout):
            self.close_connection = True
        except Exception:
            self.close_connection = True
            self._handle_error(
                ServiceError(
                    "service_request_failed", http_status=500, rpc_code=-32603
                )
            )

    def do_DELETE(self) -> None:
        self._cancel_request_read_deadline()
        try:
            self._admit_request()
            self._validate_host_and_origin()
            parsed = urlsplit(self.path)
            if parsed.path == "/mcp":
                self._send_empty(405, headers={"Allow": "POST, OPTIONS"})
                return
            segments = self._path_segments(parsed.path)
            if (
                segments is not None
                and len(segments) == 3
                and segments[0] == "v1"
                and segments[1] == "instances"
            ):
                def parse_bool(val: str) -> bool:
                    if val == "true":
                        return True
                    if val == "false":
                        return False
                    raise ServiceError("invalid_request", http_status=400)

                query_params = _parse_allowlisted_query(
                    parsed.query, {"dryRun": parse_bool}
                )
                grant = self._authenticate()
                result = self.xserver.application.delete_instance(
                    grant,
                    segments[2],
                    dry_run=bool(query_params.get("dryRun", False)),
                )
                self._send_json(200, result)
                return
            self._send_empty(405, headers={"Allow": "GET, POST, OPTIONS"})
        except ServiceError as exc:
            self._handle_error(exc)
        except Exception:
            self._handle_error(
                ServiceError(
                    "service_request_failed", http_status=500, rpc_code=-32603
                )
            )

    def _unsupported_method(self) -> None:
        self._cancel_request_read_deadline()
        try:
            self._admit_request()
            self._validate_host_and_origin()
            self._send_empty(405, headers={"Allow": "GET, POST, DELETE, OPTIONS"})
        except ServiceError as exc:
            self._handle_error(exc)

    do_CONNECT = _unsupported_method
    do_HEAD = _unsupported_method
    do_PATCH = _unsupported_method
    do_PUT = _unsupported_method
    do_TRACE = _unsupported_method


def loopback_web_allowlists(
    bind: str,
    port: int,
    *,
    tls: bool = False,
) -> tuple[list[str], list[str]]:
    if not _is_loopback_bind(bind):
        raise ServiceError("host_invalid")
    if not 1 <= port <= 65535:
        raise ServiceError("listen_port_invalid")
    scheme = "https" if tls else "http"
    hosts = [
        "127.0.0.1",
        "localhost",
        "[::1]",
        f"127.0.0.1:{port}",
        f"localhost:{port}",
        f"[::1]:{port}",
    ]
    origins = [
        f"{scheme}://127.0.0.1:{port}",
        f"{scheme}://localhost:{port}",
        f"{scheme}://[::1]:{port}",
    ]
    return hosts, origins


def create_server(
    application: ServiceApplication,
    *,
    bind: str,
    port: int,
    allowed_origins: list[str],
    allowed_hosts: list[str],
    max_request_bytes: int = MAX_REQUEST_BYTES,
    request_timeout_seconds: int = 30,
    max_concurrency: int = DEFAULT_MAX_CONCURRENCY,
    requests_per_minute: int = DEFAULT_REQUESTS_PER_MINUTE,
    max_streams: int = DEFAULT_MAX_STREAMS,
    verbose: bool = False,
    enable_web_ui: bool = False,
) -> XenoidHTTPServer:
    if not 1 <= port <= 65535 and port != 0:
        raise ServiceError("listen_port_invalid")
    if not 1024 <= max_request_bytes <= 16 * 1024 * 1024:
        raise ServiceError("request_limit_invalid")
    if not 1 <= request_timeout_seconds <= 300:
        raise ServiceError("request_timeout_invalid")
    if not 1 <= max_concurrency <= 128:
        raise ServiceError("concurrency_limit_invalid")
    if not 1 <= max_streams <= 128:
        raise ServiceError("stream_limit_invalid")
    if not 1 <= requests_per_minute <= 10000:
        raise ServiceError("rate_limit_invalid")
    origins = frozenset(_normalize_origin(value) for value in allowed_origins)
    hosts = frozenset(_normalize_allowed_host(value) for value in allowed_hosts)
    if not hosts:
        raise ServiceError("allowed_host_required")
    settings = HTTPSettings(
        allowed_origins=origins,
        allowed_hosts=hosts,
        max_request_bytes=max_request_bytes,
        request_timeout_seconds=request_timeout_seconds,
        verbose=verbose,
        enable_web_ui=bool(enable_web_ui),
    )
    return XenoidHTTPServer(
        (bind, port),
        application,
        settings,
        max_concurrency=max_concurrency,
        requests_per_minute=requests_per_minute,
        max_streams=max_streams,
    )


def _is_loopback_bind(bind: str) -> bool:
    return bind in {"127.0.0.1", "::1", "localhost"}


def _private_tls_key(path: Path) -> None:
    try:
        info = path.lstat()
    except OSError as exc:
        raise ServiceError("tls_key_unavailable") from exc
    if (
        not stat.S_ISREG(info.st_mode)
        or stat.S_ISLNK(info.st_mode)
        or info.st_uid != os.getuid()
        or stat.S_IMODE(info.st_mode) & 0o077
    ):
        raise ServiceError("tls_key_permissions_invalid")


def _serve(args: argparse.Namespace, project_root: Path) -> int:
    tls_enabled = bool(args.tls_cert or args.tls_key)
    enable_web_ui = bool(getattr(args, "enable_web_ui", False))
    insecure_remote = bool(
        not _is_loopback_bind(args.bind)
        and not tls_enabled
        and args.allow_insecure_http
    )
    if tls_enabled and not (args.tls_cert and args.tls_key):
        raise ServiceError("tls_configuration_invalid")
    if not _is_loopback_bind(args.bind) and not tls_enabled and not insecure_remote:
        raise ServiceError("tls_required_for_remote_bind")
    if not args.allow_host:
        if not _is_loopback_bind(args.bind):
            raise ServiceError("allowed_host_required")
        args.allow_host = ["127.0.0.1", "localhost", "[::1]"]
    allowed_origins = list(args.allow_origin or [])
    if (
        enable_web_ui
        and _is_loopback_bind(args.bind)
        and not allowed_origins
        and 1 <= args.port <= 65535
    ):
        _, allowed_origins = loopback_web_allowlists(
            args.bind, args.port, tls=tls_enabled
        )
    application = ServiceApplication(project_root)
    if not application.access.has_grants():
        raise ServiceError("access_token_required")
    effective_max_concurrency = (
        args.max_concurrency
        if getattr(args, "max_concurrency", None) is not None
        else (
            DEFAULT_CONSOLE_MAX_CONCURRENCY
            if enable_web_ui
            else DEFAULT_MAX_CONCURRENCY
        )
    )
    effective_rpm = (
        args.requests_per_minute
        if getattr(args, "requests_per_minute", None) is not None
        else (
            DEFAULT_CONSOLE_REQUESTS_PER_MINUTE
            if enable_web_ui
            else DEFAULT_REQUESTS_PER_MINUTE
        )
    )
    server_kwargs: dict[str, Any] = {
        "bind": args.bind,
        "port": args.port,
        "allowed_origins": allowed_origins,
        "allowed_hosts": args.allow_host,
        "max_request_bytes": args.max_request_bytes,
        "request_timeout_seconds": args.request_timeout,
        "max_concurrency": effective_max_concurrency,
        "requests_per_minute": effective_rpm,
        "verbose": args.verbose,
    }
    max_streams = getattr(args, "max_streams", None)
    if max_streams is not None:
        server_kwargs["max_streams"] = max_streams
    if enable_web_ui:
        server_kwargs["enable_web_ui"] = True
    server = create_server(application, **server_kwargs)
    scheme = "https" if tls_enabled else "http"
    if tls_enabled:
        key_path = Path(args.tls_key).expanduser().resolve()
        cert_path = Path(args.tls_cert).expanduser().resolve()
        _private_tls_key(key_path)
        if not cert_path.is_file():
            raise ServiceError("tls_certificate_unavailable")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        server.tls_context = context
    address = server.server_address
    startup = {
        "ok": True,
        "service": "xenoid",
        "listen": f"{scheme}://{address[0]}:{address[1]}/mcp",
        "protocolVersion": PROTOCOL_VERSION,
        "transportSecurity": (
            "tls" if tls_enabled else "insecure-http" if insecure_remote else "loopback"
        ),
    }
    if enable_web_ui:
        startup["webConsole"] = f"{scheme}://{address[0]}:{address[1]}/"
    if insecure_remote:
        startup["warning"] = (
            "Bearer tokens and MCP traffic are unencrypted; use only on an "
            "explicitly trusted temporary network"
        )
    sys.stderr.write(json.dumps(startup, sort_keys=True) + "\n")
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def _copy_secret_to_clipboard(secret: str) -> bool:
    """Copy a secret via stdin only (never argv, URL, or disk)."""
    candidates: list[list[str]] = []
    if sys.platform == "darwin":
        pbcopy = which("pbcopy")
        if pbcopy:
            candidates.append([pbcopy])
    else:
        for cmd in (["wl-copy"], ["xclip", "-selection", "clipboard"], ["xsel", "--clipboard", "--input"]):
            exe = which(cmd[0])
            if exe:
                candidates.append([exe, *cmd[1:]])
    for cmd in candidates:
        try:
            proc = subprocess.run(
                cmd,
                input=secret.encode("utf-8"),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=2.0,
                check=False,
            )
            if proc.returncode == 0:
                return True
        except (OSError, subprocess.SubprocessError):
            continue
    return False


def serve_console(
    project_root: Union[str, Path],
    *,
    bind: str = "127.0.0.1",
    port: int = 8765,
    open_browser: bool = False,
    state_home: Optional[Path] = None,
    scopes: Sequence[str] = ("read", "control", "inspect", "admin"),
    token_name: str = "console-session",
    instance: Optional[str] = None,
    copy_token: bool = False,
    human: bool = False,
    max_request_bytes: int = MAX_REQUEST_BYTES,
    request_timeout_seconds: int = 30,
    max_concurrency: int = DEFAULT_CONSOLE_MAX_CONCURRENCY,
    requests_per_minute: int = DEFAULT_CONSOLE_REQUESTS_PER_MINUTE,
    max_streams: int = DEFAULT_MAX_STREAMS,
    verbose: bool = False,
    on_ready: Optional[Callable[[dict[str, Any]], None]] = None,
    browser_opener: Optional[Callable[[str], Any]] = None,
) -> int:
    """Serve the authenticated Web Console + Streamable HTTP MCP on loopback.

    Mints an in-memory ephemeral session token (never written to disk or passed
    in URLs), configures loopback Host/Origin allowlists, enables the built-in
    Web Console static assets on the single ``XenoidHTTPServer`` instance, and
    optionally opens the console URL in the local browser.
    """
    if not _is_loopback_bind(bind):
        raise ServiceError("host_invalid")
    if isinstance(port, bool) or not isinstance(port, int) or (
        port != 0 and not 1 <= port <= 65535
    ):
        raise ServiceError("listen_port_invalid")
    resolved_root = Path(project_root).resolve()
    if port == 0:
        initial_hosts = ["127.0.0.1", "localhost", "[::1]"]
        initial_origins: list[str] = []
    else:
        initial_hosts, initial_origins = loopback_web_allowlists(bind, port)

    application = ServiceApplication(resolved_root, state_home=state_home)
    grant, secret = application.access.mint_ephemeral(
        token_name,
        scopes=scopes,
        all_instances=True,
    )
    server = create_server(
        application,
        bind=bind,
        port=port,
        allowed_origins=initial_origins,
        allowed_hosts=initial_hosts,
        max_request_bytes=max_request_bytes,
        request_timeout_seconds=request_timeout_seconds,
        max_concurrency=max_concurrency,
        requests_per_minute=requests_per_minute,
        max_streams=max_streams,
        verbose=verbose,
        enable_web_ui=True,
    )
    try:
        address = server.server_address
        bound_port = int(address[1])
        if port == 0:
            hosts, origins = loopback_web_allowlists(bind, bound_port)
            server.settings = replace(
                server.settings,
                allowed_hosts=frozenset(
                    _normalize_allowed_host(value) for value in hosts
                ),
                allowed_origins=frozenset(
                    _normalize_origin(value) for value in origins
                ),
            )
        rendered_host = f"[{address[0]}]" if ":" in str(address[0]) else str(address[0])
        base_url = f"http://{rendered_host}:{bound_port}/"
        open_url = base_url
        if instance is not None:
            if not INSTANCE_NAME_RE.fullmatch(instance):
                raise ServiceError("instance_invalid")
            # Non-secret UI navigation fragment only; tokens never enter URLs.
            open_url = f"{base_url}#instance={instance}"
        copied = _copy_secret_to_clipboard(secret) if copy_token else False
        startup: dict[str, Any] = {
            "ok": True,
            "service": "xenoid",
            "url": open_url,
            "webConsole": open_url,
            "listen": f"http://{rendered_host}:{bound_port}/mcp",
            "protocolVersion": PROTOCOL_VERSION,
            "transportSecurity": "loopback",
            "access": grant.public_dict(),
            "token": secret,
            "tokenCopied": copied,
            "notice": (
                "Paste this ephemeral session token into the Xenoid Workbench; "
                "it is never stored on disk or passed in URLs."
            ),
        }
        if on_ready is not None:
            on_ready(startup)
        elif human:
            clip_note = " (copied to clipboard — click 'Paste & Sign In' in browser)" if copied else ""
            sys.stderr.write(
                "\n"
                f"  Xenoid Workbench : {open_url}\n"
                f"  MCP Endpoint     : http://{rendered_host}:{bound_port}/mcp ({PROTOCOL_VERSION})\n"
                f"  Session Token    : {secret}{clip_note}\n"
                f"  Scopes           : {', '.join(sorted(grant.scopes))}\n"
                "  Press Ctrl-C to stop.\n\n"
            )
            sys.stderr.flush()
        else:
            sys.stdout.write(
                json.dumps(startup, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
            )
            sys.stdout.flush()
        if open_browser:
            opener = browser_opener or webbrowser.open
            try:
                opener(open_url)
            except OSError:
                pass
        try:
            server.serve_forever(poll_interval=0.5)
        except KeyboardInterrupt:
            pass
    finally:
        server.server_close()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="xenoid-service",
        description="Authenticated multi-instance Xenoid MCP service",
    )
    parser.add_argument(
        "--project",
        help="fixed Xenoid project root (default: XENOID_PROJECT or installation root)",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    token = commands.add_parser("token", help="manage project-scoped access tokens")
    token_commands = token.add_subparsers(dest="token_command", required=True)
    create = token_commands.add_parser("create", help="create and print a token once")
    create.add_argument("--name", required=True)
    target = create.add_mutually_exclusive_group(required=True)
    target.add_argument("--all-instances", action="store_true")
    target.add_argument("--instance", action="append", dest="instances")
    create.add_argument(
        "--scope",
        action="append",
        choices=sorted(_KNOWN_SCOPES),
        default=None,
        help="repeat to grant more scopes (default: read)",
    )
    token_commands.add_parser("list", help="list token metadata without secrets")
    revoke = token_commands.add_parser("revoke", help="revoke a token by name")
    revoke.add_argument("name")

    serve = commands.add_parser("serve", help="run the Streamable HTTP service")
    serve.add_argument("--bind", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8765)
    serve.add_argument("--allow-host", action="append", default=None)
    serve.add_argument("--allow-origin", action="append", default=None)
    serve.add_argument("--tls-cert")
    serve.add_argument("--tls-key")
    serve.add_argument(
        "--allow-insecure-http",
        action="store_true",
        help=(
            "allow explicit non-loopback cleartext HTTP for temporary trusted-"
            "network testing; bearer tokens and requests are not encrypted"
        ),
    )
    serve.add_argument(
        "--enable-web-ui",
        action="store_true",
        help="serve the built-in zero-dependency Web Console static assets",
    )
    serve.add_argument("--max-request-bytes", type=int, default=MAX_REQUEST_BYTES)
    serve.add_argument("--request-timeout", type=int, default=30)
    serve.add_argument(
        "--max-concurrency",
        type=int,
        default=None,
        help="max concurrent HTTP requests (default: 8, or 16 with --enable-web-ui)",
    )
    serve.add_argument("--max-streams", type=int, default=DEFAULT_MAX_STREAMS)
    serve.add_argument(
        "--requests-per-minute",
        type=int,
        default=None,
        help="per-token/source request budget per minute (default: 120, or 600 with --enable-web-ui)",
    )
    serve.add_argument("--verbose", action="store_true")
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        project_root = resolve_project_root(args.project)
        store = AccessStore(project_root)
        if args.command == "token":
            if args.token_command == "create":
                grant, secret = store.create(
                    args.name,
                    scopes=args.scope or ["read"],
                    instances=args.instances,
                    all_instances=bool(args.all_instances),
                )
                print(
                    json.dumps(
                        {
                            "ok": True,
                            "access": grant.public_dict(),
                            "token": secret,
                            "notice": "This token is shown once; store it securely.",
                        },
                        ensure_ascii=False,
                        indent=2,
                        sort_keys=True,
                    )
                )
                return 0
            if args.token_command == "list":
                print(
                    json.dumps(
                        {"ok": True, "access": store.list_public()},
                        ensure_ascii=False,
                        indent=2,
                        sort_keys=True,
                    )
                )
                return 0
            revoked = store.revoke(args.name)
            print(json.dumps({"ok": revoked, "name": args.name}, sort_keys=True))
            return 0 if revoked else 1
        return _serve(args, project_root)
    except (ServiceError, InstanceError) as exc:
        code = exc.code if isinstance(exc, (ServiceError, InstanceError)) else "service_failed"
        print(json.dumps({"ok": False, "error": code}, sort_keys=True))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
