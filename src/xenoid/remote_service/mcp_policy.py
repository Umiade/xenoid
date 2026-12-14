# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import base64
import binascii
import json
import math
import os
import re
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping, Optional
from urllib.parse import parse_qsl, urlsplit

from ..config import InstanceContext, InstanceError
from ..mcp_server import tools as local_tools
from ..operation_lock import instance_operation_lock as shared_operation_lock
from .auth import AccessGrant, ServiceError
from .constants import (
    MAX_SCREENSHOT_BYTES,
    SERVER_INFO,
    _PROXY_CLASH_KEYS,
    _PROXY_URI_SCHEMES,
    _pkg_attr,
)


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

    def allowed_ops(self, grant: AccessGrant) -> Optional[list[str]]:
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


def _server_meta() -> dict[str, Any]:
    return {"io.modelcontextprotocol/serverInfo": dict(_pkg_attr("SERVER_INFO", SERVER_INFO))}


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
    remote_policies = _pkg_attr("REMOTE_TOOL_POLICIES", REMOTE_TOOL_POLICIES)
    missing = sorted(set(remote_policies) - set(catalog))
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
    policies = dict(_pkg_attr("REMOTE_TOOL_POLICIES", REMOTE_TOOL_POLICIES))
    optional_policies = _pkg_attr(
        "_OPTIONAL_REMOTE_TOOL_POLICIES", _OPTIONAL_REMOTE_TOOL_POLICIES
    )
    for name, policy in optional_policies.items():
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
