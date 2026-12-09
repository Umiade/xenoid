from __future__ import annotations

import argparse
import json
import math
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any


DAEMON_TRANSPORT_SCHEMA = "dev.xenoid.daemon-transport/v1"
DAEMON_BOOTSTRAP_SCHEMA = "dev.xenoid.daemon-bootstrap/v1"
_UUID_V4 = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
)
_RUNTIME_EPOCH = re.compile(r"[0-9a-f]{64}")


_CONTROL_REQUESTS = {
    "/root/status": ("GET", {}),
    "/root/exec": ("POST", {"command": "string"}),
    "/profile/helper/status": ("GET", {}),
    "/profile/helper/env": ("GET", {}),
    "/profile/helper/dump": ("GET", {}),
    "/fingerprint/collect": ("GET", {}),
    "/fingerprint/apply": ("POST", {"profile": "object", "regenerateUnique": "boolean"}),
    "/fingerprint/set": ("POST", {"field": "string", "value": "scalar"}),
    "/automation/run": ("POST", {"name": "string", "language": "string", "script": "string"}),
    "/frida/start": ("POST", {"port": "integer"}),
    "/frida/stop": ("POST", {}),
    "/frida/status": ("GET", {}),
    "/input/tap": ("POST", {"x": "integer", "y": "integer"}),
    "/input/swipe": ("POST", {"x1": "integer", "y1": "integer", "x2": "integer",
                                 "y2": "integer", "durationMs": "integer"}),
    "/app/install": ("POST", {"path": "string"}),
    "/app/uninstall": ("POST", {"package": "string"}),
    "/app/launch": ("POST", {"component": "string"}),
    "/hide/status": ("GET", {}),
    "/hide/apply": ("POST", {"policy": "object"}),
    "/ota/check": ("GET", {}),
    "/ota/apply": ("POST", {"channel": "string"}),
}


def _strict_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _valid_control_request(path: str, method: str, body: Any, raw: str) -> bool:
    expected_method, fields = _CONTROL_REQUESTS[path]
    optional_fields: dict[str, str] = {}
    if path == "/fingerprint/apply":
        optional_fields = {"validateOnly": "boolean"}
    if method != expected_method or not isinstance(body, dict):
        return False
    allowed_keys = set(fields) | set(optional_fields)
    if not set(fields).issubset(body) or not set(body).issubset(allowed_keys):
        return False
    if not fields and not body:
        return not raw
    for name, kind in {**fields, **{k: v for k, v in optional_fields.items() if k in body}}.items():
        value = body[name]
        if kind == "integer" and (type(value) is not int or not -(1 << 31) <= value < (1 << 31)):
            return False
        if kind == "string" and (not isinstance(value, str) or not value.strip() or "\0" in value):
            return False
        if kind == "boolean" and type(value) is not bool:
            return False
        if kind == "object" and not isinstance(value, dict):
            return False
        if kind == "scalar" and (not isinstance(value, (str, int, float, bool))
                                 or isinstance(value, float) and not math.isfinite(value)
                                 or isinstance(value, str) and "\0" in value):
            return False
    if path == "/frida/start" and not 1 <= body["port"] <= 65535:
        return False
    if path == "/automation/run" and body["language"] != "js":
        return False
    return True

def _pending_camera(facing: str, state: str) -> dict[str, Any]:
    return {"facing": facing, "state": state, "ok": False}


def _capture_camera(facing: str, ok: bool) -> dict[str, Any]:
    result: dict[str, Any] = {
        "facing": facing,
        "state": "success" if ok else "error",
        "ok": ok,
        "width": 320,
        "height": 240,
        "captureCompleted": ok,
        "yuvNonempty": ok,
        "jpegNonempty": ok,
        "timestampsMatched": ok,
    }
    if not ok:
        result["error"] = "camera returned an incomplete capture"
    return result


def _initial_camera_self_test() -> dict[str, Any]:
    return {
        "ok": False,
        "state": "error",
        "error": "camera self-test has not run",
        "cameras": {
            "back": _pending_camera("back", "notRun"),
            "front": _pending_camera("front", "notRun"),
        },
    }


def _running_camera_self_test(run_id: str) -> dict[str, Any]:
    return {
        "runId": run_id,
        "state": "running",
        "ok": False,
        "cameras": {
            "back": _pending_camera("back", "pending"),
            "front": _pending_camera("front", "pending"),
        },
    }


def _terminal_camera_self_test(run_id: str, succeeded: bool) -> dict[str, Any]:
    result: dict[str, Any] = {
        "runId": run_id,
        "state": "success" if succeeded else "error",
        "ok": succeeded,
        "cameras": {
            "back": _capture_camera("back", succeeded),
            "front": _capture_camera("front", succeeded),
        },
    }
    if not succeeded:
        result["error"] = "one or more camera captures failed"
    return result


STATE = {
    "version": "0.1.0-mock",
    "root": True,
    "frida": False,
    "fingerprint": {
        "schema": "dev.xenoid.fingerprint/v1",
        "build": {"brand": "xenoid", "manufacturer": "Xenoid", "model": "MockDevice", "fingerprint": "xenoid/mock/mock:13/XENOID/1:userdebug/test-keys"},
        "ids": {"android_id": "0123456789abcdef", "boot_id": "00000000-0000-4000-8000-000000000000"},
        "battery": {"level": 88, "scale": 100, "temperature": 310},
        "sensors": [],
        "locale": "en-US",
        "timezone": "UTC",
    },
    "hide_policy": {},
    "ota": {"current": "0.1.0-mock", "channel": "mock", "updateAvailable": False},
    "camera": {
        "mode": "naturalized",
        "generation": 0,
        "active": False,
        "photoConfigured": False,
        "photoWidth": 0,
        "photoHeight": 0,
        "videoConfigured": False,
        "videoWidth": 0,
        "videoHeight": 0,
        "videoDurationMs": 0,
        "videoCodec": "",
        "videoRotation": 0,
        "lastError": "",
    },
    "cameraSelfTest": _initial_camera_self_test(),
    "cameraSelfTestSucceeds": True,
    "cameraSelfTestAuthorization": None,
    "proxy": {
        "schemaVersion": 2,
        "instanceId": "",
        "generation": 0,
        "enabled": False,
        "source": None,
        "selectedNode": "",
        "udpAllowed": False,
        "allowInsecureHttp": False,
        "ipv6Allowed": False,
        "checkId": 0,
        "stateReadable": True,
        "stateError": None,
        "quarantined": False,
    },
    "keybox": {
        "configured": False,
        "ready": True,
        "active": False,
        "algorithms": {
            "rsa": False,
            "ecdsa": False,
            "rsaChainCount": 0,
            "ecdsaChainCount": 0,
        },
    },
    "bootstrap": {
        "state": "transport_ready",
        "generation": 0,
        "instanceId": "",
        "runtimeEpoch": "",
    },
}


def camera_status(ok: bool = True) -> dict[str, Any]:
    result = {"ok": ok, **STATE["camera"], "mock": True}
    if not ok:
        result["error"] = STATE["camera"]["lastError"]
    return result


def camera_failure(error: str) -> dict[str, Any]:
    STATE["camera"]["lastError"] = error
    return camera_status(False)

PROXY_SOURCE_MAX_BYTES = 1024 * 1024
PROXY_NODE_NAME_MAX_UTF16_UNITS = 128
PROXY_SOURCE_KINDS = frozenset({"endpoint", "uri_list", "clash", "subscription"})
PROXY_LOCK = threading.RLock()
_PROXY_METHODS = {
    "/proxy/status": "GET",
    "/proxy/source": "POST",
    "/proxy/enabled": "POST",
    "/proxy/select": "POST",
    "/proxy/clear": "POST",
    "/proxy/check": "POST",
    "/proxy/export": "GET",
    "/proxy/agent-bootstrap": "POST",
    "/proxy/agent": "POST",
}

KEYBOX_SOURCE_MAX_BYTES = 8 * 1024 * 1024
KEYBOX_LOCK = threading.RLock()
_KEYBOX_METHODS = {
    "/keybox/status": "GET",
    "/keybox/source": "POST",
    "/keybox/clear": "POST",
}
_KEYBOX_STAGING_PATH = re.compile(
    r"/data/local/tmp/\.keybox-upload-[0-9a-f]{32}"
)
_KEYBOX_SHA256 = re.compile(r"[0-9a-f]{64}")


def _bootstrap_components(ready: bool) -> dict[str, Any]:
    pending = "pending"
    return {
        "root": {"ok": ready, "state": "ready" if ready else pending},
        "keybox": {
            "ok": ready,
            "state": "unconfigured" if ready else pending,
            "configured": False,
            "active": False,
            "algorithms": {
                "rsa": False,
                "ecdsa": False,
                "rsaChainCount": 0,
                "ecdsaChainCount": 0,
            },
        },
        "proxy": {
            "ok": ready,
            "state": "ready" if ready else pending,
            "configured": False,
            "enabled": False,
            "generation": STATE["proxy"]["generation"],
            "quarantined": False,
        },
        "location": {
            "ok": ready,
            "state": "ready" if ready else pending,
            "configured": False,
            "locationEpoch": "0" * 64,
        },
        "camera": {
            "ok": ready,
            "state": "ready" if ready else pending,
            "configured": False,
            "generation": STATE["camera"]["generation"],
            "active": ready,
            "publicationReady": ready,
        },
    }


def _bootstrap_status() -> dict[str, Any]:
    bootstrap = STATE["bootstrap"]
    ready = bootstrap["state"] == "ready"
    return {
        "ok": ready,
        "schema": DAEMON_BOOTSTRAP_SCHEMA,
        "state": bootstrap["state"],
        "generation": bootstrap["generation"],
        "instanceId": bootstrap["instanceId"],
        "runtimeEpoch": bootstrap["runtimeEpoch"],
        "components": _bootstrap_components(ready),
    }


def _bootstrap_response(path: str, method: str, body: Any) -> dict[str, Any]:
    if path == "/bootstrap/transport":
        if method != "GET" or body:
            return {"ok": False, "error": "invalid_request"}
        return {
            "ok": True,
            "schema": DAEMON_TRANSPORT_SCHEMA,
            "service": "xenoid-daemon",
            "transportReady": True,
        }
    if path == "/bootstrap/status":
        if method != "GET" or body:
            return {"ok": False, "error": "invalid_request"}
        return _bootstrap_status()
    if path == "/bootstrap/reconcile":
        valid = (
            method == "POST"
            and isinstance(body, dict)
            and set(body) == {"schema", "instanceId", "runtimeEpoch", "timeoutMs"}
            and body.get("schema") == DAEMON_BOOTSTRAP_SCHEMA
            and isinstance(body.get("instanceId"), str)
            and _UUID_V4.fullmatch(body["instanceId"]) is not None
            and isinstance(body.get("runtimeEpoch"), str)
            and _RUNTIME_EPOCH.fullmatch(body["runtimeEpoch"]) is not None
            and isinstance(body.get("timeoutMs"), int)
            and not isinstance(body.get("timeoutMs"), bool)
            and 1000 <= body["timeoutMs"] <= 230000
        )
        if not valid:
            return {"ok": False, "error": "invalid_request"}
        bootstrap = STATE["bootstrap"]
        if bootstrap["instanceId"] not in {"", body["instanceId"]}:
            return {"ok": False, "error": "bootstrap_instance_mismatch"}
        same_input = (
            bootstrap["instanceId"] == body["instanceId"]
            and bootstrap["runtimeEpoch"] == body["runtimeEpoch"]
        )
        if not (same_input and bootstrap["state"] == "ready"):
            bootstrap["generation"] += 1
            bootstrap["instanceId"] = body["instanceId"]
            bootstrap["runtimeEpoch"] = body["runtimeEpoch"]
            bootstrap["state"] = "ready"
        return _bootstrap_status()
    if path == "/bootstrap/cancel":
        valid = (
            method == "POST"
            and isinstance(body, dict)
            and set(body) == {"schema", "generation"}
            and body.get("schema") == DAEMON_BOOTSTRAP_SCHEMA
            and isinstance(body.get("generation"), int)
            and not isinstance(body.get("generation"), bool)
            and body["generation"] > 0
        )
        if not valid:
            return {"ok": False, "error": "invalid_request"}
        return _bootstrap_status()
    raise AssertionError(f"unhandled bootstrap route: {path}")


def _keybox_error(error: str) -> dict[str, Any]:
    return {"ok": False, "error": error}


def _keybox_status() -> dict[str, Any]:
    keybox = STATE["keybox"]
    algorithms = keybox["algorithms"]
    return {
        "ok": True,
        "configured": keybox["configured"],
        "ready": keybox["ready"],
        "active": keybox["active"],
        "algorithms": {
            "rsa": algorithms["rsa"],
            "ecdsa": algorithms["ecdsa"],
            "rsaChainCount": algorithms["rsaChainCount"],
            "ecdsaChainCount": algorithms["ecdsaChainCount"],
        },
    }


def _keybox_response(path: str, method: str, body: Any) -> dict[str, Any]:
    if method != _KEYBOX_METHODS[path]:
        return _keybox_error("method_not_allowed")
    if not isinstance(body, dict):
        return _keybox_error("invalid_request")

    with KEYBOX_LOCK:
        if path == "/keybox/status":
            if body:
                return _keybox_error("invalid_request")
            return _keybox_status()

        if path == "/keybox/source":
            if set(body) != {"stagingPath", "size", "sha256"}:
                return _keybox_error("invalid_request")
            staging_path = body.get("stagingPath")
            size = body.get("size")
            digest = body.get("sha256")
            if (
                not isinstance(staging_path, str)
                or _KEYBOX_STAGING_PATH.fullmatch(staging_path) is None
            ):
                return _keybox_error("invalid_stage")
            if (
                not isinstance(size, int)
                or isinstance(size, bool)
                or not 0 < size <= KEYBOX_SOURCE_MAX_BYTES
                or not isinstance(digest, str)
                or _KEYBOX_SHA256.fullmatch(digest) is None
            ):
                return _keybox_error("invalid_request")
            keybox = STATE["keybox"]
            keybox["configured"] = True
            keybox["ready"] = True
            keybox["active"] = True
            keybox["algorithms"] = {
                "rsa": True,
                "ecdsa": True,
                "rsaChainCount": 3,
                "ecdsaChainCount": 3,
            }
            return _keybox_status()

        if path == "/keybox/clear":
            if body:
                return _keybox_error("invalid_request")
            keybox = STATE["keybox"]
            keybox["configured"] = False
            keybox["ready"] = False
            keybox["active"] = False
            keybox["algorithms"] = {
                "rsa": False,
                "ecdsa": False,
                "rsaChainCount": 0,
                "ecdsaChainCount": 0,
            }
            return _keybox_status()

    raise AssertionError(f"unhandled keybox route: {path}")


def _proxy_error(error: str) -> dict[str, Any]:
    return {"ok": False, "error": error}


def _valid_proxy_name(value: Any, *, allow_empty: bool) -> bool:
    if not isinstance(value, str) or (not allow_empty and not value):
        return False
    try:
        units = len(value.encode("utf-16-le")) // 2
    except UnicodeEncodeError:
        return False
    return units <= PROXY_NODE_NAME_MAX_UTF16_UNITS


def _proxy_status() -> dict[str, Any]:
    proxy = STATE["proxy"]
    readable = proxy["stateReadable"]
    source = proxy["source"] if readable else None
    return {
        "ok": readable,
        "schemaVersion": proxy["schemaVersion"],
        "stateReadable": readable,
        "stateError": proxy["stateError"],
        "instanceId": proxy["instanceId"] if readable else None,
        "generation": proxy["generation"] if readable else None,
        "enabled": proxy["enabled"] if readable else None,
        "configured": source is not None if readable else None,
        "sourceKind": None if source is None else source["kind"],
        "selectedNode": proxy["selectedNode"] if readable else None,
        "udpAllowed": proxy["udpAllowed"] if readable else None,
        "allowInsecureHttp": proxy["allowInsecureHttp"] if readable else None,
        "ipv6Allowed": proxy["ipv6Allowed"] if readable else None,
        "quarantined": proxy["quarantined"] if readable else True,
        "checkId": proxy["checkId"],
        "runtimeEpoch": "",
        "report": None,
        "probe": None,
    }


def _proxy_export() -> dict[str, Any]:
    proxy = STATE["proxy"]
    if not proxy["stateReadable"]:
        return _proxy_error(proxy["stateError"] or "proxy_state_invalid")
    stored = proxy["source"]
    source = None
    if stored is not None:
        source = {
            "kind": stored["kind"],
            "value": stored["value"],
            "selectedNode": proxy["selectedNode"],
            "udpAllowed": proxy["udpAllowed"],
            "allowInsecureHttp": proxy["allowInsecureHttp"],
            "ipv6Allowed": proxy["ipv6Allowed"],
        }
    return {
        "ok": True,
        "schemaVersion": proxy["schemaVersion"],
        "instanceId": proxy["instanceId"],
        "generation": proxy["generation"],
        "enabled": proxy["enabled"],
        "checkId": proxy["checkId"],
        "source": source,
    }


def _proxy_desired_state() -> tuple[Any, ...]:
    proxy = STATE["proxy"]
    source = proxy["source"]
    source_key = None if source is None else (source["kind"], source["value"])
    return (
        proxy["enabled"],
        source_key,
        proxy["selectedNode"],
        proxy["udpAllowed"],
        proxy["allowInsecureHttp"],
        proxy["ipv6Allowed"],
    )

def _commit_proxy_mutation(before: tuple[Any, ...]) -> None:
    proxy = STATE["proxy"]
    if _proxy_desired_state() == before:
        return
    proxy["generation"] += 1
    if proxy["enabled"]:
        proxy["checkId"] += 1

def _proxy_mutation() -> dict[str, Any]:
    proxy = STATE["proxy"]
    return {
        "ok": True,
        "generation": proxy["generation"],
        "checkId": proxy["checkId"],
        "enabled": proxy["enabled"],
        "configured": proxy["source"] is not None,
        "quarantined": True,
    }




def _proxy_response(path: str, method: str, body: Any) -> dict[str, Any]:
    required_method = _PROXY_METHODS[path]
    if method != required_method:
        return _proxy_error("method_not_allowed")
    if path in {"/proxy/agent-bootstrap", "/proxy/agent"}:
        return _proxy_error("agent_channel_unavailable_in_mock")
    if not isinstance(body, dict):
        return _proxy_error("invalid_request_schema")

    with PROXY_LOCK:
        if path == "/proxy/status":
            if body:
                return _proxy_error("invalid_request_schema")
            return _proxy_status()

        if path == "/proxy/export":
            if body:
                return _proxy_error("invalid_request_schema")
            return _proxy_export()

        if path == "/proxy/source":
            expected = {
                "kind",
                "value",
                "enable",
                "selectedNode",
                "udpAllowed",
                "allowInsecureHttp",
                "ipv6Allowed",
            }
            if set(body) != expected:
                return _proxy_error("invalid_request_schema")
            kind = body["kind"]
            value = body["value"]
            enabled = body["enable"]
            selected_node = body["selectedNode"]
            udp_allowed = body["udpAllowed"]
            allow_insecure_http = body["allowInsecureHttp"]
            ipv6_allowed = body["ipv6Allowed"]
            if (
                not isinstance(kind, str)
                or not isinstance(value, str)
                or not isinstance(enabled, bool)
                or not _valid_proxy_name(selected_node, allow_empty=True)
                or not isinstance(udp_allowed, bool)
                or not isinstance(allow_insecure_http, bool)
                or not isinstance(ipv6_allowed, bool)
            ):
                return _proxy_error("invalid_request_schema")
            if kind not in PROXY_SOURCE_KINDS or not value or "\x00" in value:
                return _proxy_error("source_invalid")
            try:
                value_size = len(value.encode("utf-8"))
            except UnicodeEncodeError:
                return _proxy_error("invalid_request_schema")
            if value_size > PROXY_SOURCE_MAX_BYTES:
                return _proxy_error("invalid_request_schema")

            proxy = STATE["proxy"]
            recovering = not proxy["stateReadable"]
            before = _proxy_desired_state()
            proxy["source"] = {"kind": kind, "value": value}
            proxy["enabled"] = enabled
            proxy["selectedNode"] = selected_node
            proxy["udpAllowed"] = udp_allowed
            proxy["allowInsecureHttp"] = allow_insecure_http
            proxy["ipv6Allowed"] = ipv6_allowed
            proxy["stateReadable"] = True
            proxy["stateError"] = None
            proxy["quarantined"] = True
            generation_before = proxy["generation"]
            _commit_proxy_mutation(before)
            if recovering and proxy["generation"] == generation_before:
                proxy["generation"] += 1
                if proxy["enabled"]:
                    proxy["checkId"] += 1
            return _proxy_mutation()

        if path == "/proxy/enabled":
            if set(body) != {"enabled"} or not isinstance(body["enabled"], bool):
                return _proxy_error("invalid_request_schema")
            proxy = STATE["proxy"]
            if not proxy["stateReadable"]:
                return _proxy_error(proxy["stateError"] or "proxy_state_invalid")
            enabled = body["enabled"]
            if enabled and proxy["source"] is None:
                return _proxy_error("source_invalid")
            before = _proxy_desired_state()
            proxy["enabled"] = enabled
            proxy["quarantined"] = True
            _commit_proxy_mutation(before)
            return _proxy_mutation()

        if path == "/proxy/select":
            if set(body) != {"name"} or not _valid_proxy_name(
                body.get("name"), allow_empty=False
            ):
                return _proxy_error("invalid_request_schema")
            proxy = STATE["proxy"]
            if not proxy["stateReadable"]:
                return _proxy_error(proxy["stateError"] or "proxy_state_invalid")
            if proxy["source"] is None:
                return _proxy_error("source_invalid")
            before = _proxy_desired_state()
            proxy["selectedNode"] = body["name"]
            proxy["quarantined"] = True
            _commit_proxy_mutation(before)
            return _proxy_mutation()

        if path == "/proxy/clear":
            if set(body) != {"discardUnreadableState"} or not isinstance(
                body["discardUnreadableState"], bool
            ):
                return _proxy_error("invalid_request_schema")
            proxy = STATE["proxy"]
            recovering = not proxy["stateReadable"]
            if recovering and not body["discardUnreadableState"]:
                return _proxy_error(proxy["stateError"] or "proxy_state_invalid")
            generation_before = proxy["generation"]
            before = _proxy_desired_state()
            proxy["enabled"] = False
            proxy["source"] = None
            proxy["selectedNode"] = ""
            proxy["udpAllowed"] = False
            proxy["allowInsecureHttp"] = False
            proxy["ipv6Allowed"] = False
            proxy["stateReadable"] = True
            proxy["stateError"] = None
            proxy["quarantined"] = True
            _commit_proxy_mutation(before)
            if recovering and proxy["generation"] == generation_before:
                proxy["generation"] += 1
            return _proxy_mutation()

        if path == "/proxy/check":
            if body:
                return _proxy_error("invalid_request_schema")
            proxy = STATE["proxy"]
            if not proxy["stateReadable"]:
                return _proxy_error(proxy["stateError"] or "proxy_state_invalid")
            if not proxy["enabled"] or proxy["source"] is None:
                return _proxy_error("proxy_disabled")
            proxy["checkId"] += 1
            return {
                "ok": True,
                "generation": proxy["generation"],
                "checkId": proxy["checkId"],
            }

    raise AssertionError(f"unhandled proxy route: {path}")




def _mock_valid_int(obj: Any, key: str, minimum: int, maximum: int) -> bool:
    if not isinstance(obj, dict) or key not in obj or obj[key] is None:
        return False
    raw = obj[key]
    if isinstance(raw, bool) or isinstance(raw, (dict, list)):
        return False
    text = str(raw)
    if not re.fullmatch(r"-?(?:0|[1-9][0-9]*)", text):
        return False
    value = int(text)
    return minimum <= value <= maximum


def _validate_mock_fingerprint(profile: Any) -> str | None:
    if not isinstance(profile, dict):
        return "device_profile_schema_invalid"
    if profile.get("schema") != "dev.xenoid.fingerprint/v1":
        return "device_profile_schema_invalid"
    hw = profile.get("hardware_profile")
    if (
        "network" in profile
        or "locale" in profile
        or "timezone" in profile
        or (isinstance(hw, dict) and ("mac" in hw or "wifi_mac" in hw))
    ):
        return "location_identity_owned"
    if not isinstance(profile.get("build"), dict):
        return "build_profile_required"
    if not isinstance(profile.get("battery"), dict):
        return "battery_profile_required"
    if "display" not in profile or profile["display"] is None:
        return "display_profile_required"
    display = profile["display"]
    if not isinstance(display, dict):
        return "display_profile_invalid"
    if (
        not _mock_valid_int(display, "width", 320, 2 * 1440)
        or not _mock_valid_int(display, "height", 480, 2 * 3120)
        or not _mock_valid_int(display, "densityDpi", 72, 2000)
        or not _mock_valid_int(display, "physicalPpi", 1, 2000)
        or not _mock_valid_int(display, "defaultRefreshRateHz", 60, 120)
    ):
        return "display_profile_invalid"
    default_rr = int(str(display["defaultRefreshRateHz"]))
    if default_rr not in (60, 120) or not _mock_valid_int(display, "peakRefreshRateHz", default_rr, 120):
        return "display_profile_invalid"
    if int(str(display["peakRefreshRateHz"])) not in (60, 120):
        return "display_profile_invalid"
    if not isinstance(profile.get("input"), dict):
        return "input_profile_required"
    return None


def response(path: str, method: str, body: Any) -> dict[str, Any]:
    if path.startswith("/bootstrap/"):
        return _bootstrap_response(path, method, body)
    if path in _KEYBOX_METHODS:
        return _keybox_response(path, method, body)
    if path in _PROXY_METHODS:
        return _proxy_response(path, method, body)
    if path == "/health":
        return {"ok": True, "service": "xenoid-mock-daemon", "version": STATE["version"]}
    if path == "/camera/status" and method == "GET":
        return camera_status()
    if path == "/camera/source" and method == "POST":
        if not isinstance(body, dict) or set(body) != {"kind", "stagingPath", "size", "sha256"}:
            return {"ok": False, "error": "invalid request schema"}
        kind = body["kind"]
        staging_path = body["stagingPath"]
        size = body["size"]
        digest = body["sha256"]
        valid = (
            kind in {"photo", "video"}
            and isinstance(staging_path, str)
            and re.fullmatch(r"/data/local/tmp/\.camera-upload-[0-9a-f]{32}", staging_path) is not None
            and isinstance(size, int)
            and not isinstance(size, bool)
            and size > 0
            and isinstance(digest, str)
            and re.fullmatch(r"[0-9a-f]{64}", digest) is not None
        )
        if not valid:
            return camera_failure("invalid camera source request")
        camera = STATE["camera"]
        camera["generation"] += 1
        camera["active"] = True
        camera["lastError"] = ""
        if kind == "photo":
            camera["photoConfigured"] = True
            camera["photoWidth"] = 944
            camera["photoHeight"] = 980
        else:
            camera["videoConfigured"] = True
            camera["videoWidth"] = 960
            camera["videoHeight"] = 540
            camera["videoDurationMs"] = 59840
            camera["videoCodec"] = "video/avc"
            camera["videoRotation"] = 0
        return camera_status()
    if path == "/camera/settings" and method == "POST":
        if not isinstance(body, dict) or set(body) != {"mode"}:
            return {"ok": False, "error": "invalid request schema"}
        mode = body["mode"]
        if mode not in {"naturalized", "faithful"}:
            return camera_failure("invalid camera mode")
        camera = STATE["camera"]
        camera["mode"] = mode
        camera["generation"] += 1
        camera["active"] = True
        camera["lastError"] = ""
        return camera_status()
    if path == "/camera/clear" and method == "POST":
        if not isinstance(body, dict) or set(body) != {"kind"}:
            return {"ok": False, "error": "invalid request schema"}
        kind = body["kind"]
        if kind not in {"photo", "video", "all"}:
            return camera_failure("invalid clear kind")
        camera = STATE["camera"]
        if kind in {"photo", "all"}:
            camera["photoConfigured"] = False
            camera["photoWidth"] = 0
            camera["photoHeight"] = 0
        if kind in {"video", "all"}:
            camera["videoConfigured"] = False
            camera["videoWidth"] = 0
            camera["videoHeight"] = 0
            camera["videoDurationMs"] = 0
            camera["videoCodec"] = ""
            camera["videoRotation"] = 0
        camera["generation"] += 1
        camera["active"] = True
        camera["lastError"] = ""
        return camera_status()
    if path == "/camera/apply" and method == "POST":
        if not isinstance(body, dict) or body:
            return {"ok": False, "error": "invalid request schema"}
        STATE["camera"]["active"] = True
        STATE["camera"]["lastError"] = ""
        return camera_status()
    if path == "/camera/self-test/start" and method == "POST":
        if not isinstance(body, dict) or set(body) != {"runId"}:
            return {"ok": False, "error": "invalid request schema"}
        run_id = body["runId"]
        if not isinstance(run_id, str) or re.fullmatch(r"[0-9a-f]{32}", run_id) is None:
            return {"ok": False, "error": "invalid camera self-test run id"}
        STATE["cameraSelfTestAuthorization"] = run_id
        STATE["cameraSelfTest"] = _running_camera_self_test(run_id)
        return {"ok": True, "runId": run_id, "mock": True}
    if path == "/camera/self-test/status" and method == "GET":
        status = STATE["cameraSelfTest"]
        if status.get("state") == "running":
            run_id = status["runId"]
            STATE["cameraSelfTest"] = _terminal_camera_self_test(
                run_id, bool(STATE["cameraSelfTestSucceeds"])
            )
        return status
    if path == "/root/status":
        return {"ok": True, "root": STATE["root"], "stdout": "uid=0(root) gid=0(root) groups=0(root)\n"}
    if path == "/root/exec":
        return {"ok": True, "exit": 0, "stdout": f"mock exec: {body.get('command', '')}\n", "stderr": ""}
    if path == "/frida/start":
        STATE["frida"] = True
        return {"ok": True, "started": True, "port": body.get("port", 27042)}
    if path == "/frida/stop":
        STATE["frida"] = False
        return {"ok": True, "stopped": True}
    if path == "/frida/status":
        return {"ok": True, "running": STATE["frida"]}
    if path == "/profile/helper/status":
        return {"ok": True, "stdout": "{\"ok\":true,\"profileExists\":true}", "mock": True}
    if path == "/profile/helper/env":
        return {"ok": True, "stdout": json.dumps({"ok": True, "android_id": STATE["fingerprint"]["ids"]["android_id"], "boot_id": STATE["fingerprint"]["ids"]["boot_id"]}), "mock": True}
    if path == "/profile/helper/dump":
        return {"ok": True, "stdout": json.dumps(STATE["fingerprint"]), "mock": True}
    if path == "/fingerprint/collect":
        out = dict(STATE["fingerprint"])
        out["ok"] = True
        return out
    if path == "/fingerprint/apply":
        profile = body.get("profile") if isinstance(body, dict) else None
        if body.get("validateOnly"):
            invalid = _validate_mock_fingerprint(profile)
            if invalid is not None:
                return {
                    "ok": False,
                    "accepted": False,
                    "validated": False,
                    "regenerateUnique": False,
                    "error": "profile_field_apply_failed",
                    "errorCode": invalid,
                    "detail": invalid,
                    "actions": [],
                    "mock": True,
                }
            return {
                "ok": True,
                "validated": True,
                "valid": True,
                "validateOnly": True,
                "regenerateUnique": False,
                "actions": [],
                "mock": True,
            }
        STATE["fingerprint"] = body.get("profile", body) or STATE["fingerprint"]
        return {"ok": True, "accepted": True, "regenerateUnique": body.get("regenerateUnique", True), "mock": True}
    if path == "/fingerprint/set":
        return {"ok": True, "field": body.get("field"), "value": body.get("value"), "applied": True, "mock": True}
    if path == "/automation/run":
        return {"ok": True, "taskId": f"mock-{int(time.time())}", "language": body.get("language", "js"), "parsedActions": body.get("script", "").count("xenoid."), "mock": True}
    if path == "/input/tap":
        return {"ok": True, "driverLayer": True, "eventNode": "/dev/uinput", "fallback": False, "x": body.get("x"), "y": body.get("y"), "mock": True}
    if path == "/input/swipe":
        return {"ok": True, "driverLayer": True, "eventNode": "/dev/uinput", "fallback": False, **body, "mock": True}
    if path == "/app/install":
        return {"ok": True, "path": body.get("path"), "mock": True}
    if path == "/app/uninstall":
        return {"ok": True, "package": body.get("package"), "mock": True}
    if path == "/app/launch":
        return {"ok": True, "component": body.get("component"), "mock": True}
    if path == "/hide/status":
        return {"ok": True, "active": True, "policy": STATE["hide_policy"], "native": {"ok": True, "mock": True}}
    if path == "/hide/apply":
        STATE["hide_policy"] = body.get("policy", body)
        return {"ok": True, "accepted": True, "mock": True}
    if path == "/ota/check":
        return {"ok": True, **STATE["ota"]}
    if path == "/ota/apply":
        STATE["ota"]["channel"] = body.get("channel", "mock")
        return {"ok": True, "staged": True, "channel": STATE["ota"]["channel"], "mock": True}
    return {"ok": False, "error": "not found", "path": path, "method": method}


class Handler(BaseHTTPRequestHandler):
    def _handle(self) -> None:
        n = int(self.headers.get("Content-Length", "0") or "0")
        raw = self.rfile.read(n).decode() if n else ""
        proxy_route = self.path in _PROXY_METHODS
        required_method = _PROXY_METHODS.get(self.path)
        unavailable_route = self.path in {"/proxy/agent-bootstrap", "/proxy/agent"}
        keybox_route = self.path in _KEYBOX_METHODS
        keybox_method = _KEYBOX_METHODS.get(self.path)
        control_route = self.path in _CONTROL_REQUESTS
        status = 200
        result = None
        try:
            body = json.loads(raw, object_pairs_hook=_strict_pairs) if raw else {}
        except Exception:
            if control_route:
                body = None
            if keybox_route and self.command == keybox_method:
                result = _keybox_error("invalid_request")
            elif proxy_route and self.command == required_method and not unavailable_route:
                result = _proxy_error("invalid_request_body")
            else:
                if not control_route:
                    body = {"raw": raw}
        if (
            result is None
            and proxy_route
            and self.command == required_method
            and self.command == "POST"
            and not unavailable_route
            and not raw
        ):
            result = _proxy_error("invalid_request_body")
        if (
            result is None
            and keybox_route
            and self.command == keybox_method
            and self.command == "POST"
            and not raw
        ):
            result = _keybox_error("invalid_request")
        if control_route and not _valid_control_request(self.path, self.command, body, raw):
            result = {"ok": False, "error": "invalid_request"}
            status = 400
        if result is None:
            result = response(self.path, self.command, body)
        data = json.dumps(result, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None: self._handle()
    def do_POST(self) -> None: self._handle()
    def do_PUT(self) -> None: self._handle()
    def do_PATCH(self) -> None: self._handle()
    def do_DELETE(self) -> None: self._handle()
    def log_message(self, fmt: str, *args: Any) -> None: return


class MockHTTPServer(ThreadingHTTPServer):
    """Bound the mock's connections so overload is testable through real sockets."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._slots = threading.BoundedSemaphore(80)

    def process_request(self, request: Any, client_address: Any) -> None:
        request.settimeout(5)
        if not self._slots.acquire(blocking=False):
            data = b'{"ok":false,"error":"daemon_busy"}'
            try:
                request.sendall(
                    b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 1\r\n"
                    b"Content-Type: application/json\r\nConnection: close\r\nContent-Length: "
                    + str(len(data)).encode("ascii") + b"\r\n\r\n" + data
                )
            finally:
                self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._slots.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=18765)
    args = ap.parse_args(argv)
    srv = MockHTTPServer((args.host, args.port), Handler)
    print(json.dumps({"ok": True, "mockDaemon": f"http://{args.host}:{args.port}"}), flush=True)
    srv.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
