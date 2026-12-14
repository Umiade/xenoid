# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Any

from .. import __version__
from ..daemon_client import PROXY_MAX_SOURCE_BYTES


def _pkg_attr(name: str, default: Any) -> Any:
    pkg = sys.modules.get("xenoid.remote_service")
    return getattr(pkg, name, default) if pkg is not None else default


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
_WEB_ASSET_ROOT = Path(__file__).resolve().parents[1] / "web"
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
