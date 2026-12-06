#!/usr/bin/env python3
"""Runtime-free contract suite for Web Console static CSP, RFC 6455 WS/XNDS bridge,
bounded streaming uploads, DaemonClient stream/screenshot handshake, fleet/SPA routes,
and admin fixed-project lifecycle."""
from __future__ import annotations

import base64
from dataclasses import replace
import hashlib
import http.client
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Mapping, Optional
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
WEB_DIR = ROOT / "src" / "xenoid" / "web"
sys.path.insert(0, str(ROOT / "src"))

from xenoid.config import (  # noqa: E402
    InstanceError,
    initialize_instance,
    resolve_instance,
)
from xenoid.daemon_client import DaemonClient  # noqa: E402
from xenoid.fleet import FLEET_SCHEMA, FleetOrchestrator  # noqa: E402
from xenoid.mcp_server import MCPRuntime  # noqa: E402
from xenoid.remote_service import (  # noqa: E402
    MAX_APK_UPLOAD_BYTES,
    MAX_CAMERA_PHOTO_UPLOAD_BYTES,
    PROTOCOL_VERSION,
    UPLOAD_CHUNK_BYTES,
    WEB_UI_CSP,
    WS_GUID,
    WS_MAX_CONTROL_MESSAGE_BYTES,
    WS_PROTOCOL_VERSION,
    XNDS_HEADER_BYTES,
    XNDS_MAGIC,
    ServiceApplication,
    ServiceError,
    _sanitize_image_content_result,
    build_parser,
    create_server,
    loopback_web_allowlists,
    serve_console,
)

PNG_BYTES = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
JPEG_BYTES = b"\xff\xd8\xff\xe0" + b"\x00" * 32
SPS_PPS_ANNEX_B = bytes(
    [
        0x00, 0x00, 0x00, 0x01, 0x67, 0x64, 0x00, 0x2A, 0xAC, 0xD9,
        0x00, 0x00, 0x00, 0x01, 0x68, 0xEE, 0x3C, 0x80,
    ]
)
IDR_ANNEX_B = bytes([0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x01])
DELTA_ANNEX_B = bytes([0x00, 0x00, 0x00, 0x01, 0x41, 0x9A, 0x22, 0x03])
OPUS_PACKET = bytes([0xFC, 0xFF, 0xFE, 0x11, 0x22, 0x33])

EXTERNAL_URL_RE = re.compile(r"https?://", re.IGNORECASE)


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def xnds_frame(
    frame_type: int,
    payload: bytes,
    pts_us: int = 1000,
    *,
    flags: int = 0,
    reserved: int = 0,
) -> bytes:
    header = struct.pack(
        ">4sBBHQI", XNDS_MAGIC, frame_type, flags, reserved, pts_us, len(payload)
    )
    return header + payload


def ws_pack_client_frame(
    opcode: int,
    payload: bytes,
    *,
    fin: bool = True,
    rsv: int = 0,
    masked: bool = True,
    mask_key: bytes = b"\x12\x34\x56\x78",
) -> bytes:
    b0 = (0x80 if fin else 0x00) | ((rsv & 0x07) << 4) | (opcode & 0x0F)
    mask_bit = 0x80 if masked else 0x00
    length = len(payload)
    if length < 126:
        header = struct.pack("!BB", b0, mask_bit | length)
    elif length <= 65535:
        header = struct.pack("!BBH", b0, mask_bit | 126, length)
    else:
        header = struct.pack("!BBQ", b0, mask_bit | 127, length)
    if not masked:
        return header + payload
    masked_payload = bytes(b ^ mask_key[i & 3] for i, b in enumerate(payload))
    return header + mask_key + masked_payload


def ws_read_server_frame(sock: socket.socket) -> tuple[bool, int, bool, bytes]:
    def exact(n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                raise EOFError("unexpected EOF from server")
            buf.extend(chunk)
        return bytes(buf)

    hdr = exact(2)
    fin = bool(hdr[0] & 0x80)
    opcode = hdr[0] & 0x0F
    masked = bool(hdr[1] & 0x80)
    length = hdr[1] & 0x7F
    if length == 126:
        (length,) = struct.unpack("!H", exact(2))
    elif length == 127:
        (length,) = struct.unpack("!Q", exact(8))
    mask_key = exact(4) if masked else b""
    payload = exact(length)
    if masked:
        payload = bytes(b ^ mask_key[i & 3] for i, b in enumerate(payload))
    return fin, opcode, masked, payload


def raw_ws_handshake(
    host: str,
    port: int,
    path: str,
    *,
    protocols: Optional[str] = None,
    origin: Optional[str] = "http://127.0.0.1:8765",
    host_header: Optional[str] = None,
    version: str = "13",
    sec_key: Optional[str] = None,
    extra_headers: Optional[Mapping[str, str]] = None,
) -> tuple[socket.socket, int, dict[str, str], bytes]:
    key = (
        sec_key
        if sec_key is not None
        else base64.b64encode(os.urandom(16)).decode("ascii")
    )
    sock = socket.create_connection((host, port), timeout=5.0)
    sock.settimeout(5.0)
    lines = [
        f"GET {path} HTTP/1.1",
        f"Host: {host_header or f'{host}:{port}'}",
        "Upgrade: websocket",
        "Connection: Upgrade",
        f"Sec-WebSocket-Key: {key}",
        f"Sec-WebSocket-Version: {version}",
    ]
    if origin is not None:
        lines.append(f"Origin: {origin}")
    if protocols is not None:
        lines.append(f"Sec-WebSocket-Protocol: {protocols}")
    for k, v in (extra_headers or {}).items():
        lines.append(f"{k}: {v}")
    raw = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")
    sock.sendall(raw)
    buf = bytearray()
    while not buf.endswith(b"\r\n\r\n"):
        chunk = sock.recv(1)
        if not chunk:
            break
        buf.extend(chunk)
    require(buf.endswith(b"\r\n\r\n"), "HTTP response header terminator missing")
    head_bytes = bytes(buf[:-4])
    trailing = b""
    head_lines = head_bytes.decode("iso-8859-1").split("\r\n")
    status_code = int(head_lines[0].split(" ", 2)[1])
    headers: dict[str, str] = {}
    for line in head_lines[1:]:
        name, _, val = line.partition(":")
        headers[name.strip().lower()] = val.strip()
    if status_code == 101:
        expected_accept = base64.b64encode(
            hashlib.sha1((key + WS_GUID).encode("ascii")).digest()
        ).decode("ascii")
        require(
            headers.get("sec-websocket-accept") == expected_accept,
            "Sec-WebSocket-Accept mismatch",
        )
    return sock, status_code, headers, trailing


class _StrictCspHtmlAuditor(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.inline_scripts: list[str] = []
        self.style_tags = 0
        self.inline_style_attrs: list[str] = []
        self.inline_event_attrs: list[tuple[str, str]] = []
        self.script_srcs: list[str] = []
        self.link_hrefs: list[str] = []
        self._in_script_without_src = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, Optional[str]]]) -> None:
        lower = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if lower == "style":
            self.style_tags += 1
        if lower == "script":
            if "src" in attr_map and attr_map["src"]:
                self.script_srcs.append(attr_map["src"])
            else:
                self._in_script_without_src = True
        if lower == "link" and attr_map.get("rel", "").lower() == "stylesheet":
            self.link_hrefs.append(attr_map.get("href", ""))
        for k, v in attrs:
            kl = k.lower()
            if kl == "style":
                self.inline_style_attrs.append(v or "")
            elif kl.startswith("on"):
                self.inline_event_attrs.append((lower, kl))

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "script":
            self._in_script_without_src = False

    def handle_data(self, data: str) -> None:
        if self._in_script_without_src and data.strip():
            self.inline_scripts.append(data.strip())


class FakeDaemon:
    def __init__(self, instance_name: str, context: Any, lease: Any) -> None:
        self.instance_name = instance_name
        self._context = context
        self._lease = lease
        self.calls: list[tuple[str, Any]] = []
        self.stream_queries: list[str] = []
        self.stream_peers: list[socket.socket] = []
        self.fail_install = False
        self.fail_camera = False
        self.fail_screenshot = False
        self.next_stream_frames: list[bytes] = [
            xnds_frame(5, struct.pack(">III", 720, 1560, 0), pts_us=100),
            xnds_frame(1, SPS_PPS_ANNEX_B, pts_us=200),
            xnds_frame(2, IDR_ANNEX_B, pts_us=300),
        ]
        # "normal" | "split" | "bad_magic" | "bad_type" | "oversized" | "eof"
        self.stream_mode = "normal"
        self.input_commands: list[str] = []
        self.input_open_count = 0
        self.input_closed = threading.Event()
        self.input_failure = ""

    def screenshot(
        self, max_size: int = 1080, fmt: str = "png", quality: int = 85
    ) -> bytes:
        self.calls.append(("screenshot", (max_size, fmt, quality)))
        if self.fail_screenshot:
            raise InstanceError("screenshot_failed")
        return PNG_BYTES if fmt == "png" else JPEG_BYTES

    def open_stream(self, query: str = "") -> socket.socket:
        self.stream_queries.append(query)
        client_sock, peer_sock = socket.socketpair()
        self.stream_peers.append(peer_sock)
        if self.stream_mode == "bad_magic":
            peer_sock.sendall(b"NOPE" + b"\x00" * 16)
        elif self.stream_mode == "bad_type":
            bad_hdr = struct.pack(">4sBBHQI", XNDS_MAGIC, 9, 0, 0, 1, 4)
            peer_sock.sendall(bad_hdr + b"1234")
        elif self.stream_mode == "oversized":
            bad_hdr = struct.pack(">4sBBHQI", XNDS_MAGIC, 2, 0, 0, 1, 5 * 1024 * 1024)
            peer_sock.sendall(bad_hdr)
        elif self.stream_mode == "eof":
            peer_sock.close()
        elif self.stream_mode == "split":
            blob = b"".join(self.next_stream_frames)

            def drip(sock: socket.socket, data: bytes) -> None:
                try:
                    for offset in range(0, len(data), 7):
                        sock.sendall(data[offset : offset + 7])
                except OSError:
                    pass

            threading.Thread(target=drip, args=(peer_sock, blob), daemon=True).start()
        else:
            blob = b"".join(self.next_stream_frames)
            if len(blob) > 32768:
                def send_async(sock: socket.socket, data: bytes) -> None:
                    try:
                        sock.sendall(data)
                    except OSError:
                        pass

                threading.Thread(
                    target=send_async, args=(peer_sock, blob), daemon=True
                ).start()
            else:
                peer_sock.sendall(blob)
        return client_sock

    def tap(self, x: int, y: int) -> dict[str, Any]:
        self.calls.append(("tap", (x, y)))
        return {"ok": True, "kind": "tap", "x": x, "y": y}

    def swipe(
        self, x1: int, y1: int, x2: int, y2: int, duration_ms: int = 300
    ) -> dict[str, Any]:
        self.calls.append(("swipe", (x1, y1, x2, y2, duration_ms)))
        return {"ok": True, "kind": "swipe"}

    def longpress(self, x: int, y: int, duration_ms: int = 800) -> dict[str, Any]:
        self.calls.append(("longpress", (x, y, duration_ms)))
        return {"ok": True, "kind": "longpress"}

    def pinch(
        self,
        cx: int,
        cy: int,
        start_radius: int,
        end_radius: int,
        duration_ms: int = 400,
    ) -> dict[str, Any]:
        self.calls.append(("pinch", (cx, cy, start_radius, end_radius, duration_ms)))
        return {"ok": True, "kind": "pinch"}

    def input_key(self, key_code: int) -> dict[str, Any]:
        self.calls.append(("key", key_code))
        return {"ok": True, "kind": "key", "keyCode": key_code}
    def open_input(self) -> socket.socket:
        self.input_open_count += 1
        client, peer = socket.socketpair()
        self.stream_peers.append(peer)
        self.input_closed.clear()

        def receive() -> None:
            buffered = bytearray()
            try:
                while True:
                    chunk = peer.recv(1024)
                    if not chunk:
                        return
                    buffered.extend(chunk)
                    while b"\n" in buffered:
                        line, _, rest = buffered.partition(b"\n")
                        buffered[:] = rest
                        self.input_commands.append(line.decode("ascii"))
                        if self.input_failure == "eof":
                            return
                        if self.input_failure == "oversized":
                            peer.sendall(b"x" * 4097 + b"\n")
                        elif self.input_failure == "error":
                            peer.sendall(b'{"ok":false,"error":"native_unavailable"}\n')
                        else:
                            peer.sendall(b'{"ok":')
                            peer.sendall(b'true}\n')
            except OSError:
                pass
            finally:
                peer.close()
                self.input_closed.set()

        threading.Thread(target=receive, daemon=True).start()
        return client


    def input_text(self, text: str) -> dict[str, Any]:
        self.calls.append(("text", text))
        return {"ok": True, "kind": "text"}

    def ui_hierarchy(self) -> dict[str, Any]:
        self.calls.append(("ui_hierarchy", None))
        return {
            "ok": True,
            "schema": "dev.xenoid.ui-hierarchy/v1",
            "activePackage": "com.example.app",
            "width": 1440,
            "height": 3120,
            "root": {"class": "android.widget.FrameLayout", "bounds": [0, 0, 1440, 3120]},
        }

    def ui_action(self, req: dict[str, Any]) -> dict[str, Any]:
        self.calls.append(("ui_action", dict(req)))
        return {"ok": True, "op": req.get("op")}

    def automation_jobs(self) -> dict[str, Any]:
        self.calls.append(("automation_jobs", None))
        return {"ok": True, "jobs": []}

    def automation_job_start(
        self, name: str, script: str, timeout_ms: int = 60000
    ) -> dict[str, Any]:
        self.calls.append(("automation_job_start", (name, len(script), timeout_ms)))
        return {
            "ok": True,
            "jobId": "a" * 32,
            "name": name,
            "status": "running",
            "script": script,
        }

    def automation_job_status(self, job_id: str) -> dict[str, Any]:
        self.calls.append(("automation_job_status", job_id))
        return {"ok": True, "jobId": job_id, "status": "completed"}

    def automation_job_cancel(self, job_id: str) -> dict[str, Any]:
        self.calls.append(("automation_job_cancel", job_id))
        return {"ok": True, "jobId": job_id, "status": "cancelled"}

    def app_install(self, path: str) -> dict[str, Any]:
        self.calls.append(("app_install", path))
        if self.fail_install:
            raise RuntimeError("simulated daemon install crash")
        return {"ok": True, "installed": True, "token": "must-redact"}

    def camera_source(
        self, kind: str, staging_path: str, size: int, sha256: str
    ) -> dict[str, Any]:
        self.calls.append(("camera_source", (kind, staging_path, size, sha256)))
        if self.fail_camera:
            raise RuntimeError("simulated daemon camera crash")
        return {"ok": True, "kind": kind, "size": size, "sha256": sha256}

    def inspection_status(self) -> dict[str, Any]:
        self.calls.append(("inspection_status", None))
        return {
            "ok": True,
            "schema": "dev.xenoid.inspection-status/v1",
            "inspectionClean": True,
            "processesActive": False,
            "artifactsPresent": False,
            "caOverlayPresent": False,
            "restartRequired": False,
        }

    def close_peers(self) -> None:
        for peer in self.stream_peers:
            try:
                peer.close()
            except OSError:
                pass
        self.stream_peers.clear()


class FakeManager:
    def __init__(self, context: Any, cfg: Any, lease: Any) -> None:
        self.context = context
        self.cfg = cfg
        self.lease = lease
        self.operation_lock_held = False
        self.adb_calls: list[list[str]] = []
        self.camera_staged_files: list[str] = []
        self.camera_cleaned_paths: list[str] = []
        self.host_files_seen: list[Path] = []
        self.host_file_digests: list[str] = []
        self.delete_calls: list[bool] = []
        self.delete_ok = True

    def ensure_instance_lease(self) -> None:
        return None

    def migrate_legacy_token_state(self) -> None:
        return None

    def adb(self, args: list[str], timeout: Optional[float] = None) -> dict[str, Any]:
        self.adb_calls.append(list(args))
        if len(args) >= 3 and args[0] == "push":
            host_path = Path(args[1])
            self.host_files_seen.append(host_path)
            require(host_path.is_file(), "staged host APK missing during adb push")
            require(
                (host_path.stat().st_mode & 0o777) == 0o600,
                "staged host APK permissions must be 0600",
            )
            self.host_file_digests.append(
                hashlib.sha256(host_path.read_bytes()).hexdigest()
            )
        return {"ok": True}

    def stage_camera_source(self, local_path: str) -> dict[str, Any]:
        p = Path(local_path)
        self.host_files_seen.append(p)
        require(p.is_file(), "staged host camera media missing")
        require(
            (p.stat().st_mode & 0o777) == 0o600,
            "camera host stage mode must be 0600",
        )
        raw = p.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        guest = f"/data/local/tmp/.camera-upload-{digest[:32]}"
        self.camera_staged_files.append(guest)
        return {
            "ok": True,
            "stagingPath": guest,
            "size": len(raw),
            "sha256": digest,
        }

    def cleanup_camera_staging(self, staging_path: str) -> dict[str, Any]:
        self.camera_cleaned_paths.append(staging_path)
        return {"ok": True}

    def delete_owned_runtime(self, *, dry_run: bool = False) -> dict[str, Any]:
        self.delete_calls.append(dry_run)
        if not self.delete_ok:
            return {"ok": False, "error": "engine_unavailable"}
        return {
            "ok": True,
            "dryRun": dry_run,
            "container": {"name": self.lease.container_name, "present": False},
            "volume": {"name": self.lease.volume_name, "present": False},
            "network": {"name": self.lease.network_name, "present": False},
        }

    def status(self) -> dict[str, Any]:
        base: dict[str, Any] = {
            "ok": True,
            "running": True,
            "instance": self.context.instance_name,
            "runtime": {"state": "running"},
            "secret": "must-not-leak",
        }
        override = getattr(self, "telemetry_override", None)
        if isinstance(override, Mapping):
            base.update(override)
        return base


class FakeResearchController:
    PCAP_BYTES = b"\xd4\xc3\xb2\xa1\x02\x00\x04\x00" + b"\x00" * 32

    def __init__(self, instance_name: str) -> None:
        self.instance_name = instance_name
        self.calls: list[tuple[str, Any]] = []
        self.capturing = False
        self.corrupt_pcap = False
        self.missing_pcap = False

    def app_list(self, *, scope: str = "third-party") -> dict[str, Any]:
        self.calls.append(("app_list", scope))
        return {
            "ok": True,
            "schema": "dev.xenoid.research-app/v1",
            "scope": scope,
            "packages": [
                {
                    "package": "com.example.demo",
                    "uid": 10123,
                    "versionCode": 42,
                    "versionName": "1.2.3",
                    "enabled": True,
                }
            ],
        }

    def app_stop(self, package: str) -> dict[str, Any]:
        self.calls.append(("app_stop", package))
        return {"ok": True, "action": "stop", "package": package, "stopped": True}

    def app_clear(self, package: str) -> dict[str, Any]:
        self.calls.append(("app_clear", package))
        return {"ok": True, "action": "clear", "package": package, "cleared": True}

    def logcat_read(
        self,
        *,
        package: Optional[str] = None,
        tag: Optional[str] = None,
        min_level: str = "V",
        lines: int = 200,
    ) -> dict[str, Any]:
        self.calls.append(("logcat_read", (package, tag, min_level, lines)))
        return {
            "ok": True,
            "schema": "dev.xenoid.research-logcat/v1",
            "package": package,
            "tag": tag,
            "minLevel": min_level,
            "count": 2,
            "truncated": False,
            "entries": [
                {
                    "timestamp": "12-06 10:00:00.123",
                    "pid": 1000,
                    "tid": 1001,
                    "level": min_level,
                    "tag": tag or "DemoTag",
                    "message": "App ready ok",
                },
                {
                    "timestamp": "12-06 10:00:00.456",
                    "pid": 1000,
                    "tid": 1001,
                    "level": "W",
                    "tag": "Auth",
                    "message": "Authori" + "zation: Bea" + "rer leak-value-must-redact",
                },
            ],
        }

    def cleanup_all_research_state(
        self, *, restart_runtime: bool = True, purge_capture: bool = False
    ) -> dict[str, Any]:
        self.calls.append(("cleanup_all_research_state", (restart_runtime, purge_capture)))
        self.capturing = False
        return {"ok": True, "schema": "dev.xenoid.research-cleanup/v1", "steps": {}}

    def frida_session_status(self) -> dict[str, Any]:
        self.calls.append(("frida_session_status", None))
        return {
            "ok": True,
            "active": False,
            "liveFridaRunning": False,
            "session": None,
            "inspection": {
                "ok": True,
                "schema": "dev.xenoid.inspection-status/v1",
                "inspectionClean": True,
                "processesActive": False,
                "artifactsPresent": False,
                "caOverlayPresent": False,
                "restartRequired": False,
            },
        }

    def ca_list(self) -> dict[str, Any]:
        self.calls.append(("ca_list", None))
        return {
            "ok": True,
            "overlayMounted": False,
            "targetDir": "",
            "installedCerts": [],
            "stockCertCount": 140,
            "restartRequired": False,
        }

    def reconcile_inspection_host(self, *, verify_guest_clean: bool = True) -> dict[str, Any]:
        self.calls.append(("reconcile_inspection_host", verify_guest_clean))
        return {"ok": True, "inspectionClean": True}

    def capture_status(self) -> dict[str, Any]:
        self.calls.append(("capture_status", None))
        return {
            "ok": True,
            "schema": "dev.xenoid.capture/v1",
            "state": "running" if self.capturing else "idle",
            "running": self.capturing,
            "enginePath": "/run/xenoid/research/pcap/private.pcap",
        }

    def capture_start(
        self,
        *,
        interface: str = "auto",
        duration_sec: int = 60,
        max_mb: int = 64,
        bpf: str = "",
    ) -> dict[str, Any]:
        self.calls.append(("capture_start", (interface, duration_sec, max_mb, bpf)))
        self.capturing = True
        return {
            "ok": True,
            "schema": "dev.xenoid.capture/v1",
            "state": "running",
            "captureId": "b" * 32,
            "bpf": bpf,
        }

    def capture_stop(
        self,
        *,
        capture_id: Optional[str] = None,
        out_path: Optional[Path] = None,
        purge_engine: bool = False,
    ) -> dict[str, Any]:
        self.calls.append(("capture_stop", (capture_id, out_path is not None, purge_engine)))
        self.capturing = False
        if self.missing_pcap:
            return {"ok": False, "error": "capture_not_found", "errorCode": "capture_not_found"}
        data = b"NOT_PCAP_CORRUPT_DATA_0123456789" if self.corrupt_pcap else self.PCAP_BYTES
        if out_path is not None:
            Path(out_path).write_bytes(data)
            os.chmod(out_path, 0o600)
        return {
            "ok": True,
            "schema": "dev.xenoid.capture/v1",
            "state": "stopped",
            "captureId": "b" * 32,
            "bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "enginePath": "/run/xenoid/research/pcap/private.pcap",
            "purged": purge_engine,
        }


class WebConsoleFixture:
    def __init__(
        self,
        *,
        enable_web_ui: bool = True,
        max_concurrency: int = 16,
        max_streams: int = 32,
        requests_per_minute: int = 500,
        instances: Optional[Sequence[str]] = None,
    ) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="xenoid-web-console-")
        base = Path(self.temp.name).resolve()
        self.project = base / "project"
        self.project.mkdir()
        (self.project / "scripts").mkdir()
        (self.project / "src" / "xenoid").mkdir(parents=True)
        self.other_project = base / "other-project"
        self.other_project.mkdir()
        (self.other_project / "scripts").mkdir()
        (self.other_project / "src" / "xenoid").mkdir(parents=True)
        self.home = base / "home"
        self.home.mkdir()

        init_names = list(instances) if instances is not None else ["phone-a", "phone-b"]
        for name in init_names:
            initialize_instance(name, project_root=self.project, state_home=self.home)
        initialize_instance(
            "phone-other", project_root=self.other_project, state_home=self.home
        )

        self.managers: dict[str, FakeManager] = {}
        self.daemons: dict[str, FakeDaemon] = {}
        self.custom_daemons: dict[str, Any] = {}
        self.research: dict[str, FakeResearchController] = {}

        def resolve_fake_runtime(instance: str) -> MCPRuntime:
            context, cfg, lease = resolve_instance(
                instance,
                project_root=self.project,
                state_home=self.home,
                migrate_legacy=False,
            )
            mgr = self.managers.get(instance)
            if mgr is None or mgr.context.instance_id != context.instance_id:
                mgr = FakeManager(context, cfg, lease)
                self.managers[instance] = mgr
            if instance in self.custom_daemons:
                dmn = self.custom_daemons[instance]
            else:
                dmn = self.daemons.get(instance)
                if dmn is None or dmn._context.instance_id != context.instance_id:
                    dmn = FakeDaemon(instance, context, lease)
                    self.daemons[instance] = dmn
            return MCPRuntime(
                context, cfg, lease, mgr, dmn, operation_lock_timeout_seconds=0
            )

        def call_fake_fleet(name: str, arguments: dict[str, Any], **kwargs: Any) -> Any:
            class FakeFleet(FleetOrchestrator):
                def __init__(self, *args: Any, **options: Any) -> None:
                    options["manager_factory"] = lambda ctx, cfg, lease: resolve_fake_runtime(
                        ctx.instance_name
                    ).manager
                    super().__init__(*args, **options)

            with mock.patch("xenoid.mcp_server.FleetOrchestrator", FakeFleet), mock.patch(
                "xenoid.mcp_server._fleet_daemon_client",
                lambda ctx, lease, mgr: resolve_fake_runtime(ctx.instance_name).daemon,
            ):
                from xenoid.mcp_server import call_fleet_tool
                return call_fleet_tool(name, arguments, **kwargs)

        def make_fake_research(rt: MCPRuntime) -> FakeResearchController:
            name = rt.context.instance_name
            ctrl = self.research.get(name)
            if ctrl is None:
                ctrl = FakeResearchController(name)
                self.research[name] = ctrl
            return ctrl

        self.app = ServiceApplication(
            self.project,
            state_home=self.home,
            runtime_resolver=resolve_fake_runtime,
            fleet_caller=call_fake_fleet,
            research_factory=make_fake_research,
        )
        first_instance = init_names[0]
        _, self.reader_a = self.app.access.create(
            "reader-a", scopes=["read"], instances=[first_instance]
        )
        _, self.control_a = self.app.access.create(
            "control-a", scopes=["control"], instances=[first_instance]
        )
        _, self.admin_a = self.app.access.create(
            "admin-a", scopes=["admin"], instances=[first_instance]
        )
        _, self.admin_all = self.app.access.create(
            "admin-all", scopes=["admin"], all_instances=True
        )
        _, self.inspect_all = self.app.access.create(
            "inspect-all", scopes=["inspect"], all_instances=True
        )
        _, self.ephemeral_admin = self.app.access.mint_ephemeral(
            "console-session", scopes=("admin",), all_instances=True
        )

        self.server = create_server(
            self.app,
            bind="127.0.0.1",
            port=0,
            allowed_origins=["http://127.0.0.1:8765", "https://console.example"],
            allowed_hosts=["127.0.0.1", "localhost"],
            max_concurrency=max_concurrency,
            requests_per_minute=requests_per_minute,
            max_streams=max_streams,
            enable_web_ui=enable_web_ui,
        )
        self.host, self.port = self.server.server_address[:2]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def request(
        self,
        method: str,
        path: str,
        *,
        token: Optional[str] = None,
        origin: Optional[str] = None,
        host_header: Optional[str] = None,
        body: Optional[bytes] = None,
        json_body: Any = None,
        content_type: Optional[str] = None,
        extra_headers: Optional[Mapping[str, str]] = None,
    ) -> tuple[int, dict[str, str], bytes]:
        headers: dict[str, str] = {"Host": host_header or f"{self.host}:{self.port}"}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        if origin is not None:
            headers["Origin"] = origin
        payload = body
        if json_body is not None:
            payload = json.dumps(json_body).encode("utf-8")
            headers["Content-Type"] = content_type or "application/json"
        elif content_type is not None:
            headers["Content-Type"] = content_type
        if payload is not None:
            headers["Content-Length"] = str(len(payload))
        for k, v in (extra_headers or {}).items():
            headers[k] = v
        conn = http.client.HTTPConnection(self.host, self.port, timeout=10.0)
        try:
            conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
            for k, v in headers.items():
                conn.putheader(k, v)
            conn.endheaders()
            if payload is not None:
                conn.send(payload)
            resp = conn.getresponse()
            raw = resp.read()
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, resp_headers, raw
        finally:
            conn.close()

    def close(self) -> None:
        for d in self.daemons.values():
            d.close_peers()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5.0)
        self.temp.cleanup()


class FakeLoopbackDaemonServer:
    """Minimal loopback HTTP + raw XNDS daemon stub for DaemonClient runtime-free tests."""

    def __init__(self, expected_token: str, stream_frames: list[bytes]) -> None:
        self.expected_token = expected_token
        self.stream_frames = stream_frames
        self.received_queries: list[str] = []
        self.received_idr_bytes: list[bytes] = []
        self.requests_seen: list[tuple[str, str, str]] = []
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(8)
        self._sock.settimeout(0.2)
        self.port = self._sock.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(2.0)
            buf = bytearray()
            while b"\r\n\r\n" not in buf and len(buf) < 16384:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                buf.extend(chunk)
            sep = buf.find(b"\r\n\r\n")
            if sep < 0:
                return
            head = bytes(buf[:sep]).decode("iso-8859-1").split("\r\n")
            method, path, _ = head[0].split(" ", 2)
            headers: dict[str, str] = {}
            for line in head[1:]:
                k, _, v = line.partition(":")
                headers[k.strip().lower()] = v.strip()
            body = bytearray(buf[sep + 4 :])
            content_len = int(headers.get("content-length", "0"))
            while len(body) < content_len:
                chunk = conn.recv(content_len - len(body))
                if not chunk:
                    break
                body.extend(chunk)
            token = headers.get("x-xenoid-token", "")
            self.requests_seen.append((method, path, token))
            if token != self.expected_token:
                err = b'{"ok":false,"error":"unauthorized"}'
                conn.sendall(
                    b"HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\n"
                    + f"Content-Length: {len(err)}\r\nConnection: close\r\n\r\n".encode("ascii")
                    + err
                )
                return
            payload = json.loads(bytes(body).decode("utf-8")) if body else {}
            if path == "/screen/screenshot":
                fmt = payload.get("format", "png")
                img = PNG_BYTES if fmt == "png" else JPEG_BYTES
                ctype = "image/png" if fmt == "png" else "image/jpeg"
                conn.sendall(
                    f"HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\n"
                    f"Content-Length: {len(img)}\r\nConnection: close\r\n\r\n".encode("ascii")
                    + img
                )
                return
            if path == "/stream/raw":
                self.received_queries.append(str(payload.get("query", "")))
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
                    b"Cache-Control: no-store\r\nConnection: close\r\n\r\n"
                )
                for frame in self.stream_frames:
                    conn.sendall(frame)
                conn.settimeout(0.5)
                while not self._stop.is_set():
                    try:
                        ctl = conn.recv(64)
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    if not ctl:
                        break
                    self.received_idr_bytes.append(ctl)
                return
            conn.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)


def test_scopes_and_ephemeral_grant() -> None:
    fx = WebConsoleFixture(enable_web_ui=True)
    try:
        admin_grant = fx.app.access.authenticate(f"Bearer {fx.admin_all}")
        require(admin_grant is not None, "admin token auth failed")
        assert admin_grant is not None
        require(admin_grant.permits_scope("read"), "admin must imply read")
        require(admin_grant.permits_scope("control"), "admin must imply control")
        require(admin_grant.permits_scope("admin"), "admin must permit admin")
        require(not admin_grant.permits_scope("root"), "admin must NOT imply root")
        require(not admin_grant.permits_scope("inspect"), "admin must NOT imply inspect")

        eph_grant = fx.app.access.authenticate(f"Bearer {fx.ephemeral_admin}")
        require(
            eph_grant is not None and eph_grant.name == "console-session",
            "ephemeral grant failed",
        )
        on_disk_names = {entry["name"] for entry in fx.app.access.list_public()}
        require("console-session" not in on_disk_names, "ephemeral token leaked onto disk")

        parser = build_parser()
        serve_args = parser.parse_args(["serve", "--enable-web-ui", "--port", "8765"])
        require(serve_args.enable_web_ui is True, "--enable-web-ui parser flag missing")
        tok_args = parser.parse_args(
            ["token", "create", "--name", "ops", "--all-instances", "--scope", "admin"]
        )
        require(tok_args.scope == ["admin"], "admin token scope CLI choice missing")

        hosts, origins = loopback_web_allowlists("127.0.0.1", 8765)
        require(
            "127.0.0.1:8765" in hosts and "http://127.0.0.1:8765" in origins,
            "loopback allowlists invalid",
        )
    finally:
        fx.close()


def test_static_assets_csp_and_hygiene() -> None:
    fx_disabled = WebConsoleFixture(enable_web_ui=False)
    try:
        for asset in ("/", "/app.js", "/styles.css"):
            status, _, _ = fx_disabled.request("GET", asset)
            require(
                status == 404,
                f"{asset} must be 404 when enable_web_ui=False, got {status}",
            )
    finally:
        fx_disabled.close()

    fx = WebConsoleFixture(enable_web_ui=True)
    try:
        expectations = {
            "/": "text/html; charset=utf-8",
            "/app.js": "application/javascript; charset=utf-8",
            "/styles.css": "text/css; charset=utf-8",
        }
        served: dict[str, str] = {}
        for path, mime in expectations.items():
            status, headers, body = fx.request("GET", path)
            require(status == 200, f"static {path} expected 200, got {status}")
            require(
                headers.get("content-type") == mime,
                f"static {path} wrong content-type",
            )
            require(
                headers.get("content-security-policy") == WEB_UI_CSP,
                f"static {path} CSP mismatch: {headers.get('content-security-policy')!r}",
            )
            require(
                headers.get("x-frame-options") == "DENY",
                f"static {path} missing X-Frame-Options",
            )
            require(
                headers.get("x-content-type-options") == "nosniff",
                f"static {path} missing nosniff",
            )
            require(
                headers.get("referrer-policy") == "no-referrer",
                f"static {path} missing Referrer-Policy",
            )
            text = body.decode("utf-8")
            require(len(text) > 100, f"static {path} body unexpectedly empty")
            require(
                EXTERNAL_URL_RE.search(text) is None,
                f"external URL found in served {path}",
            )
            served[path] = text

        # Strict HTML CSP compliance
        auditor = _StrictCspHtmlAuditor()
        auditor.feed(served["/"])
        require(auditor.inline_scripts == [], f"inline scripts forbidden: {auditor.inline_scripts}")
        require(auditor.style_tags == 0, "inline <style> tags forbidden")
        require(auditor.inline_style_attrs == [], "inline style= attributes forbidden")
        require(auditor.inline_event_attrs == [], "inline on*= event handlers forbidden")
        require(auditor.script_srcs == ["/app.js"], f"unexpected script srcs: {auditor.script_srcs}")
        require(auditor.link_hrefs == ["/styles.css"], f"unexpected link hrefs: {auditor.link_hrefs}")

        # Strict CSS compliance
        require("@import" not in served["/styles.css"], "CSS @import forbidden")
        require(
            re.search(r"url\s*\(", served["/styles.css"], re.IGNORECASE) is None,
            "CSS url() forbidden",
        )

        # Strict JS CSP & auth hygiene
        js_text = served["/app.js"]
        for forbidden in (
            "eval(",
            "new Function",
            "localStorage",
            "document.write",
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "style.cssText",
            'setAttribute("style"',
            "setAttribute('style'",
        ):
            require(forbidden not in js_text, f"forbidden JS construct in app.js: {forbidden}")
        require("sessionStorage" in js_text, "app.js must use sessionStorage")
        require(
            '"xenoid.v1"' in js_text and '"xenoid.token."' in js_text,
            "app.js must authenticate WS via Sec-WebSocket-Protocol",
        )

        # Query strings forbidden on static assets
        status, _, _ = fx.request("GET", "/app.js?" + "to" + "ken=leak")
        require(status == 400, "static query string must be rejected")

        # Host & Origin checks enforced on static assets
        status, _, _ = fx.request("GET", "/", origin="https://evil.example")
        require(status == 403, "evil Origin must be rejected on static asset")
        status, _, _ = fx.request("GET", "/", host_header="evil.example")
        require(status == 400, "unlisted Host must be rejected on static asset")
    finally:
        fx.close()


def test_screenshot_and_mcp_image_block() -> None:
    fx = WebConsoleFixture(enable_web_ui=True)
    try:
        status, headers, body = fx.request(
            "GET",
            "/v1/instances/phone-a/screenshot?maxSize=720&format=png",
            token=fx.reader_a,
        )
        require(
            status == 200
            and headers.get("content-type") == "image/png"
            and body == PNG_BYTES,
            "PNG screenshot failed",
        )

        status, headers, body = fx.request(
            "GET",
            "/v1/instances/phone-a/screenshot?maxSize=480&format=jpeg&quality=75",
            token=fx.reader_a,
        )
        require(
            status == 200
            and headers.get("content-type") == "image/jpeg"
            and body == JPEG_BYTES,
            "JPEG screenshot failed",
        )

        # Disallow unknown query params (e.g. token)
        status, _, _ = fx.request(
            "GET",
            "/v1/instances/phone-a/screenshot?" + "to" + "ken=bad",
            token=fx.reader_a,
        )
        require(status == 400, "unexpected screenshot query param accepted")

        # ACL check: reader_a cannot screenshot phone-b
        status, _, _ = fx.request(
            "GET", "/v1/instances/phone-b/screenshot", token=fx.reader_a
        )
        require(status == 404, "reader_a accessed unauthorized phone-b screenshot")

        # MCP image block sanitization preserves valid PNG and rejects fake magic
        good = _sanitize_image_content_result(
            {
                "content": [
                    {
                        "type": "image",
                        "data": base64.b64encode(PNG_BYTES).decode("ascii"),
                        "mimeType": "image/png",
                    }
                ]
            },
            (str(fx.project),),
        )
        require(
            good is not None
            and good["isError"] is False
            and good["content"][0]["type"] == "image",
            "valid MCP image block rejected",
        )
        bad = _sanitize_image_content_result(
            {
                "content": [
                    {
                        "type": "image",
                        "data": base64.b64encode(b"not-a-png").decode("ascii"),
                        "mimeType": "image/png",
                    }
                ]
            },
            (str(fx.project),),
        )
        require(bad is not None and bad["isError"] is True, "corrupted MCP image block accepted")
    finally:
        fx.close()


def test_websocket_auth_origin_frames_and_scope() -> None:
    fx = WebConsoleFixture(enable_web_ui=True)
    try:
        # 1. Query token MUST be rejected with 400
        sock, status, _, _ = raw_ws_handshake(
            fx.host,
            fx.port,
            "/v1/instances/phone-a/stream?" + "to" + "ken=" + fx.reader_a,
            protocols=f"{WS_PROTOCOL_VERSION}, xenoid.token.{fx.reader_a}",
        )
        sock.close()
        require(status == 400, f"query token on WS must be rejected with 400, got {status}")

        # 2. Bad Origin MUST be rejected with 403
        sock, status, _, _ = raw_ws_handshake(
            fx.host,
            fx.port,
            "/v1/instances/phone-a/stream",
            protocols=f"{WS_PROTOCOL_VERSION}, xenoid.token.{fx.reader_a}",
            origin="https://evil.example",
        )
        sock.close()
        require(status == 403, f"evil Origin on WS must be 403, got {status}")

        # 3. Bad Host MUST be rejected with 400
        sock, status, _, _ = raw_ws_handshake(
            fx.host,
            fx.port,
            "/v1/instances/phone-a/stream",
            protocols=f"{WS_PROTOCOL_VERSION}, xenoid.token.{fx.reader_a}",
            host_header="evil.example",
        )
        sock.close()
        require(status == 400, f"bad Host on WS must be 400, got {status}")

        # 4. Unsupported Sec-WebSocket-Version MUST return 426 with Sec-WebSocket-Version: 13
        sock, status, headers, _ = raw_ws_handshake(
            fx.host,
            fx.port,
            "/v1/instances/phone-a/stream",
            protocols=f"{WS_PROTOCOL_VERSION}, xenoid.token.{fx.reader_a}",
            version="8",
        )
        sock.close()
        require(
            status == 426 and headers.get("sec-websocket-version") == "13",
            f"bad WS version expected 426/13, got {status}/{headers.get('sec-websocket-version')!r}",
        )

        # 5. Invalid Sec-WebSocket-Key MUST return 400
        sock, status, _, _ = raw_ws_handshake(
            fx.host,
            fx.port,
            "/v1/instances/phone-a/stream",
            protocols=f"{WS_PROTOCOL_VERSION}, xenoid.token.{fx.reader_a}",
            sec_key="not-16-bytes",
        )
        sock.close()
        require(status == 400, f"invalid Sec-WebSocket-Key expected 400, got {status}")

        # 6. Missing / extra subprotocols MUST be rejected with 401
        for bad_proto in (
            WS_PROTOCOL_VERSION,
            f"xenoid.token.{fx.reader_a}",
            f"{WS_PROTOCOL_VERSION}, xenoid.token.{fx.reader_a}, extra.proto",
        ):
            sock, status, _, _ = raw_ws_handshake(
                fx.host,
                fx.port,
                "/v1/instances/phone-a/stream",
                protocols=bad_proto,
            )
            sock.close()
            require(status == 401, f"invalid WS subprotocols {bad_proto!r} expected 401, got {status}")

        # 7. Unauthorized instance MUST be rejected with 404
        sock, status, _, _ = raw_ws_handshake(
            fx.host,
            fx.port,
            "/v1/instances/phone-b/stream",
            protocols=f"{WS_PROTOCOL_VERSION}, xenoid.token.{fx.reader_a}",
        )
        sock.close()
        require(status == 404, f"unauthorized WS instance must be 404, got {status}")

        # 8. Read-only WS: echoes ONLY xenoid.v1, receives unmasked XNDS frames,
        #    handles fragmented JSON + interleaved Ping->Pong, allows requestIdr,
        #    and rejects input control with WS Close 1008!
        sock, status, headers, _ = raw_ws_handshake(
            fx.host,
            fx.port,
            "/v1/instances/phone-a/stream",
            protocols=f"{WS_PROTOCOL_VERSION}, xenoid.token.{fx.reader_a}",
        )
        try:
            require(status == 101, f"expected 101 upgrade, got {status}")
            require(
                headers.get("sec-websocket-protocol") == WS_PROTOCOL_VERSION,
                f"WS response must echo ONLY xenoid.v1, got {headers.get('sec-websocket-protocol')!r}",
            )
            require(
                fx.reader_a not in json.dumps(headers),
                "WS handshake echoed token in response headers",
            )
            for _ in range(3):
                fin, op, masked, payload = ws_read_server_frame(sock)
                require(fin and op == 0x2 and not masked, "server XNDS frame must be unmasked binary")
                require(payload[:4] == XNDS_MAGIC, "server WS binary payload must carry XNDS magic")

            # Fragmented requestIdr with interleaved Ping
            sock.sendall(ws_pack_client_frame(0x1, b'{"type":', fin=False))
            sock.sendall(ws_pack_client_frame(0x9, b"ping-body", fin=True))
            sock.sendall(ws_pack_client_frame(0x0, b'"requestIdr"}', fin=True))

            saw_pong = False
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline and not saw_pong:
                _, op, masked, payload = ws_read_server_frame(sock)
                require(not masked, "server pong must be unmasked")
                if op == 0xA:
                    require(payload == b"ping-body", "pong payload mismatch")
                    saw_pong = True
            require(saw_pong, "interleaved Ping did not receive Pong")

            peer = fx.daemons["phone-a"].stream_peers[-1]
            peer.settimeout(2.0)
            require(peer.recv(1) == b"I", "requestIdr did not forward 'I' to upstream streamer")

            # Read-only input MUST close with 1008
            sock.sendall(
                ws_pack_client_frame(
                    0x1, json.dumps({"type": "tap", "x": 100, "y": 200}).encode("utf-8")
                )
            )
            closed_code = None
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                _, op, masked, payload = ws_read_server_frame(sock)
                require(not masked, "server close frame must be unmasked")
                if op == 0x8:
                    (closed_code,) = struct.unpack("!H", payload[:2])
                    break
            require(closed_code == 1008, f"read-only input control expected 1008, got {closed_code}")
            require(
                all(c[0] != "tap" for c in fx.daemons["phone-a"].calls),
                "read-only tap executed on daemon",
            )
        finally:
            sock.close()

        # 9. Control WS: configuration, direct multi-touch, gestures, key and text
        sock, status, _, _ = raw_ws_handshake(
            fx.host,
            fx.port,
            "/v1/instances/phone-a/stream",
            protocols=f"{WS_PROTOCOL_VERSION}, xenoid.token.{fx.control_a}",
        )
        try:
            require(status == 101, "control WS upgrade failed")
            for _ in range(3):
                ws_read_server_frame(sock)
            sock.sendall(
                ws_pack_client_frame(
                    0x1,
                    json.dumps(
                        {
                            "type": "setStreamConfig",
                            "maxSize": 480,
                            "fps": 10,
                            "bitrate": 800000,
                            "audio": False,
                        }
                    ).encode("utf-8"),
                )
            )
            for _ in range(3):
                _, op, _, payload = ws_read_server_frame(sock)
                require(op == 0x2 and payload[:4] == XNDS_MAGIC, "reconfigured stream missing XNDS frame")
            require(
                "maxSize=480&fps=10&bitrate=800000&audio=0" in fx.daemons["phone-a"].stream_queries,
                "setStreamConfig did not reconnect upstream stream",
            )
            # Pointer slot 0
            sock.sendall(ws_pack_client_frame(0x1, json.dumps({"type": "pointerDown", "slot": 0, "x": 100, "y": 200}).encode("utf-8")))
            sock.sendall(ws_pack_client_frame(0x1, json.dumps({"type": "pointerUp", "slot": 0, "x": 102, "y": 201}).encode("utf-8")))
            # Independent pointer slot 1
            sock.sendall(ws_pack_client_frame(0x1, json.dumps({"type": "pointerDown", "slot": 1, "x": 100, "y": 800}).encode("utf-8")))
            sock.sendall(ws_pack_client_frame(0x1, json.dumps({"type": "pointerMove", "slot": 1, "x": 100, "y": 500}).encode("utf-8")))
            sock.sendall(ws_pack_client_frame(0x1, json.dumps({"type": "pointerUp", "slot": 1, "x": 100, "y": 300}).encode("utf-8")))
            # Direct pinch, longpress, key, text
            sock.sendall(ws_pack_client_frame(0x1, json.dumps({"type": "pinch", "cx": 400, "cy": 800, "startRadius": 200, "endRadius": 90, "durationMs": 220}).encode("utf-8")))
            sock.sendall(ws_pack_client_frame(0x1, json.dumps({"type": "longpress", "x": 300, "y": 400, "durationMs": 600}).encode("utf-8")))
            sock.sendall(ws_pack_client_frame(0x1, json.dumps({"type": "key", "keycode": 158, "name": "KEY_BACK"}).encode("utf-8")))
            sock.sendall(ws_pack_client_frame(0x1, json.dumps({"type": "text", "text": "hello"}).encode("utf-8")))
            sock.sendall(ws_pack_client_frame(0x8, struct.pack("!H", 1000)))
            _, op, _, _ = ws_read_server_frame(sock)
            require(op == 0x8, "expected WS close echo")
        finally:
            sock.close()

        daemon = fx.daemons["phone-a"]
        require(daemon.input_commands == [
            "down 0 100 200 50", "up 0", "down 1 100 800 50",
            "move 1 100 500 50", "up 1", "pinch 400 800 200 90 220",
            "longpress 300 400 600", "key 158", "text aGVsbG8=",
        ], f"persistent multi-touch session lost or reordered commands: {daemon.input_commands}")
        require(daemon.input_open_count == 1, "input commands reopened native input transport")
        require(daemon.input_closed.wait(2), "WS disconnect retained native input socket")

        # 10. Admin scope implies read+control on WS input
        sock, status, _, _ = raw_ws_handshake(
            fx.host,
            fx.port,
            "/v1/instances/phone-a/stream",
            protocols=f"{WS_PROTOCOL_VERSION}, xenoid.token.{fx.admin_a}",
        )
        try:
            require(status == 101, "admin WS upgrade failed")
            for _ in range(3):
                ws_read_server_frame(sock)
            sock.sendall(ws_pack_client_frame(0x1, json.dumps({"type": "tap", "x": 77, "y": 88}).encode("utf-8")))
            sock.sendall(ws_pack_client_frame(0x8, struct.pack("!H", 1000)))
            _, op, _, _ = ws_read_server_frame(sock)
            require(op == 0x8, "admin WS close echo missing")
        finally:
            sock.close()
        require(fx.daemons["phone-a"].input_commands[-1] == "tap 77 88", "admin WS tap did not execute")
        for failure in ("eof", "oversized", "error"):
            daemon.input_failure = failure
            sock, status, _, _ = raw_ws_handshake(
                fx.host, fx.port, "/v1/instances/phone-a/stream",
                protocols=f"{WS_PROTOCOL_VERSION}, xenoid.token.{fx.control_a}",
            )
            try:
                require(status == 101, "raw input failure fixture failed to connect")
                for _ in range(3):
                    ws_read_server_frame(sock)
                sock.sendall(ws_pack_client_frame(0x1, b'{"type":"key","keycode":158}'))
                _, opcode, _, reply = ws_read_server_frame(sock)
                require(opcode == 0x8 and struct.unpack("!H", reply[:2])[0] == 1011,
                        f"raw input {failure} did not close its WS")
                require(daemon.input_closed.wait(2), "failed input socket leaked")
            finally:
                sock.close()
                daemon.input_failure = ""

        # 11. RFC 6455 protocol violation edge cases
        violations: list[tuple[str, bytes, int]] = [
            ("unmasked", ws_pack_client_frame(0x1, b'{"type":"requestIdr"}', masked=False), 1002),
            ("rsv-bit", ws_pack_client_frame(0x1, b'{"type":"requestIdr"}', rsv=1, masked=True), 1002),
            ("frag-ping", ws_pack_client_frame(0x9, b"hi", fin=False, masked=True), 1002),
            ("big-ping", ws_pack_client_frame(0x9, b"p" * 126, fin=True, masked=True), 1002),
            ("bad-close-code", ws_pack_client_frame(0x8, struct.pack("!H", 1005), fin=True, masked=True), 1002),
            ("orphan-cont", ws_pack_client_frame(0x0, b"orphan", fin=True, masked=True), 1002),
            ("bad-utf8", ws_pack_client_frame(0x1, b"\xff\xfe\xfd", fin=True, masked=True), 1007),
            ("noncanonical-16bit", b"\x81\xfe\x00\x01", 1002),
            ("noncanonical-64bit", b"\x81\xff" + struct.pack("!Q", 126), 1002),
            ("single-oversize", ws_pack_client_frame(0x1, b"x" * (WS_MAX_CONTROL_MESSAGE_BYTES + 1), masked=True), 1009),
            (
                "frag-oversize",
                ws_pack_client_frame(0x1, b"a" * 40000, fin=False, masked=True)
                + ws_pack_client_frame(0x0, b"b" * 30000, fin=True, masked=True),
                1009,
            ),
        ]
        for label, raw_frames, expected_code in violations:
            sock, status, _, _ = raw_ws_handshake(
                fx.host,
                fx.port,
                "/v1/instances/phone-a/stream",
                protocols=f"{WS_PROTOCOL_VERSION}, xenoid.token.{fx.control_a}",
            )
            try:
                require(status == 101, f"upgrade failed for {label}")
                for _ in range(3):
                    ws_read_server_frame(sock)
                sock.sendall(raw_frames)
                _, op, _, payload = ws_read_server_frame(sock)
                got_code = struct.unpack("!H", payload[:2])[0] if op == 0x8 and len(payload) >= 2 else None
                require(
                    op == 0x8 and got_code == expected_code,
                    f"WS violation {label}: expected close {expected_code}, got op={op} code={got_code}",
                )
            finally:
                sock.close()
    finally:
        fx.close()


def test_xnds_multiplexing_and_node_interop() -> None:
    fx = WebConsoleFixture(enable_web_ui=True)
    try:
        # Multiplex ALL 6 XNDS frame types, including 64-bit PTS, 0-byte HEARTBEAT,
        # 16-bit extended WS length (3000B), and 64-bit extended WS length (70000B),
        # streamed across 7-byte fragmented upstream socket writes!
        large_idr = IDR_ANNEX_B + (b"\xab" * 70000)
        mid_delta = DELTA_ANNEX_B + (b"\xcd" * 3000)
        pts_large = (1 << 33) + 123456
        mux_frames = [
            xnds_frame(5, struct.pack(">III", 1080, 2340, 1), pts_us=123456789),
            xnds_frame(1, SPS_PPS_ANNEX_B, pts_us=1000),
            xnds_frame(2, large_idr, pts_us=2000, flags=1),
            xnds_frame(3, mid_delta, pts_us=pts_large),
            xnds_frame(4, OPUS_PACKET, pts_us=3000),
            xnds_frame(6, b"", pts_us=4000),
        ]
        # Ensure phone-a daemon is initialized
        fx.request("GET", "/v1/instances/phone-a/screenshot", token=fx.reader_a)
        daemon = fx.daemons["phone-a"]
        daemon.next_stream_frames = mux_frames
        daemon.stream_mode = "split"

        received_ws_payloads: list[bytes] = []
        sock, status, _, _ = raw_ws_handshake(
            fx.host,
            fx.port,
            "/v1/instances/phone-a/stream?maxSize=1080&fps=60&bitrate=4000000&audio=1",
            protocols=f"{WS_PROTOCOL_VERSION}, xenoid.token.{fx.reader_a}",
        )
        try:
            require(status == 101, "XNDS mux WS upgrade failed")
            for idx, expected in enumerate(mux_frames):
                fin, op, masked, payload = ws_read_server_frame(sock)
                require(fin and op == 0x2 and not masked, f"mux frame {idx} must be unmasked binary")
                require(payload == expected, f"mux frame {idx} payload diverged (len {len(payload)} vs {len(expected)})")
                received_ws_payloads.append(payload)
            sock.sendall(ws_pack_client_frame(0x8, struct.pack("!H", 1000)))
            _, op, _, _ = ws_read_server_frame(sock)
            require(op == 0x8, "expected WS close after XNDS mux")
        finally:
            sock.close()

        # Verify query forwarding to open_stream
        require(
            daemon.stream_queries[-1] == "maxSize=1080&fps=60&bitrate=4000000&audio=1",
            f"unexpected stream query forwarded: {daemon.stream_queries[-1]!r}",
        )

        # Upstream XNDS fault cases: bad magic -> 1011, invalid frame type -> 1011,
        # >4MiB payload -> 1011, immediate EOF -> 1001.
        for mode, expected_close in (
            ("bad_magic", 1011),
            ("bad_type", 1011),
            ("oversized", 1011),
            ("eof", 1001),
        ):
            daemon.stream_mode = mode
            sock, status, _, _ = raw_ws_handshake(
                fx.host,
                fx.port,
                "/v1/instances/phone-a/stream",
                protocols=f"{WS_PROTOCOL_VERSION}, xenoid.token.{fx.reader_a}",
            )
            try:
                require(status == 101, f"upgrade failed for upstream mode {mode}")
                _, op, _, payload = ws_read_server_frame(sock)
                got_code = struct.unpack("!H", payload[:2])[0] if op == 0x8 and len(payload) >= 2 else None
                require(
                    op == 0x8 and got_code == expected_close,
                    f"upstream mode {mode}: expected WS close {expected_close}, got op={op} code={got_code}",
                )
            finally:
                sock.close()
        daemon.stream_mode = "normal"

        # If node is available, validate web/app.js syntax AND verify XenoidConsole parses
        # the EXACT XNDS frames captured from our live loopback WebSocket bridge.
        node_bin = shutil.which("node")
        if node_bin is not None:
            js_path = WEB_DIR / "app.js"
            syntax = subprocess.run(
                [node_bin, "--check", str(js_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            require(syntax.returncode == 0, f"node --check app.js failed: {syntax.stderr}")

            # Use a compact slice of the WS-relayed frames (all 6 types) for Node JSON argv
            compact_frames = [
                received_ws_payloads[0],
                received_ws_payloads[1],
                xnds_frame(2, IDR_ANNEX_B, pts_us=2000, flags=1),
                xnds_frame(3, DELTA_ANNEX_B, pts_us=pts_large),
                received_ws_payloads[4],
                received_ws_payloads[5],
            ]
            vectors = {
                "streamB64": base64.b64encode(b"".join(compact_frames)).decode("ascii"),
                "badMagicB64": base64.b64encode(b"NOPE" + b"\x00" * 16).decode("ascii"),
                "oversizedB64": base64.b64encode(
                    struct.pack(">4sBBHQI", XNDS_MAGIC, 2, 0, 0, 0, (4 * 1024 * 1024) + 1)
                ).decode("ascii"),
                "ptsLarge": pts_large,
            }
            node_script = """
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");
const code = fs.readFileSync(process.argv[1], "utf8");
const vec = JSON.parse(process.argv[2]);
vm.runInThisContext(code, { filename: "app.js" });
const X = globalThis.XenoidConsole;
assert.strictEqual(X.XNDS_HEADER_SIZE, 20);
assert.strictEqual(X.XNDS_MAGIC, 0x584e4453);
const all = new Uint8Array(Buffer.from(vec.streamB64, "base64"));
const acc = new X.XndsFrameAccumulator();
const frames = [];
for (let i = 0; i < all.length; i += 9) {
  frames.push(...acc.push(all.slice(i, i + 9)));
}
assert.strictEqual(frames.length, 6);
assert.strictEqual(frames[0].frameType, X.XNDS_FRAME.DISPLAY_INFO);
assert.deepStrictEqual(X.parseDisplayInfoPayload(frames[0].payload), { width: 1080, height: 2340, rotation: 1 });
assert.strictEqual(frames[1].frameType, X.XNDS_FRAME.AVC_CONFIG);
assert.strictEqual(X.extractAvcCodecFromAnnexB(frames[1].payload), "avc1.64002a");
assert.strictEqual(frames[2].frameType, X.XNDS_FRAME.AVC_KEYFRAME);
assert.strictEqual(frames[2].flags, 1);
const merged = X.concatAnnexBConfigAndFrame(frames[1].payload, frames[2].payload);
assert.strictEqual(merged.length, frames[1].payload.length + frames[2].payload.length);
assert.strictEqual(X.concatAnnexBConfigAndFrame(frames[1].payload, merged).length, merged.length);
assert.strictEqual(frames[3].frameType, X.XNDS_FRAME.AVC_DELTA);
assert.strictEqual(frames[3].ptsUs, vec.ptsLarge);
assert.strictEqual(frames[4].frameType, X.XNDS_FRAME.OPUS_AUDIO);
assert.strictEqual(frames[4].payloadLen, 6);
assert.strictEqual(frames[5].frameType, X.XNDS_FRAME.HEARTBEAT);
assert.strictEqual(frames[5].payloadLen, 0);
assert.throws(() => X.parseXndsHeader(new Uint8Array(Buffer.from(vec.badMagicB64, "base64"))), /xnds_bad_magic/);
assert.throws(() => X.parseXndsHeader(new Uint8Array(Buffer.from(vec.oversizedB64, "base64"))), /xnds_payload_too_large/);
const norm = X.normalizePointerCoords(720, 1560, 1440, 3120);
assert.deepStrictEqual(X.denormalizePointerCoords(norm.xNorm, norm.yNorm, 1080, 2340), { x: 540, y: 1170 });
assert.deepStrictEqual(X.inferScopesFromTools([{ name: "xenoid_status" }], { scopes: ["admin"] }), ["admin", "control", "read"]);
console.log("WEB_CONSOLE_NODE_XNDS_OK");
"""
            proc = subprocess.run(
                [node_bin, "-e", node_script, str(js_path), json.dumps(vectors)],
                capture_output=True,
                text=True,
                check=False,
            )
            require(
                proc.returncode == 0 and "WEB_CONSOLE_NODE_XNDS_OK" in proc.stdout,
                f"Node XNDS interop check failed:\n{proc.stdout}\n{proc.stderr}",
            )
    finally:
        fx.close()


def test_daemon_client_stream_and_screenshot_bridge() -> None:
    """End-to-end runtime-free loopback test: WS/HTTP -> remote_service -> real DaemonClient -> FakeLoopbackDaemonServer."""
    daemon_token = "0123456789abcdef0123456789abcdef"
    frames = [
        xnds_frame(5, struct.pack(">III", 720, 1560, 0), pts_us=500),
        xnds_frame(1, SPS_PPS_ANNEX_B, pts_us=600),
        xnds_frame(2, IDR_ANNEX_B, pts_us=700),
        xnds_frame(4, OPUS_PACKET, pts_us=800),
    ]
    fake_daemon_srv = FakeLoopbackDaemonServer(daemon_token, frames)
    fx = WebConsoleFixture(enable_web_ui=True)
    try:
        ctx, _, lease = resolve_instance(
            "phone-a", project_root=fx.project, state_home=fx.home, migrate_legacy=False
        )
        bound_lease = replace(lease, host_daemon_port=fake_daemon_srv.port)
        real_client = DaemonClient(ctx, bound_lease, ["docker"], timeout=5.0)
        # First attempt returns stale token to prove 401 refresh retry works on both screenshot and open_stream
        token_calls: list[bool] = []

        def mock_get_token(*, force: bool = False, timeout: float = 5.0) -> str:
            token_calls.append(force)
            return daemon_token if force else ("f" * 32)

        real_client._get_token = mock_get_token  # type: ignore[method-assign]
        fx.custom_daemons["phone-a"] = real_client

        # 1. Invalid stream query rejected before dialing socket
        try:
            real_client.open_stream("maxSize=720;rm -rf /")
            raise AssertionError("DaemonClient.open_stream accepted unsafe query")
        except InstanceError as exc:
            require(exc.code == "invalid_request", f"unexpected error code: {exc.code}")

        # 2. HTTP /screenshot -> real DaemonClient.screenshot -> FakeLoopbackDaemonServer (with 401 retry)
        status, headers, raw = fx.request(
            "GET",
            "/v1/instances/phone-a/screenshot?maxSize=720&format=png",
            token=fx.reader_a,
        )
        require(
            status == 200 and headers.get("content-type") == "image/png" and raw == PNG_BYTES,
            f"real DaemonClient screenshot failed: status={status}",
        )
        require(token_calls == [False, True], f"expected 401 retry token refresh: {token_calls}")

        # 3. WS /stream -> real DaemonClient.open_stream -> FakeLoopbackDaemonServer (with 401 retry + IDR 'I')
        token_calls.clear()
        sock, status, _, _ = raw_ws_handshake(
            fx.host,
            fx.port,
            "/v1/instances/phone-a/stream?maxSize=720&fps=30&audio=1",
            protocols=f"{WS_PROTOCOL_VERSION}, xenoid.token.{fx.reader_a}",
        )
        try:
            require(status == 101, f"real DaemonClient WS bridge failed: {status}")
            for idx, expected in enumerate(frames):
                fin, op, masked, payload = ws_read_server_frame(sock)
                require(fin and op == 0x2 and not masked and payload == expected, f"bridge frame {idx} mismatch")
            sock.sendall(ws_pack_client_frame(0x1, b'{"type":"requestIdr"}'))
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline and not fake_daemon_srv.received_idr_bytes:
                time.sleep(0.02)
            require(
                b"I" in b"".join(fake_daemon_srv.received_idr_bytes),
                "requestIdr 'I' did not reach loopback daemon stream",
            )
            sock.sendall(ws_pack_client_frame(0x8, struct.pack("!H", 1000)))
            _, op, _, _ = ws_read_server_frame(sock)
            require(op == 0x8, "bridge close echo missing")
        finally:
            sock.close()
        require(
            fake_daemon_srv.received_queries == ["maxSize=720&fps=30&audio=1"],
            f"daemon stream query mismatch: {fake_daemon_srv.received_queries}",
        )
        require(token_calls == [False, True], f"stream 401 retry failed: {token_calls}")
    finally:
        fx.close()
        fake_daemon_srv.close()


def test_uploads_bounds_and_cleanup() -> None:
    fx = WebConsoleFixture(enable_web_ui=True)
    try:
        # 1. APK upload requires control scope (admin also permitted)
        status, _, _ = fx.request(
            "POST",
            "/v1/instances/phone-a/apk",
            token=fx.reader_a,
            body=b"PK\x03\x04test",
            content_type="application/octet-stream",
        )
        require(status == 403, f"read-only APK upload must be 403, got {status}")

        # 2. Chunked Transfer-Encoding MUST be rejected with 400
        status, _, raw = fx.request(
            "POST",
            "/v1/instances/phone-a/apk",
            token=fx.control_a,
            content_type="application/octet-stream",
            extra_headers={"Transfer-Encoding": "chunked"},
        )
        require(status == 400 and b"request_framing_invalid" in raw, "chunked APK upload must be rejected")

        # 3. Oversized Content-Length MUST be rejected with 413 without buffering
        status, _, _ = fx.request(
            "POST",
            "/v1/instances/phone-a/apk",
            token=fx.control_a,
            content_type="application/octet-stream",
            extra_headers={"Content-Length": str(MAX_APK_UPLOAD_BYTES + 1)},
        )
        require(status == 413, f"oversized APK Content-Length must be 413, got {status}")

        # 4. Multi-chunk (>1 MiB) streaming APK upload verifies exact SHA-256,
        #    random guest path, O_EXCL 0600 host stage, cleanup in finally, and redaction.
        multi_chunk_apk = b"PK\x03\x04" + (os.urandom(UPLOAD_CHUNK_BYTES + 250_000))
        expected_apk_sha = hashlib.sha256(multi_chunk_apk).hexdigest()
        status, _, raw = fx.request(
            "POST",
            "/v1/instances/phone-a/apk",
            token=fx.admin_a,
            body=multi_chunk_apk,
            content_type="application/octet-stream",
        )
        parsed = json.loads(raw.decode("utf-8"))
        require(status == 200 and parsed.get("ok") is True, f"multi-chunk APK upload failed: {status} {parsed}")
        require("token" not in parsed, "APK response leaked private token field")
        mgr = fx.managers["phone-a"]
        require(mgr.host_file_digests[-1] == expected_apk_sha, "streamed APK bytes corrupted")
        push_cmd = [cmd for cmd in mgr.adb_calls if cmd[0] == "push"][-1]
        rm_cmd = [cmd for cmd in mgr.adb_calls if cmd[:2] == ["shell", "rm"]][-1]
        require(
            re.fullmatch(r"/data/local/tmp/\.apk-upload-[0-9a-f]{32}\.apk", push_cmd[2]) is not None,
            f"APK guest path not random: {push_cmd[2]}",
        )
        require(rm_cmd == ["shell", "rm", "-f", push_cmd[2]], "APK guest staging not cleaned up")
        require(not mgr.host_files_seen[-1].exists(), "host APK staging file not removed in finally")

        # 5. Failed daemon install STILL cleans up BOTH guest and host staging files
        fx.daemons["phone-a"].fail_install = True
        try:
            status, _, _ = fx.request(
                "POST",
                "/v1/instances/phone-a/apk",
                token=fx.control_a,
                body=b"PK\x03\x04apk-fail",
                content_type="application/octet-stream",
            )
            require(status == 502, f"failed install expected 502, got {status}")
            push_cmd2 = [cmd for cmd in mgr.adb_calls if cmd[0] == "push"][-1]
            rm_cmd2 = [cmd for cmd in mgr.adb_calls if cmd[:2] == ["shell", "rm"]][-1]
            require(push_cmd2[2] != push_cmd[2], "APK guest path reused instead of random")
            require(rm_cmd2 == ["shell", "rm", "-f", push_cmd2[2]], "guest APK not cleaned after failure")
            require(not mgr.host_files_seen[-1].exists(), "host APK not cleaned after failure")
        finally:
            fx.daemons["phone-a"].fail_install = False

        # 5b. Incomplete APK upload body returns 400 and leaves zero temp files behind
        uploads_dir = mgr.context.state_root / "uploads"
        raw_sock = socket.create_connection((fx.host, fx.port), timeout=5.0)
        try:
            raw_sock.sendall(
                (
                    f"POST /v1/instances/phone-a/apk HTTP/1.1\r\n"
                    f"Host: {fx.host}:{fx.port}\r\n"
                    f"Authorization: Bearer {fx.control_a}\r\n"
                    f"Content-Type: application/octet-stream\r\n"
                    f"Content-Length: 100\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii")
                + b"partial-apk"
            )
            raw_sock.shutdown(socket.SHUT_WR)
            resp_raw = b""
            while True:
                chunk = raw_sock.recv(4096)
                if not chunk:
                    break
                resp_raw += chunk
            require(
                b"400 " in resp_raw and b"request_body_incomplete" in resp_raw,
                f"incomplete APK upload response invalid: {resp_raw!r}",
            )
        finally:
            raw_sock.close()
        require(
            not uploads_dir.exists() or list(uploads_dir.iterdir()) == [],
            "incomplete APK upload left orphaned host staging file",
        )

        # 6. Camera photo/video upload bounds + cleanup on success and failure
        status, _, _ = fx.request(
            "POST",
            "/v1/instances/phone-a/camera/photo",
            token=fx.control_a,
            content_type="application/octet-stream",
            extra_headers={"Content-Length": str(MAX_CAMERA_PHOTO_UPLOAD_BYTES + 1)},
        )
        require(status == 413, "oversized camera photo must be 413")

        status, _, raw = fx.request(
            "POST",
            "/v1/instances/phone-a/camera/photo",
            token=fx.control_a,
            body=PNG_BYTES,
            content_type="application/octet-stream",
        )
        require(status == 200 and json.loads(raw)["ok"] is True, "camera photo upload failed")
        require(mgr.camera_cleaned_paths[-1] == mgr.camera_staged_files[-1], "camera guest staging not cleaned")
        require(not mgr.host_files_seen[-1].exists(), "host camera staging file not removed")

        fx.daemons["phone-a"].fail_camera = True
        try:
            status, _, _ = fx.request(
                "POST",
                "/v1/instances/phone-a/camera/video",
                token=fx.control_a,
                body=b"\x00\x00\x00\x18ftypmp42",
                content_type="application/octet-stream",
            )
            require(status == 502, "failed camera video upload expected 502")
            require(mgr.camera_cleaned_paths[-1] == mgr.camera_staged_files[-1], "camera guest staging not cleaned on failure")
            require(not mgr.host_files_seen[-1].exists(), "host camera file not cleaned on failure")
        finally:
            fx.daemons["phone-a"].fail_camera = False

        # 7. Proxy-source upload validates bounds, delegates to ProxyController, redacts credentials
        captured_proxy: list[tuple[Any, ...]] = []

        def fake_set_source(
            self_ctrl: Any,
            kind: str,
            value: str,
            enable: bool,
            **kwargs: Any,
        ) -> dict[str, Any]:
            captured_proxy.append((kind, value, enable, kwargs))
            return {
                "ok": True,
                "configured": True,
                "enabled": enable,
                "source": value,
                "uri": value,
                "password": "super-secret-password",
            }

        synthetic_proxy_uri = (
            "socks5" + "://" + "alice" + ":" + "super-secret-password" + "@203.0.113.9:1080"
        )
        with mock.patch("xenoid.remote_service.ProxyController.set_source", fake_set_source):
            status, _, raw = fx.request(
                "POST",
                "/v1/instances/phone-a/proxy-source",
                token=fx.control_a,
                json_body={"source": synthetic_proxy_uri},
            )
        require(status == 200, f"proxy-source failed: {status} {raw!r}")
        require(captured_proxy and captured_proxy[0][0] == "endpoint", "proxy kind inference failed")
        require(b"super-secret-password" not in raw and b"203.0.113.9" not in raw, "proxy response leaked secret/URI")

        status, _, _ = fx.request(
            "POST",
            "/v1/instances/phone-a/proxy-source",
            token=fx.control_a,
            content_type="application/json",
            extra_headers={"Transfer-Encoding": "chunked"},
        )
        require(status == 400, "chunked proxy-source must be 400")
    finally:
        fx.close()


def test_admin_lifecycle_and_fixed_project_validation() -> None:
    fx = WebConsoleFixture(enable_web_ui=True)
    try:
        for tok in (fx.reader_a, fx.control_a, fx.inspect_all):
            status, _, _ = fx.request("POST", "/v1/instances", token=tok, json_body={"name": "phone-c"})
            require(status == 403, f"non-admin POST /v1/instances expected 403, got {status}")
            status, _, _ = fx.request("DELETE", "/v1/instances/phone-a", token=tok)
            require(status == 403, f"non-admin DELETE expected 403, got {status}")

        status, _, _ = fx.request("POST", "/v1/instances", token=fx.admin_a, json_body={"name": "phone-c"})
        require(status == 403, "instance-scoped admin must not create arbitrary instance")
        status, _, _ = fx.request("DELETE", "/v1/instances/phone-b", token=fx.admin_a)
        require(status == 404, "instance-scoped admin must not delete phone-b")

        status, _, _ = fx.request(
            "POST", "/v1/instances", token=fx.admin_all, json_body={"name": "../escape"}
        )
        require(status == 400, "path traversal instance name accepted")
        status, _, _ = fx.request("DELETE", "/v1/instances/phone-other", token=fx.admin_all)
        require(status == 404, "cross-project instance must not be deletable")

        status, _, _ = fx.request(
            "POST",
            "/v1/instances",
            token=fx.admin_all,
            json_body={"name": "phone-c", "overrides": {"gpu_render_node": "/dev/dri/renderD128"}},
        )
        require(status == 400, "host device override must be rejected remotely")

        status, _, raw = fx.request(
            "POST",
            "/v1/instances",
            token=fx.admin_all,
            json_body={"name": "phone-c", "overrides": {"memory_mb": 4096, "display_refresh_hz": 60}},
        )
        created = json.loads(raw.decode("utf-8"))
        require(status == 201 and created.get("ok") is True, f"admin create failed: {status} {created}")
        require(str(fx.project) not in raw.decode("utf-8"), "admin create leaked host project path")
        require(str(fx.home) not in raw.decode("utf-8"), "admin create leaked host state path")
        ctx_c, cfg_c, _ = resolve_instance(
            "phone-c", project_root=fx.project, state_home=fx.home, migrate_legacy=False
        )
        require(ctx_c.project_root == fx.project and cfg_c.memory_mb == 4096, "created instance config mismatch")

        status, _, raw = fx.request(
            "POST",
            "/v1/instances",
            token=fx.admin_all,
            json_body={"name": "phone-d", "fromInstance": "phone-a", "cloneData": False},
        )
        cloned = json.loads(raw.decode("utf-8"))
        require(status == 201 and cloned.get("cloned") is True, f"config clone failed: {status} {cloned}")

        status, _, raw = fx.request(
            "DELETE", "/v1/instances/phone-d?dryRun=true", token=fx.admin_all
        )
        require(status == 200 and json.loads(raw).get("dryRun") is True, "delete dryRun failed")
        require((fx.project / ".xenoid" / "instances" / "phone-d" / "config.json").is_file(), "dryRun deleted config")

        status, _, raw = fx.request(
            "DELETE", "/v1/instances/phone-d", token=fx.admin_all
        )
        deleted = json.loads(raw.decode("utf-8"))
        require(status == 200 and deleted.get("ok") is True, f"admin delete failed: {status} {deleted}")
        require(not (fx.project / ".xenoid" / "instances" / "phone-d").exists(), "deleted instance config remained")
        require((fx.other_project / ".xenoid" / "instances" / "phone-other" / "config.json").is_file(), "other project touched")
    finally:
        fx.close()


def test_spa_input_ui_automation_and_fleet_routes() -> None:
    fx = WebConsoleFixture(enable_web_ui=True)
    try:
        status, _, raw = fx.request(
            "GET", "/v1/instances/phone-a/ui/hierarchy", token=fx.reader_a
        )
        require(status == 200 and json.loads(raw)["schema"] == "dev.xenoid.ui-hierarchy/v1", "ui hierarchy GET failed")

        status, _, _ = fx.request(
            "POST",
            "/v1/instances/phone-a/ui/action",
            token=fx.reader_a,
            json_body={"op": "tap", "selector": {"text": "OK"}},
        )
        require(status == 403, "read-only ui action must be 403")

        status, _, raw = fx.request(
            "POST",
            "/v1/instances/phone-a/ui/action",
            token=fx.control_a,
            json_body={"op": "tap", "selector": {"text": "OK"}},
        )
        require(status == 200 and json.loads(raw)["ok"] is True, "control ui action failed")

        status, _, raw = fx.request(
            "POST",
            "/v1/instances/phone-a/automation/jobs",
            token=fx.control_a,
            json_body={"name": "task.js", "script": "return {ok:true};", "timeoutMs": 60000},
        )
        started = json.loads(raw.decode("utf-8"))
        require(status == 200 and started["jobId"] == "a" * 32, "automation job start failed")
        require("script" not in started, "automation job response leaked script")

        status, _, raw = fx.request(
            "GET", f"/v1/instances/phone-a/automation/jobs/{'a' * 32}", token=fx.reader_a
        )
        require(status == 200 and json.loads(raw)["status"] == "completed", "job status failed")

        status, _, raw = fx.request(
            "POST",
            f"/v1/instances/phone-a/automation/jobs/{'a' * 32}/cancel",
            token=fx.control_a,
        )
        require(status == 200 and json.loads(raw)["status"] == "cancelled", "empty-body job cancel failed")

        status, _, raw = fx.request(
            "POST",
            "/v1/instances/phone-a/input/pinch",
            token=fx.control_a,
            json_body={"cx": 500, "cy": 1000, "startRadius": 200, "endRadius": 80, "durationMs": 250},
        )
        require(status == 200 and json.loads(raw)["ok"] is True, "REST pinch failed")
        status, _, _ = fx.request(
            "POST",
            "/v1/instances/phone-a/input/key",
            token=fx.reader_a,
            json_body={"keyCode": 158},
        )
        require(status == 403, "read-only REST input must be 403")

        status, _, raw = fx.request("GET", "/v1/fleet/status", token=fx.reader_a)
        fleet_res = json.loads(raw.decode("utf-8"))
        require(status == 200 and fleet_res["schema"] == FLEET_SCHEMA, "fleet status failed")
        require([r["instance"] for r in fleet_res["results"]] == ["phone-a"], "fleet status leaked unauthorized phone-b")
        require(b"must-not-leak" not in raw, "fleet status leaked private secret key")

        status, _, _ = fx.request(
            "GET", "/v1/fleet/status?instances=phone-a,phone-b", token=fx.reader_a
        )
        require(status == 404, "fleet status must fail closed on unauthorized explicit instance")

        status, _, _ = fx.request(
            "POST",
            "/v1/fleet/run",
            token=fx.control_a,
            json_body={"action": "install", "instances": ["phone-a"]},
        )
        require(status == 400, "remote fleet must reject path-bearing install action")

        status, _, raw = fx.request(
            "POST",
            "/v1/fleet/run",
            token=fx.control_a,
            json_body={"action": "status", "allInstances": True},
        )
        fleet_run_res = json.loads(raw.decode("utf-8"))
        require(status == 200 and [r["instance"] for r in fleet_run_res["results"]] == ["phone-a"], "fleet run allInstances leaked phone-b")
        status, _, raw = fx.request(
            "POST", "/v1/fleet/run", token=fx.control_a,
            json_body={"action": "run", "instances": ["phone-a"],
                       "name": "fleet-safe.js", "script": "return {ok:true};",
                       "timeoutMs": 45000},
        )
        result = json.loads(raw)
        require(status == 200 and result["ok"] is True, "restricted fleet job failed")
        require(("automation_job_start", ("fleet-safe.js", 17, 45000)) in
                fx.daemons["phone-a"].calls, "fleet did not use restricted async jobs")
        status, _, raw = fx.request(
            "POST", "/v1/fleet/run", token=fx.control_a,
            json_body={"action": "snapshot", "instances": ["phone-a"],
                       "operation": "restore", "snapshotName": "checkpoint"},
        )
        require(status == 400, "fleet must preserve per-instance destructive restore policy")

        mcp_body = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list",
            "params": {
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": PROTOCOL_VERSION,
                    "io.modelcontextprotocol/clientCapabilities": {},
                    "io.modelcontextprotocol/clientInfo": {"name": "test", "version": "1.0"},
                }
            },
        }
        status, _, raw = fx.request(
            "POST",
            "/mcp",
            token=fx.admin_all,
            json_body=mcp_body,
            extra_headers={
                "Accept": "application/json, text/event-stream",
                "MCP-Protocol-Version": PROTOCOL_VERSION,
                "Mcp-Method": "tools/list",
            },
        )
        parsed_mcp = json.loads(raw.decode("utf-8"))
        require(status == 200 and parsed_mcp["result"]["_meta"]["scopes"] == ["admin"], "tools/list _meta.scopes missing")
    finally:
        fx.close()


def test_spa_research_logcat_capture_and_parity() -> None:
    fx = WebConsoleFixture(enable_web_ui=True)
    try:
        # 1. Automated SPA parity check: EVERY api.callTool(...) in web/app.js MUST exist in remote catalog!
        js_src = (WEB_DIR / "app.js").read_text(encoding="utf-8")
        spa_tools = sorted(set(re.findall(r'callTool\(\s*"([^"]+)"', js_src)))
        require(len(spa_tools) >= 35, f"unexpectedly small SPA tool inventory: {len(spa_tools)}")
        _, full_token = fx.app.access.create(
            "full-ops",
            scopes=["read", "control", "inspect", "admin", "root"],
            all_instances=True,
        )
        full_grant = fx.app.access.authenticate(f"Bearer {full_token}")
        assert full_grant is not None
        remote_names = {entry["name"] for entry in fx.app.remote_tools(full_grant)}
        missing = sorted(set(spa_tools) - remote_names)
        require(not missing, f"SPA calls missing from remote_service catalog: {missing}")

        def mcp_call(tok: str, name: str, args: dict[str, Any]) -> tuple[int, dict[str, Any]]:
            body = {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": name,
                    "arguments": args,
                    "_meta": {
                        "io.modelcontextprotocol/protocolVersion": PROTOCOL_VERSION,
                        "io.modelcontextprotocol/clientCapabilities": {},
                        "io.modelcontextprotocol/clientInfo": {"name": "spa", "version": "1.0"},
                    },
                },
            }
            hdrs = {
                "Accept": "application/json, text/event-stream",
                "MCP-Protocol-Version": PROTOCOL_VERSION,
                "Mcp-Method": "tools/call",
                "Mcp-Name": name,
            }
            if "instance" in args:
                hdrs["Mcp-Param-Instance"] = str(args["instance"])
            st, _, raw = fx.request("POST", "/mcp", token=tok, json_body=body, extra_headers=hdrs)
            return st, json.loads(raw.decode("utf-8"))

        # 2. REST GET /v1/instances/<id>/logcat (read scope, bounded lines, redaction, ACL)
        status, _, raw = fx.request(
            "GET",
            "/v1/instances/phone-a/logcat?package=com.example.demo&tag=DemoTag&level=D&lines=50",
            token=fx.reader_a,
        )
        lc = json.loads(raw.decode("utf-8"))
        require(status == 200 and lc.get("ok") is True, f"REST logcat failed: {status} {lc}")
        require(isinstance(lc.get("lines"), list) and len(lc["lines"]) == 2, f"logcat lines missing: {lc}")
        require(b"leak-value-must-redact" not in raw, "REST logcat leaked Bearer credential")

        status, _, _ = fx.request("GET", "/v1/instances/phone-b/logcat", token=fx.reader_a)
        require(status == 404, "REST logcat leaked unauthorized phone-b")
        status, _, _ = fx.request("GET", "/v1/instances/phone-a/logcat?lines=9999", token=fx.reader_a)
        require(status == 400, "REST logcat accepted >2000 lines")
        status, _, _ = fx.request("GET", "/v1/instances/phone-a/logcat?bad=1", token=fx.reader_a)
        require(status == 400, "REST logcat accepted unknown query param")

        # 3. MCP research tools via real mcp_server.call_tool + remote_service enrichment/sanitization:
        #    app_list / logcat (read), app_stop / app_clear (control), inspect/capture (inspect-only).
        def fake_mcp_research_ctor(mgr: Any, **kwargs: Any) -> FakeResearchController:
            name = mgr.context.instance_name
            ctrl = fx.research.get(name)
            if ctrl is None:
                ctrl = FakeResearchController(name)
                fx.research[name] = ctrl
            return ctrl

        with mock.patch("xenoid.mcp_server.ResearchController", side_effect=fake_mcp_research_ctor):
            st, body = mcp_call(fx.reader_a, "xenoid_app_list", {"instance": "phone-a", "filter": "third-party"})
            res_apps = body["result"]["structuredContent"]
            require(st == 200 and res_apps["packages"][0]["package"] == "com.example.demo", f"xenoid_app_list failed: {body}")

            st, body = mcp_call(fx.reader_a, "xenoid_logcat", {"instance": "phone-a", "level": "I", "lines": 100})
            res_lc = body["result"]["structuredContent"]
            require(st == 200 and isinstance(res_lc.get("lines"), list) and len(res_lc["lines"]) == 2, f"xenoid_logcat failed: {body}")
            require("leak-value-must-redact" not in json.dumps(res_lc), "xenoid_logcat leaked Bearer credential")

            st, _ = mcp_call(fx.reader_a, "xenoid_app_stop", {"instance": "phone-a", "package": "com.example.demo"})
            require(st == 403, "read token must not execute xenoid_app_stop")
            st, body = mcp_call(fx.control_a, "xenoid_app_stop", {"instance": "phone-a", "package": "com.example.demo"})
            require(st == 200 and body["result"]["structuredContent"]["stopped"] is True, "xenoid_app_stop failed")
            st, body = mcp_call(fx.control_a, "xenoid_app_clear", {"instance": "phone-a", "package": "com.example.demo"})
            require(st == 200 and body["result"]["structuredContent"]["cleared"] is True, "xenoid_app_clear failed")

            # 4. Inspect-only tools & capture download: admin/control/read MUST get 403!
            for non_inspect_tok in (fx.reader_a, fx.control_a, fx.admin_all):
                st, _ = mcp_call(non_inspect_tok, "xenoid_capture_start", {"instance": "phone-a", "filter": "tcp port 443"})
                require(st == 403, f"non-inspect token executed xenoid_capture_start (status={st})")
                st, _ = mcp_call(non_inspect_tok, "xenoid_inspect_cleanup", {"instance": "phone-a"})
                require(st == 403, f"non-inspect token executed xenoid_inspect_cleanup (status={st})")
                st, _, _ = fx.request("GET", "/v1/instances/phone-a/capture/download", token=non_inspect_tok)
                require(st == 403, f"non-inspect token downloaded capture (status={st})")

            # Remote capture_start MUST reject host interface parameter (excluded from remote schema)
            st, body = mcp_call(
                fx.inspect_all,
                "xenoid_capture_start",
                {"instance": "phone-a", "interface": "eth0"},
            )
            require(st == 400 and body["error"]["message"] == "invalid_tool_arguments", f"remote capture_start allowed interface arg: {body}")

            # Inspect token full capture flow: status -> start -> status(active) -> stop -> download -> cleanup
            st, body = mcp_call(fx.inspect_all, "xenoid_inspect_status", {"instance": "phone-a"})
            require(st == 200 and body["result"]["structuredContent"]["inspectionClean"] is True, f"xenoid_inspect_status failed: {body}")

            st, body = mcp_call(fx.inspect_all, "xenoid_capture_start", {"instance": "phone-a", "filter": "tcp port 443"})
            require(st == 200 and body["result"]["structuredContent"]["state"] == "running", f"xenoid_capture_start failed: {body}")

            st, body = mcp_call(fx.inspect_all, "xenoid_capture_status", {"instance": "phone-a"})
            cap_st = body["result"]["structuredContent"]
            require(st == 200 and cap_st["active"] is True and "enginePath" not in cap_st, f"xenoid_capture_status invalid/leaked: {cap_st}")

            st, body = mcp_call(fx.inspect_all, "xenoid_capture_stop", {"instance": "phone-a"})
            cap_stop = body["result"]["structuredContent"]
            require(st == 200 and cap_stop["state"] == "stopped" and "enginePath" not in cap_stop, f"xenoid_capture_stop invalid/leaked: {cap_stop}")

            st, hdrs, pcap_raw = fx.request("GET", "/v1/instances/phone-a/capture/download", token=fx.inspect_all)
            require(
                st == 200
                and hdrs.get("content-type") == "application/vnd.tcpdump.pcap"
                and pcap_raw == FakeResearchController.PCAP_BYTES,
                f"capture download failed: status={st} len={len(pcap_raw)}",
            )
            uploads_dir = fx.managers["phone-a"].context.state_root / "uploads"
            require(
                not uploads_dir.exists() or list(uploads_dir.iterdir()) == [],
                "capture download left temp PCAP file behind",
            )

            # Corrupt PCAP payload rejected with 502 and cleaned up
            fx.research["phone-a"].corrupt_pcap = True
            try:
                st, _, _ = fx.request("GET", "/v1/instances/phone-a/capture/download", token=fx.inspect_all)
                require(st == 502, f"corrupt PCAP expected 502, got {st}")
                require(
                    not uploads_dir.exists() or list(uploads_dir.iterdir()) == [],
                    "corrupt PCAP left temp file behind",
                )
            finally:
                fx.research["phone-a"].corrupt_pcap = False

            # Missing capture returns 404
            fx.research["phone-a"].missing_pcap = True
            try:
                st, _, _ = fx.request("GET", "/v1/instances/phone-a/capture/download", token=fx.inspect_all)
                require(st == 404, f"missing PCAP expected 404, got {st}")
            finally:
                fx.research["phone-a"].missing_pcap = False

            st, body = mcp_call(fx.inspect_all, "xenoid_inspect_cleanup", {"instance": "phone-a"})
            require(st == 200 and body["result"]["structuredContent"]["ok"] is True, f"xenoid_inspect_cleanup failed: {body}")
    finally:
        fx.close()


def test_serve_console_entrypoint() -> None:
    """Validate production serve_console loopback guard, ephemeral token, Web UI CSP, and open_browser."""
    with tempfile.TemporaryDirectory(prefix="xenoid-serve-console-") as td:
        base = Path(td).resolve()
        project = base / "project"
        project.mkdir()
        (project / "scripts").mkdir()
        (project / "src" / "xenoid").mkdir(parents=True)
        home = base / "home"
        home.mkdir()
        initialize_instance("phone-a", project_root=project, state_home=home)

        # 1. Non-loopback bind MUST fail closed
        try:
            serve_console(project, bind="0.0.0.0", port=8765, state_home=home)
            raise AssertionError("serve_console accepted non-loopback bind")
        except ServiceError as exc:
            require(exc.code == "host_invalid", f"expected host_invalid, got {exc.code}")

        # 2. Invalid port MUST fail closed
        try:
            serve_console(project, bind="127.0.0.1", port=70000, state_home=home)
            raise AssertionError("serve_console accepted invalid port")
        except ServiceError as exc:
            require(exc.code == "listen_port_invalid", f"expected listen_port_invalid, got {exc.code}")

        # 3. Real loopback serve_console on ephemeral port=0 with open_browser=True
        captured_server: list[Any] = []
        opened_urls: list[str] = []
        ready_payload: dict[str, Any] = {}
        ready_event = threading.Event()
        exit_codes: list[int] = []

        real_create = create_server

        def capture_create(*args: Any, **kwargs: Any) -> Any:
            srv = real_create(*args, **kwargs)
            captured_server.append(srv)
            return srv

        def on_ready(info: dict[str, Any]) -> None:
            ready_payload.update(info)
            ready_event.set()

        def run_console() -> None:
            with mock.patch("xenoid.remote_service.create_server", side_effect=capture_create):
                rc = serve_console(
                    project,
                    bind="127.0.0.1",
                    port=0,
                    open_browser=True,
                    state_home=home,
                    on_ready=on_ready,
                    browser_opener=lambda url: opened_urls.append(url),
                )
            exit_codes.append(rc)

        worker = threading.Thread(target=run_console, daemon=True)
        worker.start()
        try:
            require(ready_event.wait(timeout=5.0), "serve_console did not become ready")
            require(len(captured_server) == 1, "serve_console must use a single XenoidHTTPServer")
            srv = captured_server[0]
            host, bound_port = srv.server_address[:2]
            expected_url = f"http://{host}:{bound_port}/"
            require(ready_payload.get("ok") is True, f"bad ready payload: {ready_payload}")
            require(ready_payload.get("url") == expected_url, f"unexpected console url: {ready_payload}")
            require(ready_payload.get("webConsole") == expected_url, "webConsole url mismatch")
            require(ready_payload.get("transportSecurity") == "loopback", "transportSecurity mismatch")
            secret = str(ready_payload.get("token") or "")
            require(secret.startswith("xnd_"), "ephemeral token missing")
            require(secret not in expected_url and "?" not in expected_url, "token leaked into console URL")
            require(not (project / ".xenoid" / "service" / "access.json").exists(), "ephemeral console token persisted to disk")

            # Wait briefly for browser_opener callback right after on_ready
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline and not opened_urls:
                time.sleep(0.01)
            require(opened_urls == [expected_url], f"browser_opener mismatch: {opened_urls}")

            # Verify live GET / serves Web Console with strict CSP
            conn = http.client.HTTPConnection(host, bound_port, timeout=5.0)
            try:
                conn.request("GET", "/", headers={"Host": f"{host}:{bound_port}"})
                resp = conn.getresponse()
                body = resp.read()
                hdrs = {k.lower(): v for k, v in resp.getheaders()}
                require(resp.status == 200 and hdrs.get("content-security-policy") == WEB_UI_CSP and len(body) > 100, "serve_console static CSP failed")
            finally:
                conn.close()

            # Verify live GET /v1/instances accepts minted Bearer token + loopback Origin, rejects evil Origin
            conn = http.client.HTTPConnection(host, bound_port, timeout=5.0)
            try:
                conn.request(
                    "GET",
                    "/v1/instances",
                    headers={
                        "Host": f"{host}:{bound_port}",
                        "Origin": f"http://{host}:{bound_port}",
                        "Authorization": f"Bearer {secret}",
                    },
                )
                resp = conn.getresponse()
                parsed = json.loads(resp.read().decode("utf-8"))
                require(resp.status == 200 and [i["instanceName"] for i in parsed["instances"]] == ["phone-a"], f"serve_console auth failed: {resp.status} {parsed}")
            finally:
                conn.close()

            conn = http.client.HTTPConnection(host, bound_port, timeout=5.0)
            try:
                conn.request(
                    "GET",
                    "/v1/instances",
                    headers={
                        "Host": f"{host}:{bound_port}",
                        "Origin": "https://evil.example",
                        "Authorization": f"Bearer {secret}",
                    },
                )
                resp = conn.getresponse()
                resp.read()
                require(resp.status == 403, f"serve_console accepted evil Origin: {resp.status}")
            finally:
                conn.close()
        finally:
            if captured_server:
                captured_server[0].shutdown()
            worker.join(timeout=5.0)
        require(exit_codes == [0], f"serve_console expected exit 0, got {exit_codes}")


def test_websocket_passive_keepalive_ping_pong() -> None:
    from xenoid.remote_service import _WSClose, _ws_read_message

    # 1. Passive viewer receives server Ping at idle_timeout/2, replies Pong, stays alive for later message
    server_sock, client_sock = socket.socketpair()
    try:
        server_sock.settimeout(0.05)
        client_sock.settimeout(2.0)
        stop = threading.Event()
        sent_frames: list[tuple[int, bytes]] = []

        def send_frame(opcode: int, payload: bytes = b"") -> None:
            sent_frames.append((opcode, payload))
            # Encode minimal unmasked server frame
            server_sock.sendall(bytes([0x80 | opcode, len(payload)]) + payload)

        def passive_client() -> None:
            # Wait for server keepalive Ping (0x9)
            hdr = client_sock.recv(2)
            assert len(hdr) == 2 and (hdr[0] & 0x0F) == 0x9, f"expected server Ping, got {hdr!r}"
            plen = hdr[1] & 0x7F
            body = client_sock.recv(plen) if plen else b""
            # Reply masked Pong (0xA)
            client_sock.sendall(ws_pack_client_frame(0xA, body))
            # Remain idle past another half-interval, then send a real control message
            time.sleep(0.08)
            client_sock.sendall(ws_pack_client_frame(0x1, b'{"type":"requestIdr"}'))

        t = threading.Thread(target=passive_client, daemon=True)
        t.start()
        msg = _ws_read_message(
            server_sock, bytearray(), send_frame, stop, idle_timeout=0.3
        )
        t.join(timeout=2.0)
        require(any(op == 0x9 for op, _ in sent_frames), f"server did not emit Ping keepalive: {sent_frames}")
        require(msg == (0x1, b'{"type":"requestIdr"}'), f"passive viewer message lost: {msg}")
    finally:
        server_sock.close()
        client_sock.close()

    # 2. Truly unresponsive client still closes with _WSClose(1001, "idle_timeout")
    server_sock, client_sock = socket.socketpair()
    try:
        server_sock.settimeout(0.05)
        stop = threading.Event()
        sent_frames = []
        try:
            _ws_read_message(
                server_sock,
                bytearray(),
                lambda op, pl=b"": sent_frames.append((op, pl)),
                stop,
                idle_timeout=0.2,
            )
            raise AssertionError("dead client did not time out")
        except _WSClose as exc:
            require(exc.code == 1001 and exc.reason == "idle_timeout", f"unexpected close: {exc.code} {exc.reason}")
            require(any(op == 0x9 for op, _ in sent_frames), "dead client timed out without probing Ping")
    finally:
        server_sock.close()
        client_sock.close()


def test_full_wall_streams_never_starve_http() -> None:
    """32 concurrent WebSocket streams (max shipped wall density) must not starve HTTP."""
    from xenoid.remote_service import (
        DEFAULT_CONSOLE_MAX_CONCURRENCY,
        DEFAULT_MAX_STREAMS,
    )

    require(
        DEFAULT_MAX_STREAMS >= 32,
        f"DEFAULT_MAX_STREAMS must cover 32-tile wall, got {DEFAULT_MAX_STREAMS}",
    )
    require(
        DEFAULT_CONSOLE_MAX_CONCURRENCY >= 16,
        f"DEFAULT_CONSOLE_MAX_CONCURRENCY too low: {DEFAULT_CONSOLE_MAX_CONCURRENCY}",
    )

    # Deliberately tight HTTP concurrency (4) paired with full 32-tile stream budget.
    fx = WebConsoleFixture(max_concurrency=4, max_streams=32)
    try:
        sockets: list[socket.socket] = []
        try:
            # Open 32 simultaneous live WebSockets (matching 32-tile Fleet Matrix Wall)
            # in batches of 4 concurrent handshakes (same policy as app.js).
            for idx in range(32):
                instance = "phone-a" if idx % 2 == 0 else "phone-b"
                sock, status, hdrs, _ = raw_ws_handshake(
                    fx.host,
                    fx.port,
                    f"/v1/instances/{instance}/stream?maxSize=480&fps=10&audio=0",
                    protocols=f"{WS_PROTOCOL_VERSION}, xenoid.token.{fx.admin_all}",
                )
                require(status == 101, f"stream {idx + 1}/32 failed upgrade: {status}")
                require(
                    hdrs.get("sec-websocket-protocol") == WS_PROTOCOL_VERSION,
                    f"stream {idx + 1} missing xenoid.v1 protocol",
                )
                for _ in range(3):
                    fin, op, masked, payload = ws_read_server_frame(sock)
                    require(
                        fin and op == 0x2 and not masked and payload[:4] == XNDS_MAGIC,
                        f"stream {idx + 1} missing XNDS frame",
                    )
                sockets.append(sock)

            require(
                fx.server._active_streams == 32,
                f"expected 32 active streams, got {fx.server._active_streams}",
            )
            require(
                not fx.server._active_connections,
                f"promoted streams held HTTP slots: {fx.server._active_connections}",
            )

            # 33rd concurrent stream must be cleanly bounded with 503 stream_capacity_exceeded
            # without dropping any of the 32 healthy streams.
            sock33, status33, hdrs33, body33 = raw_ws_handshake(
                fx.host,
                fx.port,
                "/v1/instances/phone-a/stream?maxSize=480&fps=10&audio=0",
                protocols=f"{WS_PROTOCOL_VERSION}, xenoid.token.{fx.admin_all}",
            )
            try:
                content_len = int(hdrs33.get("content-length", "0"))
                while len(body33) < content_len:
                    chunk = sock33.recv(content_len - len(body33))
                    if not chunk:
                        break
                    body33 += chunk
            finally:
                sock33.close()
            require(status33 == 503, f"33rd stream expected 503, got {status33}")
            require(hdrs33.get("retry-after") == "1", f"503 missing Retry-After: {hdrs33}")
            require(
                b"stream_capacity_exceeded" in body33,
                f"33rd stream error body mismatch: {body33!r}",
            )

            # While ALL 32 streams remain open, authenticated REST + MCP + SPA calls
            # must all succeed without starvation (including 4 concurrent REST calls).
            status, _, body = fx.request("GET", "/v1/instances", token=fx.admin_all)
            require(status == 200 and len(json.loads(body)["instances"]) == 2, f"GET /v1/instances starved: {status}")

            status, _, body = fx.request(
                "GET",
                "/v1/instances/phone-a/screenshot?maxSize=480&format=png",
                token=fx.admin_all,
            )
            require(status == 200 and body == PNG_BYTES, f"screenshot starved during 32 streams: {status}")

            status, _, body = fx.request(
                "POST",
                "/mcp",
                token=fx.admin_all,
                json_body={
                    "jsonrpc": "2.0",
                    "id": 99,
                    "method": "tools/list",
                    "params": {
                        "_meta": {
                            "io.modelcontextprotocol/protocolVersion": PROTOCOL_VERSION,
                            "io.modelcontextprotocol/clientCapabilities": {},
                            "io.modelcontextprotocol/clientInfo": {"name": "test", "version": "1.0"},
                        }
                    },
                },
                extra_headers={
                    "Accept": "application/json, text/event-stream",
                    "MCP-Protocol-Version": PROTOCOL_VERSION,
                    "Mcp-Method": "tools/list",
                },
            )
            require(status == 200 and "tools" in json.loads(body).get("result", {}), f"MCP starved: {status}")

            status, _, _ = fx.request("GET", "/")
            require(status == 200, f"SPA static GET / starved: {status}")

            # Parallel burst filling all 4 HTTP slots concurrently while 32 WS streams stay open.
            results: list[tuple[int, bytes]] = []
            lock = threading.Lock()

            def fetch_shot() -> None:
                st, _, data = fx.request(
                    "GET",
                    "/v1/instances/phone-b/screenshot?maxSize=480&format=png",
                    token=fx.admin_all,
                )
                with lock:
                    results.append((st, data))

            workers = [threading.Thread(target=fetch_shot) for _ in range(4)]
            for w in workers:
                w.start()
            for w in workers:
                w.join(timeout=5.0)
            require(
                len(results) == 4 and all(st == 200 and data == PNG_BYTES for st, data in results),
                f"concurrent HTTP requests starved while 32 streams open: {[st for st, _ in results]}",
            )

            # Verify streams #1 and #32 are still live and forwarding control frames.
            sockets[0].sendall(ws_pack_client_frame(0x1, b'{"type":"requestIdr"}'))
            sockets[31].sendall(ws_pack_client_frame(0x1, b'{"type":"requestIdr"}'))
            peer_first = fx.daemons["phone-a"].stream_peers[0]
            peer_last = fx.daemons["phone-b"].stream_peers[-1]
            peer_first.settimeout(2.0)
            peer_last.settimeout(2.0)
            require(peer_first.recv(1) == b"I", "first stream died during HTTP traffic")
            require(peer_last.recv(1) == b"I", "32nd stream died during HTTP traffic")
        finally:
            for sock in sockets:
                try:
                    sock.sendall(ws_pack_client_frame(0x8, struct.pack("!H", 1000)))
                except OSError:
                    pass
                sock.close()

        # Verify all 32 stream slots are cleanly reclaimed and no HTTP slots leaked.
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and fx.server._active_streams > 0:
            time.sleep(0.02)
        require(
            fx.server._active_streams == 0,
            f"stream slot leak after closing 32 streams: {fx.server._active_streams}",
        )
        require(
            not fx.server._active_connections,
            f"HTTP slot leak after closing 32 streams: {fx.server._active_connections}",
        )
        # Re-open a fresh stream after full teardown to prove semaphore integrity.
        sock_after, status_after, _, _ = raw_ws_handshake(
            fx.host,
            fx.port,
            "/v1/instances/phone-a/stream?maxSize=480&fps=10&audio=0",
            protocols=f"{WS_PROTOCOL_VERSION}, xenoid.token.{fx.admin_all}",
        )
        try:
            require(status_after == 101, f"stream slot not reclaimed after close: {status_after}")
        finally:
            sock_after.close()
    finally:
        fx.close()


def test_32_tile_jpeg_fallback_pacer_preserves_http_headroom() -> None:
    """32-tile no-WebCodecs JPEG fallback must pace via one wall queue and keep REST/MCP responsive."""
    from xenoid.remote_service import DEFAULT_CONSOLE_REQUESTS_PER_MINUTE

    node_bin = shutil.which("node")
    require(node_bin is not None, "node is required to exercise production WallFallbackScheduler")
    fx = WebConsoleFixture(
        max_concurrency=16,
        max_streams=32,
        requests_per_minute=DEFAULT_CONSOLE_REQUESTS_PER_MINUTE,
    )
    try:
        js_path = WEB_DIR / "app.js"
        cfg = json.dumps(
            {
                "baseUrl": f"http://{fx.host}:{fx.port}",
                "token": fx.admin_all,
                "consoleRpm": DEFAULT_CONSOLE_REQUESTS_PER_MINUTE,
            }
        )
        node_script = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

const code = fs.readFileSync(process.argv[1], "utf8");
const cfg = JSON.parse(process.argv[2]);
vm.runInThisContext(code, { filename: "app.js" });
const X = globalThis.XenoidConsole;
assert.strictEqual(typeof X.WallFallbackScheduler, "function");

// 1. Rate-budget math: worst-case 32-tile wall must stay strictly below console RPM with >= 60% headroom.
const maxWallRpm = 60000 / X.WALL_FALLBACK_MIN_DISPATCH_MS;
assert.ok(maxWallRpm <= 200, `wall fallback RPM too high: ${maxWallRpm}`);
assert.ok(
  maxWallRpm <= cfg.consoleRpm * 0.4,
  `wall fallback (${maxWallRpm}/min) leaves <60% headroom on console RPM (${cfg.consoleRpm}/min)`
);

async function run() {
  // 2. Live 32-tile no-WebCodecs run against real XenoidHTTPServer while REST + MCP execute concurrently.
  const scheduler = new X.WallFallbackScheduler({ isHiddenFn: () => false });
  const dispatchedOrder = [];
  const dispatchTimes = [];
  let currentInFlight = 0;
  let peakInFlight = 0;
  let rateLimitedCount = 0;
  let previewOk = 0;

  for (let i = 0; i < 32; i += 1) {
    const instance = i % 2 === 0 ? "phone-a" : "phone-b";
    scheduler.register("wall:tile-" + i, async () => {
      currentInFlight += 1;
      if (currentInFlight > peakInFlight) peakInFlight = currentInFlight;
      dispatchedOrder.push(i);
      dispatchTimes.push(Date.now());
      try {
        const resp = await fetch(
          cfg.baseUrl + "/v1/instances/" + instance + "/screenshot?maxSize=480&format=jpeg&quality=75",
          { headers: { Authorization: "Bearer " + cfg.token } }
        );
        if (resp.status === 429) {
          rateLimitedCount += 1;
          const err = new Error("http_429");
          err.status = 429;
          err.retryAfterSeconds = Number.parseFloat(resp.headers.get("Retry-After") || "1") || 1;
          throw err;
        }
        assert.strictEqual(resp.status, 200, "unexpected preview status: " + resp.status);
        const bytes = new Uint8Array(await resp.arrayBuffer());
        assert.ok(bytes.length > 0, "empty jpeg preview");
        previewOk += 1;
      } finally {
        currentInFlight -= 1;
      }
    });
  }

  // Concurrently issue interactive REST + MCP calls while the 32-tile wall is running for ~1.6s.
  let interactiveOk = 0;
  const deadline = Date.now() + 1600;
  while (Date.now() < deadline) {
    const r1 = await fetch(cfg.baseUrl + "/v1/instances", {
      headers: { Authorization: "Bearer " + cfg.token },
    });
    assert.strictEqual(r1.status, 200, "REST /v1/instances returned " + r1.status);
    const body1 = await r1.json();
    assert.strictEqual(body1.instances.length, 2);

    const r2 = await fetch(cfg.baseUrl + "/mcp", {
      method: "POST",
      headers: {
        Authorization: "Bearer " + cfg.token,
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        "MCP-Protocol-Version": X.MCP_PROTOCOL_VERSION,
        "Mcp-Method": "tools/list",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: interactiveOk + 1,
        method: "tools/list",
        params: {
          _meta: {
            "io.modelcontextprotocol/protocolVersion": X.MCP_PROTOCOL_VERSION,
            "io.modelcontextprotocol/clientCapabilities": {},
            "io.modelcontextprotocol/clientInfo": { name: "test", version: "1.0" },
          },
        },
      }),
    });
    assert.strictEqual(r2.status, 200, "MCP tools/list returned " + r2.status);
    const body2 = await r2.json();
    assert.ok(Array.isArray(body2.result.tools) && body2.result.tools.length > 0);
    interactiveOk += 2;
    await new Promise((r) => setTimeout(r, 200));
  }
  scheduler.clear();

  assert.strictEqual(rateLimitedCount, 0, "32-tile wall triggered HTTP 429");
  assert.ok(peakInFlight <= X.WALL_FALLBACK_MAX_INFLIGHT, "peak in-flight exceeded cap: " + peakInFlight);
  assert.ok(previewOk >= 4 && previewOk <= 8, "unexpected preview count over 1.6s: " + previewOk);
  assert.ok(interactiveOk >= 10, "expected >= 10 interactive REST/MCP calls, got " + interactiveOk);
  // Strict round-robin tile progression (0, 1, 2, 3, ...) with zero burst
  for (let idx = 0; idx < dispatchedOrder.length; idx += 1) {
    assert.strictEqual(dispatchedOrder[idx], idx, "non-round-robin tile order: " + JSON.stringify(dispatchedOrder));
  }
  for (let idx = 1; idx < dispatchTimes.length; idx += 1) {
    const delta = dispatchTimes[idx] - dispatchTimes[idx - 1];
    assert.ok(delta >= X.WALL_FALLBACK_MIN_DISPATCH_MS - 30, `dispatch gap too small: ${delta}ms`);
  }

  // 3. Adaptive 429 backoff: scheduler pauses >= Retry-After and doubles dispatch interval.
  let fakeNow = 10000;
  const backoffSched = new X.WallFallbackScheduler({
    nowFn: () => fakeNow,
    isHiddenFn: () => false,
  });
  const initialDispatchMs = backoffSched._effectiveDispatchMs;
  backoffSched._onRateLimited(2);
  assert.ok(backoffSched._pausedUntil >= fakeNow + 2000, "429 Retry-After pause not respected");
  assert.strictEqual(backoffSched._effectiveDispatchMs, initialDispatchMs * 2, "429 did not widen dispatch interval");

  // 4. Hidden tab suppression: zero dispatches while document.hidden is true.
  let hiddenCalls = 0;
  const hiddenSched = new X.WallFallbackScheduler({
    minDispatchMs: 50,
    tileIntervalMs: 200,
    isHiddenFn: () => true,
  });
  hiddenSched.register("wall:hidden-0", async () => { hiddenCalls += 1; });
  await new Promise((r) => setTimeout(r, 150));
  hiddenSched.clear();
  assert.strictEqual(hiddenCalls, 0, "hidden tab dispatched preview requests");

  console.log(JSON.stringify({ ok: true, previewOk, interactiveOk, peakInFlight, maxWallRpm }));
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
"""
        proc = subprocess.run(
            [node_bin, "-e", node_script, str(js_path), cfg],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        require(
            proc.returncode == 0,
            f"32-tile JPEG fallback pacer test failed: rc={proc.returncode} stdout={proc.stdout} stderr={proc.stderr}",
        )
    finally:
        fx.close()


def test_remote_service_web_ui_defaults_and_budget_derived_pacing() -> None:
    """Verify xenoid-service serve --enable-web-ui defaults, MCP-only defaults, and low-RPM derived pacing."""
    from types import SimpleNamespace
    from unittest import mock
    import io
    import contextlib
    from xenoid.remote_service import (
        DEFAULT_CONSOLE_MAX_CONCURRENCY,
        DEFAULT_CONSOLE_REQUESTS_PER_MINUTE,
        DEFAULT_MAX_CONCURRENCY,
        DEFAULT_MAX_STREAMS,
        DEFAULT_REQUESTS_PER_MINUTE,
        _serve,
    )

    # 1. Verify _serve() default resolution for MCP-only vs --enable-web-ui vs explicit overrides.
    with tempfile.TemporaryDirectory(prefix="xenoid-serve-defaults-") as tmp:
        project = Path(tmp) / "project"
        project.mkdir()
        (project / "scripts").mkdir()
        (project / "src" / "xenoid").mkdir(parents=True)
        home = Path(tmp) / "home"
        home.mkdir()
        initialize_instance("phone-a", project_root=project, state_home=home)
        app = ServiceApplication(project, state_home=home)
        app.access.create("ops", scopes=["admin"], all_instances=True)

        parser = build_parser()
        for argv, expected_rpm, expected_conc, expected_ui in (
            (["serve", "--bind", "127.0.0.1", "--port", "8765"], DEFAULT_REQUESTS_PER_MINUTE, DEFAULT_MAX_CONCURRENCY, False),
            (["serve", "--enable-web-ui", "--bind", "127.0.0.1", "--port", "8765"], DEFAULT_CONSOLE_REQUESTS_PER_MINUTE, DEFAULT_CONSOLE_MAX_CONCURRENCY, True),
            (["serve", "--enable-web-ui", "--bind", "127.0.0.1", "--port", "8765", "--requests-per-minute", "120", "--max-concurrency", "6"], 120, 6, True),
        ):
            args = parser.parse_args(argv)
            captured: dict[str, Any] = {}

            def fake_create_server(_app: Any, **kwargs: Any) -> Any:
                captured.update(kwargs)
                return SimpleNamespace(
                    server_address=("127.0.0.1", 8765),
                    tls_context=None,
                    serve_forever=lambda **_kw: None,
                    server_close=lambda: None,
                )

            with mock.patch("xenoid.remote_service.ServiceApplication", return_value=app), \
                 mock.patch("xenoid.remote_service.create_server", side_effect=fake_create_server), \
                 contextlib.redirect_stderr(io.StringIO()):
                rc = _serve(args, project)
            require(rc == 0, f"_serve failed for {argv}")
            require(
                captured.get("requests_per_minute") == expected_rpm,
                f"{argv}: expected rpm={expected_rpm}, got {captured.get('requests_per_minute')}",
            )
            require(
                captured.get("max_concurrency") == expected_conc,
                f"{argv}: expected max_concurrency={expected_conc}, got {captured.get('max_concurrency')}",
            )
            require(
                bool(captured.get("enable_web_ui", False)) is expected_ui,
                f"{argv}: expected enable_web_ui={expected_ui}, got {captured.get('enable_web_ui')}",
            )
            require(
                captured.get("max_streams") == DEFAULT_MAX_STREAMS,
                f"{argv}: expected max_streams={DEFAULT_MAX_STREAMS}, got {captured.get('max_streams')}",
            )

    # 2. Exercise a live remote-service --enable-web-ui server with explicit tight 120/min budget:
    #    SPA reads limits.requestsPerMinute from GET /v1/instances and paces 32 tiles BEFORE any 429 occurs.
    node_bin = shutil.which("node")
    require(node_bin is not None, "node is required to verify budget-derived SPA pacing")
    fx = WebConsoleFixture(
        enable_web_ui=True,
        max_concurrency=8,
        max_streams=32,
        requests_per_minute=DEFAULT_REQUESTS_PER_MINUTE,  # tight 120 req/min!
    )
    try:
        js_path = WEB_DIR / "app.js"
        cfg = json.dumps(
            {
                "baseUrl": f"http://{fx.host}:{fx.port}",
                "token": fx.admin_all,
                "expectedRpm": DEFAULT_REQUESTS_PER_MINUTE,
            }
        )
        node_script = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

const code = fs.readFileSync(process.argv[1], "utf8");
const cfg = JSON.parse(process.argv[2]);
vm.runInThisContext(code, { filename: "app.js" });
const X = globalThis.XenoidConsole;

// Verify pure budget derivation math across 600 / 120 / 60 RPM
assert.strictEqual(X.computeWallDispatchMs(600), 300);
assert.ok(X.computeWallDispatchMs(120) >= 1400, "120 RPM must pace wall to <=42/min");
assert.ok(60000 / X.computeWallDispatchMs(120) <= 45, "120 RPM wall share exceeded 37.5%");
assert.ok(60000 / X.computeWallDispatchMs(60) <= 22, "60 RPM wall share exceeded 37%");
assert.ok(X.computeWorkbenchFallbackMs(120) >= 1100);
assert.ok(X.computeWorkbenchFallbackMs(60) >= 2000);

async function run() {
  // Fetch GET /v1/instances first (exact sign-in flow of app.js) and derive pacing from server limits!
  const initResp = await fetch(cfg.baseUrl + "/v1/instances", {
    headers: { Authorization: "Bearer " + cfg.token },
  });
  assert.strictEqual(initResp.status, 200);
  const initData = await initResp.json();
  assert.strictEqual(initData.limits.requestsPerMinute, cfg.expectedRpm);
  assert.strictEqual(initData.limits.maxStreams, 32);

  const scheduler = new X.WallFallbackScheduler({ isHiddenFn: () => false });
  scheduler.configureBudget(initData.limits.requestsPerMinute);
  assert.strictEqual(scheduler.baseDispatchMs, X.computeWallDispatchMs(cfg.expectedRpm));

  const dispatchTimes = [];
  let got429 = 0;
  let previewOk = 0;

  for (let i = 0; i < 32; i += 1) {
    const instance = i % 2 === 0 ? "phone-a" : "phone-b";
    scheduler.register("wall:tile-" + i, async () => {
      dispatchTimes.push(Date.now());
      const resp = await fetch(
        cfg.baseUrl + "/v1/instances/" + instance + "/screenshot?maxSize=480&format=jpeg&quality=75",
        { headers: { Authorization: "Bearer " + cfg.token } }
      );
      if (resp.status === 429) {
        got429 += 1;
        const err = new Error("http_429");
        err.status = 429;
        throw err;
      }
      assert.strictEqual(resp.status, 200);
      await resp.arrayBuffer();
      previewOk += 1;
    });
  }

  // Run 3.2s (~2-3 paced previews at 1429ms spacing) alongside steady interactive REST + MCP calls
  let interactiveOk = 0;
  const end = Date.now() + 3200;
  while (Date.now() < end) {
    const r1 = await fetch(cfg.baseUrl + "/v1/instances", {
      headers: { Authorization: "Bearer " + cfg.token },
    });
    assert.strictEqual(r1.status, 200, "interactive REST hit " + r1.status);
    const r2 = await fetch(cfg.baseUrl + "/mcp", {
      method: "POST",
      headers: {
        Authorization: "Bearer " + cfg.token,
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        "MCP-Protocol-Version": X.MCP_PROTOCOL_VERSION,
        "Mcp-Method": "tools/list",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: interactiveOk + 1,
        method: "tools/list",
        params: {
          _meta: {
            "io.modelcontextprotocol/protocolVersion": X.MCP_PROTOCOL_VERSION,
            "io.modelcontextprotocol/clientCapabilities": {},
            "io.modelcontextprotocol/clientInfo": { name: "test", version: "1.0" },
          },
        },
      }),
    });
    assert.strictEqual(r2.status, 200, "interactive MCP hit " + r2.status);
    interactiveOk += 2;
    await new Promise((r) => setTimeout(r, 400));
  }
  scheduler.clear();

  assert.strictEqual(got429, 0, "derived budget should prevent 429s before backoff is ever needed");
  assert.ok(previewOk >= 2 && previewOk <= 4, "expected 2..4 paced previews in 3.2s at 120 RPM, got " + previewOk);
  assert.ok(interactiveOk >= 12, "expected >= 12 interactive calls, got " + interactiveOk);
  for (let i = 1; i < dispatchTimes.length; i += 1) {
    const gap = dispatchTimes[i] - dispatchTimes[i - 1];
    assert.ok(gap >= scheduler.baseDispatchMs - 40, `120 RPM preview gap too short: ${gap}ms`);
  }
  console.log(JSON.stringify({ ok: true, previewOk, interactiveOk, baseDispatchMs: scheduler.baseDispatchMs }));
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
"""
        proc = subprocess.run(
            [node_bin, "-e", node_script, str(js_path), cfg],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        require(
            proc.returncode == 0,
            f"remote-service budget-derived pacing test failed: rc={proc.returncode} stdout={proc.stdout} stderr={proc.stderr}",
        )
    finally:
        fx.close()


def test_real_spa_32_tile_signin_and_refresh_under_120rpm() -> None:
    """Exercise the real app.js SPA (sign-in, 32-tile wall, telemetry refresh, badges, selection) under 120/min."""
    from xenoid.remote_service import DEFAULT_REQUESTS_PER_MINUTE

    node_bin = shutil.which("node")
    require(node_bin is not None, "node is required to execute the real SPA")
    names = [f"phone-{i:02d}" for i in range(32)]
    fx = WebConsoleFixture(
        enable_web_ui=True,
        max_concurrency=8,
        max_streams=32,
        requests_per_minute=DEFAULT_REQUESTS_PER_MINUTE,  # strict 120/min override!
        instances=names,
    )
    try:
        # Expose a tiny dynamic telemetry phase flag via a mutable dict captured by FakeManager
        telemetry_phase = {"country": "SG", "proxyHealthy": True, "batteryPct": 88}

        original_resolver = fx.app._runtime_resolver

        def apply_phase_to_managers() -> None:
            payload = {
                "running": True,
                "batteryPct": telemetry_phase["batteryPct"],
                "foregroundPackage": "com.example.demo",
                "location": {"state": "matching", "country": telemetry_phase["country"]},
                "proxy": {
                    "state": "matching" if telemetry_phase["proxyHealthy"] else "drift",
                    "enabled": True,
                    "healthy": telemetry_phase["proxyHealthy"],
                },
            }
            for mgr in fx.managers.values():
                mgr.telemetry_override = dict(payload)

        def resolver_with_telemetry(name: str) -> MCPRuntime:
            rt = original_resolver(name)
            apply_phase_to_managers()
            return rt

        fx.app._runtime_resolver = resolver_with_telemetry
        # Pre-populate all 32 managers with initial telemetry phase
        for n in names:
            resolver_with_telemetry(n)

        # Add a tiny local control endpoint on a separate ephemeral loopback socket so Node can
        # trigger server-side telemetry mutation mid-session and observe real in-place DOM updates!
        ctrl_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        ctrl_sock.bind(("127.0.0.1", 0))
        ctrl_sock.listen(4)
        ctrl_port = ctrl_sock.getsockname()[1]
        ctrl_stop = threading.Event()

        def ctrl_loop() -> None:
            ctrl_sock.settimeout(0.2)
            while not ctrl_stop.is_set():
                try:
                    conn, _ = ctrl_sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                with conn:
                    req = conn.recv(4096).decode("ascii", "ignore")
                    if "POST /mutate" in req:
                        telemetry_phase["country"] = "JP"
                        telemetry_phase["proxyHealthy"] = False
                        telemetry_phase["batteryPct"] = 61
                        apply_phase_to_managers()
                    body = json.dumps(
                        {
                            "activeStreams": fx.server._active_streams,
                            "openCounts": {n: len(fx.daemons[n].stream_queries) for n in names if n in fx.daemons},
                            "phase": telemetry_phase,
                        }
                    ).encode("utf-8")
                    conn.sendall(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                        + str(len(body)).encode("ascii")
                        + b"\r\nConnection: close\r\n\r\n"
                        + body
                    )

        ctrl_thread = threading.Thread(target=ctrl_loop, daemon=True)
        ctrl_thread.start()
        try:
            js_path = WEB_DIR / "app.js"
            html_path = WEB_DIR / "index.html"
            cfg = json.dumps(
                {
                    "baseUrl": f"http://{fx.host}:{fx.port}",
                    "wsHost": f"{fx.host}:{fx.port}",
                    "ctrlUrl": f"http://127.0.0.1:{ctrl_port}",
                    "token": fx.admin_all,
                    "names": names,
                }
            )
            node_script = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

const html = fs.readFileSync(process.argv[1], "utf8");
const appCode = fs.readFileSync(process.argv[2], "utf8");
const cfg = JSON.parse(process.argv[3]);

// Minimal faithful DOM shim populated with every element id from index.html so real app.js runs verbatim.
class ClassList {
  constructor(el) { this._el = el; this._set = new Set(); }
  _syncFrom(str) {
    this._set = new Set(String(str || "").split(/\s+/).filter(Boolean));
  }
  add(...names) { names.forEach((n) => n && this._set.add(n)); }
  remove(...names) { names.forEach((n) => this._set.delete(n)); }
  toggle(name, force) {
    if (force === undefined) {
      if (this._set.has(name)) { this._set.delete(name); return false; }
      this._set.add(name); return true;
    }
    if (force) this._set.add(name); else this._set.delete(name);
    return Boolean(force);
  }
  contains(name) { return this._set.has(name); }
  toString() { return Array.from(this._set).join(" "); }
}

class FakeElement {
  constructor(tag, id) {
    this.tagName = String(tag || "div").toUpperCase();
    this.id = id || "";
    this.children = [];
    this.parentNode = null;
    this.attributes = {};
    this.dataset = {};
    this.style = {};
    this.hidden = false;
    this.disabled = false;
    this.checked = false;
    this.value = "";
    this.textContent = "";
    this.width = 0;
    this.height = 0;
    this.tabIndex = 0;
    this._listeners = new Map();
    this.classList = new ClassList(this);
  }
  get className() { return this.classList.toString(); }
  set className(v) { this.classList._syncFrom(v); }
  get firstChild() { return this.children[0] || null; }
  appendChild(child) {
    child.parentNode = this;
    this.children.push(child);
    return child;
  }
  removeChild(child) {
    const idx = this.children.indexOf(child);
    if (idx >= 0) this.children.splice(idx, 1);
    child.parentNode = null;
    return child;
  }
  setAttribute(k, v) {
    this.attributes[k] = String(v);
    if (k === "id") this.id = String(v);
    if (k === "class") this.className = String(v);
    if (k === "data-require-scope") this.dataset.requireScope = String(v);
  }
  getAttribute(k) { return Object.prototype.hasOwnProperty.call(this.attributes, k) ? this.attributes[k] : null; }
  addEventListener(type, fn) {
    if (!this._listeners.has(type)) this._listeners.set(type, []);
    this._listeners.get(type).push(fn);
  }
  dispatchEvent(ev) {
    const e = Object.assign({ target: this, preventDefault() {}, stopPropagation() {} }, ev || {});
    (this._listeners.get(e.type) || []).forEach((fn) => fn(e));
  }
  click() { this.dispatchEvent({ type: "click" }); }
  focus() {}
  getBoundingClientRect() { return { left: 0, top: 0, width: 300, height: 600 }; }
  getContext() {
    return {
      drawImage() {},
      clearRect() {},
      strokeRect() {},
      fillRect() {},
      fillText() {},
    };
  }
  querySelectorAll(sel) {
    const out = [];
    const walk = (node) => {
      for (const ch of node.children) {
        if (
          (sel.startsWith(".") && ch.classList.contains(sel.slice(1))) ||
          (sel === "[data-require-scope]" && ch.getAttribute("data-require-scope") !== null)
        ) {
          out.push(ch);
        }
        walk(ch);
      }
    };
    walk(this);
    return out;
  }
}

const byId = new Map();
const rootDocEl = new FakeElement("body", "");
// Register every id="..." present in index.html
const idRe = /<([a-zA-Z0-9-]+)\b[^>]*\bid="([^"]+)"[^>]*>/g;
let m;
while ((m = idRe.exec(html)) !== null) {
  const el = new FakeElement(m[1], m[2]);
  if (m[2] === "fleet-density-select") el.value = "32";
  if (m[2] === "wb-quality-select") el.value = "720";
  byId.set(m[2], el);
  rootDocEl.appendChild(el);
}

const docListeners = new Map();
const fakeDocument = {
  hidden: false,
  getElementById(id) {
    if (!byId.has(id)) {
      const el = new FakeElement("div", id);
      byId.set(id, el);
      rootDocEl.appendChild(el);
    }
    return byId.get(id);
  },
  createElement(tag) { return new FakeElement(tag, ""); },
  querySelectorAll(sel) { return rootDocEl.querySelectorAll(sel); },
  addEventListener(type, fn) {
    if (!docListeners.has(type)) docListeners.set(type, []);
    docListeners.get(type).push(fn);
  },
};

const sessionStore = new Map();
const httpLog = [];
const realFetch = globalThis.fetch.bind(globalThis);
async function trackedFetch(input, init) {
  const rawUrl = typeof input === "string" ? input : input.url;
  const fullUrl = rawUrl.startsWith("http") ? rawUrl : cfg.baseUrl + rawUrl;
  const method = (init && init.method) || "GET";
  const resp = await realFetch(fullUrl, init);
  httpLog.push({ method, path: rawUrl, status: resp.status });
  return resp;
}

const RealWS = globalThis.WebSocket;
const wsStats = {
  created: 0,
  opened: 0,
  closed: 0,
  inFlight: 0,
  peakInFlight: 0,
  active: new Set(),
  createdByInstance: new Map(),
  holdOpen: false,
  heldOpens: [],
};
function releaseHeldOpens() {
  wsStats.holdOpen = false;
  const queued = wsStats.heldOpens.splice(0, wsStats.heldOpens.length);
  queued.forEach((fn) => fn());
}
function resetWsStats() {
  wsStats.created = 0;
  wsStats.opened = 0;
  wsStats.closed = 0;
  wsStats.inFlight = 0;
  wsStats.peakInFlight = 0;
  wsStats.active.clear();
  wsStats.createdByInstance.clear();
  wsStats.holdOpen = false;
  wsStats.heldOpens = [];
}
class TrackedWebSocket {
  constructor(url, protocols) {
    wsStats.created += 1;
    const mInst = /\/v1\/instances\/([^/?#]+)\/stream/.exec(String(url));
    const instName = mInst ? decodeURIComponent(mInst[1]) : "";
    wsStats.createdByInstance.set(
      instName,
      (wsStats.createdByInstance.get(instName) || 0) + 1
    );
    wsStats.inFlight += 1;
    if (wsStats.inFlight > wsStats.peakInFlight) {
      wsStats.peakInFlight = wsStats.inFlight;
    }
    let settled = false;
    const settleInFlight = () => {
      if (settled) return;
      settled = true;
      wsStats.inFlight = Math.max(0, wsStats.inFlight - 1);
    };
    this._localClosed = false;
    const inner = new RealWS(url, protocols);
    this._inner = inner;
    wsStats.active.add(this);
    inner.addEventListener("open", () => {
      const deliver = () => {
        if (this._localClosed) {
          settleInFlight();
          return;
        }
        settleInFlight();
        wsStats.opened += 1;
        if (this.onopen) this.onopen();
      };
      if (wsStats.holdOpen) {
        wsStats.heldOpens.push(deliver);
      } else {
        deliver();
      }
    });
    inner.addEventListener("message", (ev) => {
      if (this.onmessage) this.onmessage(ev);
    });
    inner.addEventListener("error", (ev) => {
      if (this.onerror) this.onerror(ev);
    });
    inner.addEventListener("close", (ev) => {
      this._localClosed = true;
      settleInFlight();
      wsStats.closed += 1;
      wsStats.active.delete(this);
      if (this.onclose) this.onclose(ev);
    });
  }
  get readyState() { return this._inner.readyState; }
  set binaryType(v) { this._inner.binaryType = v; }
  send(data) { this._inner.send(data); }
  close(code, reason) {
    this._localClosed = true;
    this._inner.close(code, reason);
  }
}
TrackedWebSocket.OPEN = RealWS.OPEN;

// Minimal VideoDecoder stub so DeviceStreamSession uses the WebSocket path cleanly in Node
class StubVideoDecoder {
  constructor() { this.state = "unconfigured"; }
  configure() { this.state = "configured"; }
  decode() {}
  close() { this.state = "closed"; }
}
class StubEncodedVideoChunk {
  constructor(init) { Object.assign(this, init); }
}

const fakeWindow = {
  location: { protocol: "http:", host: cfg.wsHost, origin: cfg.baseUrl, href: cfg.baseUrl + "/" },
  sessionStorage: {
    getItem: (k) => (sessionStore.has(k) ? sessionStore.get(k) : null),
    setItem: (k, v) => sessionStore.set(k, String(v)),
    removeItem: (k) => sessionStore.delete(k),
  },
  navigator: { clipboard: { readText: async () => "" } },
  addEventListener() {},
};

const sandbox = {
  window: fakeWindow,
  document: fakeDocument,
  location: fakeWindow.location,
  navigator: fakeWindow.navigator,
  fetch: trackedFetch,
  WebSocket: TrackedWebSocket,
  VideoDecoder: StubVideoDecoder,
  EncodedVideoChunk: StubEncodedVideoChunk,
  console,
  setTimeout,
  clearTimeout,
  setInterval,
  clearInterval,
  URL,
  URLSearchParams,
  Uint8Array,
  DataView,
  ArrayBuffer,
  TextDecoder,
  TextEncoder,
  Promise,
  Map,
  Set,
  Math,
  Date,
  Number,
  String,
  Boolean,
  Object,
  Array,
  JSON,
  Error,
  RegExp,
};
sandbox.globalThis = sandbox;
sandbox.self = sandbox;

vm.runInNewContext(appCode, sandbox, { filename: "app.js" });

async function waitUntil(pred, timeoutMs, label, diagFn) {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    if (await pred()) return;
    await new Promise((r) => setTimeout(r, 40));
  }
  const extra = typeof diagFn === "function" ? " diag=" + JSON.stringify(await diagFn()) : "";
  throw new Error("timeout waiting for: " + label + extra);
}

async function run() {
  // Boot SPA (triggers bindEvents)
  (docListeners.get("DOMContentLoaded") || []).forEach((fn) => fn());

  // 1. Real SPA sign-in via #auth-form submit with initial 4 handshakes held pending!
  //    This deterministically verifies that switching density 9 -> 32 while the first 4
  //    handshakes are still in flight (and tiles 4..8 are still queued & unstarted) neither
  //    orphans queued tiles 4..8 nor starts in-flight tiles 0..3 a second time.
  wsStats.holdOpen = true;
  fakeDocument.getElementById("auth-token-input").value = cfg.token;
  fakeDocument.getElementById("auth-form").dispatchEvent({ type: "submit" });

  // Wait until the 9-tile wall has rendered and exactly 4 handshakes are in flight (0 opened!)
  await waitUntil(
    () => !fakeDocument.getElementById("app-shell").hidden &&
          fakeDocument.getElementById("fleet-grid").children.length === 9 &&
          wsStats.created === 4,
    10000,
    "initial 9-tile wall with 4 pending handshakes"
  );
  assert.strictEqual(wsStats.opened, 0, "expected initial 4 handshakes still pending before 9->32 switch");
  assert.strictEqual(wsStats.inFlight, 4, "expected 4 handshakes strictly in flight");
  for (let i = 4; i < 9; i += 1) {
    assert.strictEqual(
      wsStats.createdByInstance.get(cfg.names[i]) || 0,
      0,
      `queued tile ${cfg.names[i]} unexpectedly started before handshake slots freed`
    );
  }

  // Switch density 9 -> 32 WHILE the initial 4 handshakes are still pending and tiles 4..8 are queued!
  const densityEl = fakeDocument.getElementById("fleet-density-select");
  densityEl.value = "32";
  densityEl.dispatchEvent({ type: "change" });

  assert.strictEqual(fakeDocument.getElementById("fleet-grid").children.length, 32, "grid did not expand to 32 tiles");
  assert.strictEqual(wsStats.created, 4, "early 9->32 re-render breached 4-slot handshake concurrency or double-started tiles");
  assert.strictEqual(wsStats.opened, 0, "handshakes should still be gated");

  // Release the handshake gate and verify ALL 32 tiles (including queued 4..8 and new 9..31) connect exactly once!
  releaseHeldOpens();

  await waitUntil(
    () => {
      const grid = fakeDocument.getElementById("fleet-grid");
      const tiles = grid.children;
      if (tiles.length !== 32) return false;
      if (wsStats.active.size !== 32 || wsStats.opened !== 32 || wsStats.closed !== 0) return false;
      // Wait for all 32 tiles to display country="SG" and "Proxy OK" from batched /v1/fleet/status!
      return tiles.every((t) => {
        const badges = t.querySelectorAll(".badge").map((b) => b.textContent);
        return badges.includes("SG") && badges.includes("Proxy OK") && badges.includes("running");
      });
    },
    15000,
    "32-tile wall streams + telemetry badges after mid-handshake 9->32 switch",
    () => {
      const tiles = fakeDocument.getElementById("fleet-grid").children;
      return {
        tileCount: tiles.length,
        wsCreated: wsStats.created,
        wsOpened: wsStats.opened,
        wsClosed: wsStats.closed,
        wsActive: wsStats.active.size,
        peakInFlight: wsStats.peakInFlight,
        missingInstances: cfg.names.filter((n) => (wsStats.createdByInstance.get(n) || 0) !== 1),
        httpTail: httpLog.slice(-10),
        sampleBadges0: tiles[0] ? tiles[0].querySelectorAll(".badge").map((b) => b.textContent) : [],
        sampleBadges31: tiles[31] ? tiles[31].querySelectorAll(".badge").map((b) => b.textContent) : [],
      };
    }
  );

  // Give any trailing async work a brief tick and verify ZERO 429s, <=4 concurrent handshakes, and exactly 1 WS per tile!
  await new Promise((r) => setTimeout(r, 250));
  const http429AfterSignin = httpLog.filter((r) => r.status === 429);
  assert.strictEqual(http429AfterSignin.length, 0, "got 429 during 32-tile sign-in: " + JSON.stringify(http429AfterSignin));
  assert.strictEqual(wsStats.created, 32, "expected exactly 32 WS created across 9->32 switch");
  assert.ok(wsStats.peakInFlight <= 4, `handshake concurrency exceeded 4 across 9->32 switch: ${wsStats.peakInFlight}`);
  for (const name of cfg.names) {
    assert.strictEqual(
      wsStats.createdByInstance.get(name),
      1,
      `expected exactly 1 WS for ${name}, got ${wsStats.createdByInstance.get(name)}`
    );
  }
  const totalReqBeforeRefresh = httpLog.length + wsStats.created;
  assert.ok(totalReqBeforeRefresh <= 60, `32-tile sign-in + expand used too many requests for 120/min: ${totalReqBeforeRefresh}`);

  const serverBeforeRefresh = await (await realFetch(cfg.ctrlUrl + "/state")).json();
  assert.strictEqual(serverBeforeRefresh.activeStreams, 32, "expected 32 live streams on server");
  const wsCreatedBeforeRefresh = wsStats.created;
  const wsClosedBeforeRefresh = wsStats.closed;
  const httpCountBeforeUiOps = httpLog.length;

  // 2. Selection + Sync Master + Set Master + Clear Selection must reopen ZERO streams & issue ZERO HTTP calls!
  fakeDocument.getElementById("fleet-select-page-btn").click();
  fakeDocument.getElementById("sync-master-toggle").click();
  fakeDocument.getElementById("fleet-clear-sel-btn").click();
  assert.strictEqual(httpLog.length, httpCountBeforeUiOps, "selection/sync-master made HTTP requests");
  assert.strictEqual(wsStats.created, wsCreatedBeforeRefresh, "selection/sync-master reopened WS streams");
  assert.strictEqual(wsStats.closed, wsClosedBeforeRefresh, "selection/sync-master closed WS streams");

  // 3. Mutate server telemetry (SG/Proxy OK -> JP/Proxy Err) and click the REAL #fleet-refresh-btn!
  await realFetch(cfg.ctrlUrl + "/mutate", { method: "POST" });
  const httpBeforeRefreshBtn = httpLog.length;
  fakeDocument.getElementById("fleet-refresh-btn").click();

  await waitUntil(
    () => {
      const tiles = fakeDocument.getElementById("fleet-grid").children;
      return tiles.length === 32 && tiles.every((t) => {
        const badges = t.querySelectorAll(".badge").map((b) => b.textContent);
        return badges.includes("JP") && badges.includes("Proxy Err") && badges.includes("Bat 61%");
      });
    },
    10000,
    "in-place badge update after #fleet-refresh-btn"
  );
  await new Promise((r) => setTimeout(r, 200));

  const refreshHttpCalls = httpLog.slice(httpBeforeRefreshBtn);
  assert.strictEqual(refreshHttpCalls.length, 2, "Refresh should issue only 2 HTTP calls, got: " + JSON.stringify(refreshHttpCalls));
  assert.strictEqual(refreshHttpCalls[0].path, "/v1/instances");
  assert.ok(refreshHttpCalls[1].path.startsWith("/v1/fleet/status?instances="), refreshHttpCalls[1].path);
  assert.strictEqual(wsStats.created, wsCreatedBeforeRefresh, "Refresh reopened unchanged WS streams!");
  assert.strictEqual(wsStats.closed, wsClosedBeforeRefresh, "Refresh closed unchanged WS streams!");
  const serverAfterRefresh = await (await realFetch(cfg.ctrlUrl + "/state")).json();
  assert.strictEqual(serverAfterRefresh.activeStreams, 32, "32 streams did not stay alive across refresh");
  assert.strictEqual(httpLog.filter((r) => r.status === 429).length, 0, "429 occurred during refresh");

  // 4. Verify interactive REST + MCP stay 200 OK while all 32 streams remain live on this 120/min server!
  const restCheck = await trackedFetch("/v1/instances", { headers: { Authorization: "Bearer " + cfg.token } });
  assert.strictEqual(restCheck.status, 200);
  const mcpCheck = await trackedFetch("/mcp", {
    method: "POST",
    headers: {
      Authorization: "Bearer " + cfg.token,
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
      "MCP-Protocol-Version": sandbox.XenoidConsole.MCP_PROTOCOL_VERSION,
      "Mcp-Method": "tools/list",
    },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 777,
      method: "tools/list",
      params: {
        _meta: {
          "io.modelcontextprotocol/protocolVersion": sandbox.XenoidConsole.MCP_PROTOCOL_VERSION,
          "io.modelcontextprotocol/clientCapabilities": {},
          "io.modelcontextprotocol/clientInfo": { name: "spa-32-test", version: "1.0" },
        },
      },
    }),
  });
  assert.strictEqual(mcpCheck.status, 200);

  // Cleanly close all 32 streams by signing out
  fakeDocument.getElementById("sign-out-btn").click();
  await waitUntil(async () => {
    const st = await (await realFetch(cfg.ctrlUrl + "/state")).json();
    return st.activeStreams === 0;
  }, 5000, "stream cleanup on sign-out");

  // 5. Mid-handshake search filter regression check:
  //    Sign back in at density 9 with handshakes held pending, immediately filter search to
  //    a queued unstarted tile ("phone-05"), and verify phone-05 connects while dropped queued
  //    tiles (phone-04, phone-06..08) are NEVER spuriously started, and clearing search reuses phone-05!
  densityEl.value = "9";
  densityEl.dispatchEvent({ type: "change" });
  resetWsStats();
  wsStats.holdOpen = true;
  fakeDocument.getElementById("auth-token-input").value = cfg.token;
  fakeDocument.getElementById("auth-form").dispatchEvent({ type: "submit" });

  await waitUntil(
    () => !fakeDocument.getElementById("app-shell").hidden &&
          fakeDocument.getElementById("fleet-grid").children.length === 9 &&
          wsStats.created === 4,
    10000,
    "second 9-tile sign-in with 4 pending handshakes"
  );
  assert.strictEqual(wsStats.opened, 0, "expected 4 handshakes held pending before search filter");

  const searchEl = fakeDocument.getElementById("fleet-search-input");
  searchEl.value = "phone-05";
  searchEl.dispatchEvent({ type: "input" });
  assert.strictEqual(fakeDocument.getElementById("fleet-grid").children.length, 1, "search filter should retain 1 tile");
  releaseHeldOpens();

  await waitUntil(
    () => wsStats.active.size === 1 && wsStats.opened === 1 && wsStats.createdByInstance.get("phone-05") === 1,
    10000,
    "queued tile phone-05 connects after mid-handshake search filter"
  );
  for (const droppedQueued of ["phone-04", "phone-06", "phone-07", "phone-08"]) {
    assert.strictEqual(
      wsStats.createdByInstance.get(droppedQueued) || 0,
      0,
      `dropped queued tile ${droppedQueued} was spuriously started during prune/stop`
    );
  }

  // Clear search and confirm phone-05 is reused without starting a second WS!
  searchEl.value = "";
  searchEl.dispatchEvent({ type: "input" });
  await waitUntil(
    () => fakeDocument.getElementById("fleet-grid").children.length === 9 && wsStats.active.size === 9,
    10000,
    "clearing search connects remaining 8 tiles and reuses phone-05"
  );
  assert.strictEqual(wsStats.createdByInstance.get("phone-05"), 1, "live phone-05 was started twice on search clear");
  assert.strictEqual(httpLog.filter((r) => r.status === 429).length, 0, "429 occurred during mid-handshake search check");

  fakeDocument.getElementById("sign-out-btn").click();
  await waitUntil(async () => {
    const st = await (await realFetch(cfg.ctrlUrl + "/state")).json();
    return st.activeStreams === 0;
  }, 5000, "final stream cleanup on sign-out");

  console.log(JSON.stringify({
    ok: true,
    totalHttp: httpLog.length,
    wsCreated: wsStats.created,
    peakInFlight: wsStats.peakInFlight,
    refreshHttpCount: refreshHttpCalls.length,
    http429: httpLog.filter((r) => r.status === 429).length,
  }));
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
"""
            proc = subprocess.run(
                [node_bin, "-e", node_script, str(html_path), str(js_path), cfg],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            require(
                proc.returncode == 0,
                f"real 32-tile SPA sign-in/refresh under 120/min failed: rc={proc.returncode} stdout={proc.stdout} stderr={proc.stderr}",
            )
        finally:
            ctrl_stop.set()
            ctrl_sock.close()
            ctrl_thread.join(timeout=2.0)
    finally:
        fx.close()


def test_websocket_live_token_revocation() -> None:
    """Already-open /stream WebSockets must reject revoked tokens immediately on control/config and within bounded cadence on passive video/idle streams."""
    fx = WebConsoleFixture(enable_web_ui=True)
    try:
        def wait_streams_zero(timeout_s: float = 3.0) -> None:
            deadline = time.monotonic() + timeout_s
            while time.monotonic() < deadline:
                if fx.server._active_streams == 0:
                    return
                time.sleep(0.05)
            require(
                fx.server._active_streams == 0,
                f"stream slot leaked after revocation: active={fx.server._active_streams}",
            )

        def read_until_close(sock: socket.socket, *, deadline_s: float = 4.0) -> tuple[int, bytes, int]:
            """Read binary/ping frames until server closes the WS; return (close_code, reason, binary_count)."""
            end = time.monotonic() + deadline_s
            binary_frames = 0
            while time.monotonic() < end:
                sock.settimeout(max(0.2, end - time.monotonic()))
                _fin, opcode, _masked, payload = ws_read_server_frame(sock)
                if opcode == 0x2:
                    binary_frames += 1
                    continue
                if opcode == 0x9:
                    sock.sendall(ws_pack_client_frame(0xA, payload, masked=True))
                    continue
                if opcode == 0x8:
                    require(len(payload) >= 2, f"close payload too short: {payload!r}")
                    (code,) = struct.unpack("!H", payload[:2])
                    return code, payload[2:], binary_frames
                raise AssertionError(f"unexpected WS opcode while awaiting close: {opcode}")
            raise AssertionError("timed out waiting for server WS close after token revocation")

        # 1. Immediate revocation on an already-open control stream: post-revoke input must never execute!
        _, ctrl_secret = fx.app.access.create(
            "revokable-ctrl", scopes=["read", "control"], instances=["phone-a"]
        )
        sock, status, _, _ = raw_ws_handshake(
            fx.host,
            fx.port,
            "/v1/instances/phone-a/stream?maxSize=480&fps=15&audio=0",
            protocols=f"{WS_PROTOCOL_VERSION}, xenoid.token.{ctrl_secret}",
        )
        try:
            require(status == 101, f"revokable control stream failed to open: {status}")
            daemon = fx.daemons["phone-a"]
            # Drain initial 3 frames so the stream is fully established
            for _ in range(3):
                _fin, op, _masked, _payload = ws_read_server_frame(sock)
                require(op == 0x2, f"expected binary XNDS frame, got op={op}")
            # Pre-revocation control message succeeds
            sock.sendall(
                ws_pack_client_frame(
                    0x1, json.dumps({"type": "key", "keycode": 172}).encode("utf-8"), masked=True
                )
            )
            wait_end = time.monotonic() + 2.0
            while time.monotonic() < wait_end and len(daemon.input_commands) < 1:
                time.sleep(0.02)
            require(
                daemon.input_commands == ["key 172"],
                f"pre-revocation control did not reach input bridge: {daemon.input_commands}",
            )
            # Revoke the live token and immediately send another control message
            require(fx.app.access.revoke("revokable-ctrl") is True, "revoke returned False")
            sock.sendall(
                ws_pack_client_frame(
                    0x1, json.dumps({"type": "key", "keycode": 158}).encode("utf-8"), masked=True
                )
            )
            code, reason, _ = read_until_close(sock, deadline_s=2.0)
            require(
                code == 1008 and reason == b"unauthorized",
                f"expected 1008 unauthorized on revoked control, got {code} {reason!r}",
            )
            require(
                daemon.input_commands == ["key 172"],
                f"revoked token executed post-revocation input! commands={daemon.input_commands}",
            )
        finally:
            sock.close()
        wait_streams_zero()

        # 2. Immediate revocation on setStreamConfig (read-scoped stream): must not open replacement stream!
        _, cfg_secret = fx.app.access.create(
            "revokable-cfg", scopes=["read"], instances=["phone-a"]
        )
        sock, status, _, _ = raw_ws_handshake(
            fx.host,
            fx.port,
            "/v1/instances/phone-a/stream?maxSize=480&fps=15&audio=0",
            protocols=f"{WS_PROTOCOL_VERSION}, xenoid.token.{cfg_secret}",
        )
        try:
            require(status == 101, f"revokable config stream failed to open: {status}")
            daemon = fx.daemons["phone-a"]
            for _ in range(3):
                _fin, op, _masked, _payload = ws_read_server_frame(sock)
                require(op == 0x2, f"expected binary XNDS frame, got op={op}")
            queries_before = len(daemon.stream_queries)
            require(fx.app.access.revoke("revokable-cfg") is True, "revoke cfg token returned False")
            sock.sendall(
                ws_pack_client_frame(
                    0x1,
                    json.dumps(
                        {"type": "setStreamConfig", "maxSize": 720, "fps": 30, "bitrate": 2000000, "audio": False}
                    ).encode("utf-8"),
                    masked=True,
                )
            )
            code, reason, _ = read_until_close(sock, deadline_s=2.0)
            require(
                code == 1008 and reason == b"unauthorized",
                f"expected 1008 unauthorized on revoked setStreamConfig, got {code} {reason!r}",
            )
            require(
                len(daemon.stream_queries) == queries_before,
                "revoked token opened a replacement upstream stream via setStreamConfig",
            )
        finally:
            sock.close()
        wait_streams_zero()

        # 3. Passive active-video stream (client sends NOTHING): must close within bounded cadence!
        _, video_secret = fx.app.access.create(
            "revokable-video", scopes=["read"], instances=["phone-a"]
        )
        sock, status, _, _ = raw_ws_handshake(
            fx.host,
            fx.port,
            "/v1/instances/phone-a/stream?maxSize=480&fps=15&audio=0",
            protocols=f"{WS_PROTOCOL_VERSION}, xenoid.token.{video_secret}",
        )
        feeder_stop = threading.Event()
        try:
            require(status == 101, f"revokable video stream failed to open: {status}")
            daemon = fx.daemons["phone-a"]
            peer = daemon.stream_peers[-1]
            for _ in range(3):
                _fin, op, _masked, _payload = ws_read_server_frame(sock)
                require(op == 0x2, f"expected initial XNDS frame, got op={op}")

            def feed_video() -> None:
                pts = 1000
                while not feeder_stop.is_set():
                    try:
                        peer.sendall(xnds_frame(3, DELTA_ANNEX_B, pts_us=pts))
                    except OSError:
                        return
                    pts += 50000
                    feeder_stop.wait(0.05)

            feeder = threading.Thread(target=feed_video, daemon=True)
            feeder.start()
            # Confirm at least one live delta frame flows before revocation
            _fin, op, _masked, _payload = ws_read_server_frame(sock)
            require(op == 0x2, f"expected live delta frame, got op={op}")
            t0 = time.monotonic()
            require(fx.app.access.revoke("revokable-video") is True, "revoke video token returned False")
            code, reason, _ = read_until_close(sock, deadline_s=3.5)
            elapsed = time.monotonic() - t0
            require(
                code == 1008 and reason == b"unauthorized",
                f"expected 1008 unauthorized on revoked passive video stream, got {code} {reason!r}",
            )
            require(elapsed <= 3.5, f"passive video revocation took too long: {elapsed:.2f}s")
        finally:
            feeder_stop.set()
            sock.close()
        wait_streams_zero()

        # 4. Passive silent/idle stream (neither client nor upstream sends frames): must close within bounded cadence!
        _, idle_secret = fx.app.access.create(
            "revokable-idle", scopes=["read"], instances=["phone-a"]
        )
        sock, status, _, _ = raw_ws_handshake(
            fx.host,
            fx.port,
            "/v1/instances/phone-a/stream?maxSize=480&fps=15&audio=0",
            protocols=f"{WS_PROTOCOL_VERSION}, xenoid.token.{idle_secret}",
        )
        try:
            require(status == 101, f"revokable idle stream failed to open: {status}")
            for _ in range(3):
                _fin, op, _masked, _payload = ws_read_server_frame(sock)
                require(op == 0x2, f"expected initial XNDS frame, got op={op}")
            t0 = time.monotonic()
            require(fx.app.access.revoke("revokable-idle") is True, "revoke idle token returned False")
            code, reason, extra_bin = read_until_close(sock, deadline_s=3.5)
            elapsed = time.monotonic() - t0
            require(
                code == 1008 and reason == b"unauthorized" and extra_bin == 0,
                f"expected 1008 unauthorized on revoked idle stream, got {code} {reason!r} extra_bin={extra_bin}",
            )
            require(elapsed <= 3.5, f"passive idle revocation took too long: {elapsed:.2f}s")
        finally:
            sock.close()
        wait_streams_zero()
    finally:
        fx.close()


def main() -> int:
    checks = [
        ("scopes-and-ephemeral-grant", test_scopes_and_ephemeral_grant),
        ("static-assets-csp-and-hygiene", test_static_assets_csp_and_hygiene),
        ("screenshot-and-mcp-image", test_screenshot_and_mcp_image_block),
        ("websocket-auth-origin-frames-scope", test_websocket_auth_origin_frames_and_scope),
        ("websocket-passive-keepalive-ping-pong", test_websocket_passive_keepalive_ping_pong),
        ("websocket-live-token-revocation", test_websocket_live_token_revocation),
        ("full-wall-streams-never-starve-http", test_full_wall_streams_never_starve_http),
        ("32-tile-jpeg-fallback-pacer", test_32_tile_jpeg_fallback_pacer_preserves_http_headroom),
        ("remote-service-web-ui-defaults-and-budget-pacing", test_remote_service_web_ui_defaults_and_budget_derived_pacing),
        ("real-spa-32-tile-signin-and-refresh-120rpm", test_real_spa_32_tile_signin_and_refresh_under_120rpm),
        ("xnds-multiplexing-and-node-interop", test_xnds_multiplexing_and_node_interop),
        ("daemon-client-stream-screenshot-bridge", test_daemon_client_stream_and_screenshot_bridge),
        ("uploads-bounds-and-cleanup", test_uploads_bounds_and_cleanup),
        ("admin-lifecycle-fixed-project", test_admin_lifecycle_and_fixed_project_validation),
        ("spa-input-ui-automation-fleet", test_spa_input_ui_automation_and_fleet_routes),
        ("spa-research-logcat-capture-parity", test_spa_research_logcat_capture_and_parity),
        ("serve-console-entrypoint", test_serve_console_entrypoint),
    ]
    for _name, fn in checks:
        fn()
    print(
        json.dumps(
            {
                "ok": True,
                "contract": "web-console-and-stream-contract",
                "checks": [name for name, _ in checks],
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
