#!/usr/bin/env python3
"""Focused JVM/socket and deterministic DEX JAR contract tests for xenoid-streamer."""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time
import zipfile
from typing import Any, Callable, Iterator

ROOT = Path(__file__).resolve().parents[2]
STREAMER_DIR = ROOT / "native" / "xenoid-streamer"
SRC_PKG_DIR = STREAMER_DIR / "src" / "dev" / "xenoid" / "streamer"
TEST_SRC_DIR = STREAMER_DIR / "test-src" / "dev" / "xenoid" / "streamer"
BUILD_SCRIPT = ROOT / "scripts" / "build-streamer.sh"
JAR_PATH = STREAMER_DIR / "xenoid-streamer.jar"

XNDS_MAGIC = b"XNDS"
XNDS_HEADER_STRUCT = struct.Struct(">4sBBHQI")
DISPLAY_INFO_STRUCT = struct.Struct(">III")
MAX_PAYLOAD = 4 * 1024 * 1024

FRAME_AVC_CONFIG = 1
FRAME_AVC_KEYFRAME = 2
FRAME_AVC_DELTA = 3
FRAME_OPUS_AUDIO = 4
FRAME_DISPLAY_INFO = 5
FRAME_HEARTBEAT = 6

Case = Callable[[], None]
CASES: dict[str, Case] = {}


class ContractFailure(AssertionError):
    pass


def contract_case(name: str) -> Callable[[Case], Case]:
    def register(fn: Case) -> Case:
        if name in CASES:
            raise RuntimeError(f"duplicate case: {name}")
        CASES[name] = fn
        return fn

    return register


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ContractFailure(message)


def _java_tool(name: str) -> str:
    java_home = os.environ.get("JAVA_HOME")
    if java_home:
        candidate = Path(java_home) / "bin" / name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    found = shutil.which(name)
    if not found:
        raise ContractFailure(f"missing required JDK tool: {name}")
    return found


def _hmac_key(auth_value: str) -> bytes:
    return hashlib.sha256(auth_value.encode("ascii")).digest()


def _hmac_request_headers(auth_value: str, method: str, target: str, nonce: str) -> list[str]:
    key = _hmac_key(auth_value)
    msg = f"request\n{nonce}\n{method}\n{target}".encode("ascii")
    mac_hex = hmac.new(key, msg, hashlib.sha256).hexdigest()
    return [f"X-Xenoid-Nonce: {nonce}", f"X-Xenoid-Token: {mac_hex}"]


def _expected_proof(auth_value: str, nonce: str, status: int) -> str:
    key = _hmac_key(auth_value)
    msg = f"response\n{nonce}\n{status}".encode("ascii")
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    chunks: list[bytes] = []
    remaining = count
    while remaining > 0:
        piece = sock.recv(remaining)
        if not piece:
            raise ContractFailure(f"unexpected EOF with {remaining} bytes remaining")
        chunks.append(piece)
        remaining -= len(piece)
    return b"".join(chunks)


def _read_http_head(sock: socket.socket) -> tuple[int, dict[str, str], bytes]:
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            raise ContractFailure("EOF before end of HTTP headers")
        buf.extend(chunk)
        if len(buf) > 16384:
            raise ContractFailure("HTTP response headers exceeded bound")
    sep = buf.index(b"\r\n\r\n")
    head_bytes = bytes(buf[:sep])
    tail = bytes(buf[sep + 4 :])
    lines = head_bytes.decode("ascii").split("\r\n")
    status_parts = lines[0].split(" ", 2)
    require(len(status_parts) >= 2 and status_parts[0] == "HTTP/1.1", f"bad status line: {lines[0]}")
    status = int(status_parts[1])
    headers: dict[str, str] = {}
    for line in lines[1:]:
        name, sep_colon, value = line.partition(":")
        require(sep_colon == ":", f"malformed header line: {line}")
        headers[name.strip().lower()] = value.strip()
    return status, headers, tail


def _http_request(
    port: int,
    raw_request: bytes,
    *,
    timeout: float = 5.0,
) -> tuple[int, dict[str, str], bytes]:
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(raw_request)
        status, headers, tail = _read_http_head(sock)
        if "content-length" in headers:
            expected_len = int(headers["content-length"])
            body = bytearray(tail)
            while len(body) < expected_len:
                chunk = sock.recv(min(65536, expected_len - len(body)))
                if not chunk:
                    break
                body.extend(chunk)
            require(len(body) == expected_len, f"short body: {len(body)} != {expected_len}")
            return status, headers, bytes(body)
        return status, headers, tail


def _build_request(method: str, target: str, headers: list[str], extra: bytes = b"") -> bytes:
    lines = [f"{method} {target} HTTP/1.1", "Host: 127.0.0.1"]
    lines.extend(headers)
    return ("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + extra


def _parse_png_dimensions(data: bytes) -> tuple[int, int]:
    require(len(data) >= 24 and data[:8] == b"\x89PNG\r\n\x1a\n", "invalid PNG signature")
    require(data[12:16] == b"IHDR", "missing PNG IHDR")
    width, height = struct.unpack(">II", data[16:24])
    return width, height


def _parse_jpeg_dimensions(data: bytes) -> tuple[int, int]:
    require(len(data) >= 4 and data[:2] == b"\xff\xd8" and data[-2:] == b"\xff\xd9", "invalid JPEG SOI/EOI")
    pos = 2
    while pos + 4 <= len(data):
        if data[pos] != 0xFF:
            raise ContractFailure("malformed JPEG marker")
        while pos < len(data) and data[pos] == 0xFF:
            pos += 1
        marker = data[pos]
        pos += 1
        if marker in (0xD8, 0xD9, 0x01) or (0xD0 <= marker <= 0xD7):
            continue
        seg_len = struct.unpack(">H", data[pos : pos + 2])[0]
        if marker in (0xC0, 0xC1, 0xC2):
            height, width = struct.unpack(">HH", data[pos + 3 : pos + 7])
            return width, height
        pos += seg_len
    raise ContractFailure("JPEG SOF marker not found")


class BufferedSocketReader:
    def __init__(self, sock: socket.socket, initial: bytes) -> None:
        self._sock = sock
        self._buf = bytearray(initial)

    def read_exact(self, count: int) -> bytes:
        while len(self._buf) < count:
            chunk = self._sock.recv(max(4096, count - len(self._buf)))
            if not chunk:
                raise ContractFailure("EOF on XNDS stream")
            self._buf.extend(chunk)
        out = bytes(self._buf[:count])
        del self._buf[:count]
        return out

    def read_frame(self) -> tuple[int, int, int, int, bytes]:
        raw_hdr = self.read_exact(XNDS_HEADER_STRUCT.size)
        magic, frame_type, flags, reserved, pts_us, payload_len = XNDS_HEADER_STRUCT.unpack(raw_hdr)
        require(magic == XNDS_MAGIC, f"bad XNDS magic: {magic!r}")
        require(flags == 0, f"unexpected XNDS flags: {flags}")
        require(reserved == 0, f"unexpected XNDS reserved: {reserved}")
        require(payload_len <= MAX_PAYLOAD, f"XNDS payload exceeds 4 MiB: {payload_len}")
        payload = self.read_exact(payload_len) if payload_len else b""
        return frame_type, flags, reserved, pts_us, payload


class CompiledHarness:
    def __init__(self) -> None:
        self._temp_dir = tempfile.TemporaryDirectory(prefix="xenoid-streamer-test-")
        self.classes_dir = Path(self._temp_dir.name) / "classes"
        self.classes_dir.mkdir(parents=True, exist_ok=True)
        sources = [
            SRC_PKG_DIR / "StreamWire.java",
            SRC_PKG_DIR / "StreamRequest.java",
            SRC_PKG_DIR / "StreamHub.java",
            SRC_PKG_DIR / "StreamServer.java",
            TEST_SRC_DIR / "StreamerContractHarness.java",
        ]
        javac = _java_tool("javac")
        result = subprocess.run(
            [javac, "-encoding", "UTF-8", "-d", str(self.classes_dir), *(str(p) for p in sources)],
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            raise ContractFailure(f"host javac failed:\n{result.stdout}\n{result.stderr}")

    def close(self) -> None:
        self._temp_dir.cleanup()

    def run_self_check(self) -> None:
        java = _java_tool("java")
        result = subprocess.run(
            [java, "-Djava.awt.headless=true", "-cp", str(self.classes_dir),
             "dev.xenoid.streamer.StreamerContractHarness", "--self-check"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        require(
            result.returncode == 0 and "SELF_CHECK_OK" in result.stdout,
            f"JVM self-check failed (rc={result.returncode}): {result.stdout} {result.stderr}",
        )

    @contextlib.contextmanager
    def start_server(
        self,
        auth_value: str,
        *,
        extra_args: list[str] | None = None,
    ) -> Iterator[tuple[int, subprocess.Popen[bytes], Path]]:
        java = _java_tool("java")
        state_file = Path(self._temp_dir.name) / f"state-{secrets.token_hex(6)}.json"
        cmd = [
            java,
            "-Djava.awt.headless=true",
            "-cp",
            str(self.classes_dir),
            "dev.xenoid.streamer.StreamerContractHarness",
            "--port",
            "0",
            "--state-file",
            str(state_file),
            *(extra_args or []),
        ]
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            assert proc.stdin is not None and proc.stdout is not None
            proc.stdin.write((auth_value + "\n").encode("ascii"))
            proc.stdin.flush()
            proc.stdin.close()
            ready_line = proc.stdout.readline().decode("ascii", "replace").strip()
            require(
                ready_line.startswith("READY 127.0.0.1:"),
                f"harness failed to start: {ready_line!r}",
            )
            port = int(ready_line.rsplit(":", 1)[1])
            yield port, proc, state_file
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)


HARNESS: CompiledHarness | None = None


def _harness() -> CompiledHarness:
    assert HARNESS is not None
    return HARNESS


@contract_case("deterministicBuildAndDexJar")
def test_deterministic_build_and_dex_jar() -> None:
    r1 = subprocess.run(["bash", str(BUILD_SCRIPT)], cwd=ROOT, capture_output=True, text=True, timeout=60)
    require(r1.returncode == 0, f"build 1 failed: {r1.stderr}")
    require(JAR_PATH.is_file() and not JAR_PATH.is_symlink(), "xenoid-streamer.jar missing")
    mode = stat.S_IMODE(JAR_PATH.stat().st_mode)
    require(mode == 0o644, f"expected mode 0644, got {oct(mode)}")
    digest1 = hashlib.sha256(JAR_PATH.read_bytes()).hexdigest()

    r2 = subprocess.run(["bash", str(BUILD_SCRIPT)], cwd=ROOT, capture_output=True, text=True, timeout=60)
    require(r2.returncode == 0, f"build 2 failed: {r2.stderr}")
    digest2 = hashlib.sha256(JAR_PATH.read_bytes()).hexdigest()
    require(digest1 == digest2, f"nondeterministic JAR build: {digest1} != {digest2}")

    with zipfile.ZipFile(JAR_PATH, "r") as zf:
        names = zf.namelist()
        require(names == sorted(names), f"unsorted zip entries: {names}")
        require("classes.dex" in names and "META-INF/MANIFEST.MF" in names, f"missing expected entries: {names}")
        for info in zf.infolist():
            require(info.date_time == (1980, 1, 1, 0, 0, 0), f"non-canonical timestamp: {info.date_time}")
        manifest = zf.read("META-INF/MANIFEST.MF").decode("ascii")
        require("Main-Class: dev.xenoid.streamer.StreamerMain" in manifest, "missing Main-Class in manifest")
        dex_bytes = zf.read("classes.dex")

    require(dex_bytes.startswith(b"dex\n") and dex_bytes[7:8] == b"\x00", "invalid classes.dex magic")
    for cls in (
        b"Ldev/xenoid/streamer/StreamerMain;",
        b"Ldev/xenoid/streamer/StreamServer;",
        b"Ldev/xenoid/streamer/StreamHub;",
        b"Ldev/xenoid/streamer/StreamRequest;",
        b"Ldev/xenoid/streamer/StreamWire;",
        b"Ldev/xenoid/streamer/AndroidMedia;",
        b"Ldev/xenoid/streamer/DisplayBridge;",
        b"Ldev/xenoid/streamer/AudioBridge;",
    ):
        require(cls in dex_bytes, f"missing class in classes.dex: {cls.decode('ascii')}")

    require(b"StreamerContractHarness" not in dex_bytes, "test harness leaked into production classes.dex")
    for marker in (b"xenoid-mock", b"mock", b"replay", b"/Users/", b"/home/"):
        require(marker.lower() not in dex_bytes.lower(), f"prohibited marker in classes.dex: {marker!r}")
        require(marker.lower() not in JAR_PATH.read_bytes().lower(), f"prohibited marker in jar: {marker!r}")


@contract_case("jvmUnitInvariants")
def test_jvm_unit_invariants() -> None:
    _harness().run_self_check()


@contract_case("authRejectionAndMutualHmac")
def test_auth_rejection_and_mutual_hmac() -> None:
    # Exercise both 32-hex and 64-hex lowercase tokens.
    for byte_len in (16, 32):
        auth_val = secrets.token_hex(byte_len)
        with _harness().start_server(auth_val) as (port, _proc, _state):
            # Missing header -> 401, no proof header.
            status, headers, _ = _http_request(port, _build_request("GET", "/health", []))
            require(status == 401 and "x-xenoid-proof" not in headers, f"expected 401 missing token, got {status}")

            # 1-char flipped token -> 401.
            flipped = ("1" if auth_val[0] == "0" else "0") + auth_val[1:]
            status, _, _ = _http_request(port, _build_request("GET", "/health", [f"X-Xenoid-Token: {flipped}"]))
            require(status == 401, f"expected 401 flipped token, got {status}")

            # Uppercase hex -> 401.
            status, _, _ = _http_request(
                port, _build_request("GET", "/health", [f"X-Xenoid-Token: {auth_val.upper()}"])
            )
            require(status == 401, f"expected 401 uppercase token, got {status}")

            # Wrong length -> 401.
            status, _, _ = _http_request(
                port, _build_request("GET", "/health", [f"X-Xenoid-Token: {auth_val[:-1]}"])
            )
            require(status == 401, f"expected 401 short token, got {status}")

            # Duplicate X-Xenoid-Token header -> 401.
            status, _, _ = _http_request(
                port,
                _build_request("GET", "/health", [f"X-Xenoid-Token: {auth_val}", f"X-Xenoid-Token: {auth_val}"]),
            )
            require(status == 401, f"expected 401 duplicate token, got {status}")

            # Direct valid token -> 204 /health, 405 POST, 404 unknown.
            status, headers, _ = _http_request(
                port, _build_request("GET", "/health", [f"X-Xenoid-Token: {auth_val}"])
            )
            require(status == 204 and "x-xenoid-proof" not in headers, f"expected 204 direct health, got {status}")

            status, _, _ = _http_request(
                port, _build_request("POST", "/screenshot", [f"X-Xenoid-Token: {auth_val}"])
            )
            require(status == 405, f"expected 405 POST, got {status}")

            status, _, _ = _http_request(
                port, _build_request("GET", "/unknown", [f"X-Xenoid-Token: {auth_val}"])
            )
            require(status == 404, f"expected 404 unknown, got {status}")

            # Per-request mutual HMAC-SHA256 mode -> status-bound X-Xenoid-Proof on 204, 200, 400, 404.
            nonce = secrets.token_hex(16)
            status, headers, _ = _http_request(
                port, _build_request("GET", "/health", _hmac_request_headers(auth_val, "GET", "/health", nonce))
            )
            require(status == 204, f"expected 204 HMAC health, got {status}")
            require(
                headers.get("x-xenoid-proof") == _expected_proof(auth_val, nonce, 204),
                f"bad HMAC proof on 204: {headers}",
            )

            # Raw token sent with X-Xenoid-Nonce must NOT downgrade -> 401.
            status, headers, _ = _http_request(
                port,
                _build_request("GET", "/health", [f"X-Xenoid-Nonce: {nonce}", f"X-Xenoid-Token: {auth_val}"]),
            )
            require(status == 401 and "x-xenoid-proof" not in headers, "nonce+raw downgrade must fail 401")

            # Wrong target signed in HMAC -> 401.
            bad_target_hdrs = _hmac_request_headers(auth_val, "GET", "/health", nonce)
            status, headers, _ = _http_request(port, _build_request("GET", "/screenshot", bad_target_hdrs))
            require(status == 401 and "x-xenoid-proof" not in headers, "mismatched HMAC target must fail 401")

            # Authenticated 400 error carries status-bound proof (400).
            nonce_err = secrets.token_hex(16)
            bad_target = "/screenshot?maxSize=10"
            status, headers, _ = _http_request(
                port,
                _build_request("GET", bad_target, _hmac_request_headers(auth_val, "GET", bad_target, nonce_err)),
            )
            require(status == 400, f"expected 400 on bad maxSize, got {status}")
            require(
                headers.get("x-xenoid-proof") == _expected_proof(auth_val, nonce_err, 400),
                f"bad HMAC proof on 400: {headers}",
            )


@contract_case("strictQueryBounds")
def test_strict_query_bounds() -> None:
    auth_val = secrets.token_hex(16)
    hdrs = [f"X-Xenoid-Token: {auth_val}"]
    with _harness().start_server(auth_val) as (port, _proc, _state):
        bad_targets = [
            "/health?x=1",
            "/screenshot?maxSize=63",
            "/screenshot?maxSize=4097",
            "/screenshot?maxSize=0",
            "/screenshot?maxSize=0100",
            "/screenshot?maxSize=abc",
            "/screenshot?maxSize=100&maxSize=200",
            "/screenshot?format=webp",
            "/screenshot?format=PNG",
            "/screenshot?format=",
            "/screenshot?quality=0",
            "/screenshot?quality=101",
            "/screenshot?quality=-1",
            "/screenshot?unknown=1",
            "/stream?maxSize=239",
            "/stream?maxSize=2161",
            "/stream?fps=0",
            "/stream?fps=61",
            "/stream?bitrate=249999",
            "/stream?bitrate=20000001",
            "/stream?audio=2",
            "/stream?audio=true",
            "/stream?fps=30&fps=60",
            "/stream?extra=1",
        ]
        for target in bad_targets:
            status, _, body = _http_request(port, _build_request("GET", target, hdrs))
            require(status == 400, f"expected 400 for {target}, got {status}: {body!r}")

        # Trailing bytes on /screenshot -> 400; invalid control byte on /stream -> 400.
        status, _, _ = _http_request(port, _build_request("GET", "/screenshot", hdrs, extra=b"x"))
        require(status == 400, f"expected 400 trailing bytes on /screenshot, got {status}")
        status, _, _ = _http_request(port, _build_request("GET", "/stream", hdrs, extra=b"X"))
        require(status == 400, f"expected 400 invalid control byte on /stream, got {status}")


@contract_case("screenshotScalingAndCaps")
def test_screenshot_scaling_and_caps() -> None:
    auth_val = secrets.token_hex(32)
    with _harness().start_server(auth_val) as (port, _proc, _state):
        # Default PNG at maxSize=1080 -> 1440x3120 scaled preserving aspect ratio = 498x1080.
        nonce = secrets.token_hex(16)
        status, headers, body = _http_request(
            port,
            _build_request("GET", "/screenshot", _hmac_request_headers(auth_val, "GET", "/screenshot", nonce)),
        )
        require(status == 200, f"expected 200 screenshot, got {status}")
        require(headers.get("content-type") == "image/png", f"bad content-type: {headers}")
        require(
            headers.get("x-xenoid-proof") == _expected_proof(auth_val, nonce, 200),
            "missing/bad proof on screenshot",
        )
        require(0 < len(body) <= MAX_PAYLOAD, f"invalid PNG length: {len(body)}")
        require(_parse_png_dimensions(body) == (498, 1080), f"bad scaled PNG dims: {_parse_png_dimensions(body)}")

        # Smaller PNG maxSize=640 -> 295x640.
        status, headers, body = _http_request(
            port,
            _build_request("GET", "/screenshot?maxSize=640&format=png", [f"X-Xenoid-Token: {auth_val}"]),
        )
        require(status == 200 and _parse_png_dimensions(body) == (295, 640), "bad 640 PNG scaling")

        # maxSize=4096 must not upscale above native 1440x3120.
        status, _, body = _http_request(
            port,
            _build_request("GET", "/screenshot?maxSize=4096&format=png", [f"X-Xenoid-Token: {auth_val}"]),
        )
        require(status == 200 and _parse_png_dimensions(body) == (1440, 3120), "unexpected PNG upscaling")

        # JPEG quality comparison + dimensions at maxSize=720 -> 332x720.
        status_hi, hdrs_hi, jpg_hi = _http_request(
            port,
            _build_request(
                "GET", "/screenshot?maxSize=720&format=jpeg&quality=95", [f"X-Xenoid-Token: {auth_val}"]
            ),
        )
        status_lo, hdrs_lo, jpg_lo = _http_request(
            port,
            _build_request(
                "GET", "/screenshot?maxSize=720&format=jpeg&quality=20", [f"X-Xenoid-Token: {auth_val}"]
            ),
        )
        require(status_hi == 200 and status_lo == 200, "JPEG screenshot failed")
        require(
            hdrs_hi.get("content-type") == "image/jpeg" and hdrs_lo.get("content-type") == "image/jpeg",
            "wrong JPEG content-type",
        )
        require(_parse_jpeg_dimensions(jpg_hi) == (332, 720), "bad JPEG dimensions")
        require(_parse_jpeg_dimensions(jpg_lo) == (332, 720), "bad low-quality JPEG dimensions")
        require(len(jpg_lo) < len(jpg_hi), f"expected q20 ({len(jpg_lo)}) < q95 ({len(jpg_hi)})")

    # Oversized screenshot (> 4 MiB) -> 413 Payload Too Large.
    with _harness().start_server(auth_val, extra_args=["--oversize-screenshot"]) as (port, _proc, _state):
        status, _, body = _http_request(
            port, _build_request("GET", "/screenshot", [f"X-Xenoid-Token: {auth_val}"])
        )
        require(status == 413 and b"screenshot_too_large" in body, f"expected 413 oversize, got {status}")


@contract_case("xndsFramingIdrAudioAndIdleTeardown")
def test_xnds_framing_idr_audio_and_idle_teardown() -> None:
    auth_val = secrets.token_hex(32)
    with _harness().start_server(auth_val) as (port, _proc, state_file):
        target = "/stream?maxSize=720&fps=30&bitrate=2000000&audio=1"
        nonce = secrets.token_hex(16)
        sock = socket.create_connection(("127.0.0.1", port), timeout=5.0)
        try:
            sock.settimeout(5.0)
            sock.sendall(_build_request("GET", target, _hmac_request_headers(auth_val, "GET", target, nonce)))
            status, headers, tail = _read_http_head(sock)
            require(status == 200, f"expected 200 /stream, got {status}")
            require(headers.get("content-type") == "application/octet-stream", f"bad stream CT: {headers}")
            require("transfer-encoding" not in headers, "stream must be raw close-delimited without chunking")
            require(
                headers.get("x-xenoid-proof") == _expected_proof(auth_val, nonce, 200),
                "bad/missing proof on /stream",
            )

            reader = BufferedSocketReader(sock, tail)
            seen_types: list[int] = []
            display_info: tuple[int, int, int] | None = None
            avc_config_payload = b""
            saw_keyframe_before_delta = False

            for _ in range(12):
                ftype, _, _, pts_us, payload = reader.read_frame()
                require(pts_us >= 0, "negative ptsUs")
                seen_types.append(ftype)
                if ftype == FRAME_DISPLAY_INFO:
                    require(len(payload) == 12, f"bad DISPLAY_INFO length: {len(payload)}")
                    display_info = DISPLAY_INFO_STRUCT.unpack(payload)
                elif ftype == FRAME_AVC_CONFIG:
                    avc_config_payload = payload
                elif ftype == FRAME_AVC_KEYFRAME:
                    if FRAME_AVC_DELTA not in seen_types:
                        saw_keyframe_before_delta = True
                if (
                    FRAME_DISPLAY_INFO in seen_types
                    and FRAME_AVC_CONFIG in seen_types
                    and FRAME_AVC_KEYFRAME in seen_types
                    and FRAME_AVC_DELTA in seen_types
                    and FRAME_OPUS_AUDIO in seen_types
                ):
                    break

            require(display_info == (332, 720, 0), f"unexpected DISPLAY_INFO: {display_info}")
            require(avc_config_payload.startswith(b"\x00\x00\x00\x01\x67"), "AVC_CONFIG not Annex-B SPS/PPS")
            require(saw_keyframe_before_delta, f"keyframe did not precede delta: {seen_types}")
            require(FRAME_OPUS_AUDIO in seen_types, f"missing OPUS_AUDIO with audio=1: {seen_types}")

            # Send in-band 'I' byte on the open write half -> expect IDR response keyframe promptly.
            sock.sendall(b"I")
            got_idr_response = False
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                ftype, _, _, _, payload = reader.read_frame()
                if ftype == FRAME_AVC_KEYFRAME and payload.endswith(b"IDR!"):
                    got_idr_response = True
                    break
            require(got_idr_response, "in-band 'I' did not trigger IDR sync keyframe")

            # Conflicting stream config while active must return 503 stream_busy + Retry-After: 1.
            conflict_status, conflict_hdrs, _ = _http_request(
                port,
                _build_request("GET", "/stream?maxSize=480&fps=15&audio=0", [f"X-Xenoid-Token: {auth_val}"]),
            )
            require(
                conflict_status == 503 and conflict_hdrs.get("retry-after") == "1",
                f"expected 503 Retry-After:1 on conflicting config, got {conflict_status} {conflict_hdrs}",
            )

            # Second subscriber with same config must receive DISPLAY_INFO, AVC_CONFIG, and KEYFRAME before DELTA.
            sock2 = socket.create_connection(("127.0.0.1", port), timeout=5.0)
            try:
                sock2.settimeout(5.0)
                sock2.sendall(_build_request("GET", target, [f"X-Xenoid-Token: {auth_val}"]))
                s2, _, tail2 = _read_http_head(sock2)
                require(s2 == 200, f"expected 200 second subscriber, got {s2}")
                reader2 = BufferedSocketReader(sock2, tail2)
                sub2_video_types: list[int] = []
                for _ in range(10):
                    ft2, _, _, _, _ = reader2.read_frame()
                    if ft2 in (FRAME_DISPLAY_INFO, FRAME_AVC_CONFIG, FRAME_AVC_KEYFRAME, FRAME_AVC_DELTA):
                        sub2_video_types.append(ft2)
                    if FRAME_AVC_KEYFRAME in sub2_video_types:
                        break
                require(
                    sub2_video_types[:3] == [FRAME_DISPLAY_INFO, FRAME_AVC_CONFIG, FRAME_AVC_KEYFRAME],
                    f"second subscriber received orphan delta or wrong prefix: {sub2_video_types}",
                )
            finally:
                sock2.close()

            state_before = json.loads(state_file.read_text(encoding="ascii"))
            require(state_before["active"] == 1 and state_before["idrHandled"] >= 1, f"bad active state: {state_before}")
        finally:
            disconnect_mono = time.monotonic()
            sock.close()

        # Verify idle teardown completes within 2.0s after last client disconnects (zero idle CPU).
        torn_down = False
        elapsed_ms = 0.0
        while time.monotonic() - disconnect_mono <= 2.0:
            state = json.loads(state_file.read_text(encoding="ascii"))
            if state["active"] == 0 and state["stopped"] >= 1:
                elapsed_ms = (time.monotonic() - disconnect_mono) * 1000.0
                torn_down = True
                break
            time.sleep(0.05)
        require(torn_down, f"stream producer did not tear down within 2s: {state_file.read_text(encoding='ascii')}")
        require(elapsed_ms <= 2000.0, f"idle teardown exceeded 2000ms: {elapsed_ms:.1f}ms")

        # After idle teardown, a new stream with audio=0 must succeed and emit zero OPUS_AUDIO frames.
        target_no_audio = "/stream?maxSize=480&fps=20&bitrate=1000000&audio=0"
        with socket.create_connection(("127.0.0.1", port), timeout=5.0) as sock3:
            sock3.settimeout(5.0)
            sock3.sendall(_build_request("GET", target_no_audio, [f"X-Xenoid-Token: {auth_val}"]))
            s3, _, tail3 = _read_http_head(sock3)
            require(s3 == 200, f"expected 200 after teardown, got {s3}")
            reader3 = BufferedSocketReader(sock3, tail3)
            for _ in range(8):
                ft3, _, _, _, _ = reader3.read_frame()
                require(ft3 != FRAME_OPUS_AUDIO, "received OPUS_AUDIO when audio=0")

    # Quiet stream must emit HEARTBEAT (type 6, empty payload).
    with _harness().start_server(
        auth_val, extra_args=["--quiet-stream", "--heartbeat-ms", "150"]
    ) as (port, _proc, _state):
        with socket.create_connection(("127.0.0.1", port), timeout=5.0) as sock_hb:
            sock_hb.settimeout(5.0)
            sock_hb.sendall(_build_request("GET", "/stream?audio=0", [f"X-Xenoid-Token: {auth_val}"]))
            s_hb, _, tail_hb = _read_http_head(sock_hb)
            require(s_hb == 200, f"expected 200 quiet stream, got {s_hb}")
            reader_hb = BufferedSocketReader(sock_hb, tail_hb)
            saw_hb = False
            for _ in range(6):
                ft, _, _, _, payload = reader_hb.read_frame()
                if ft == FRAME_HEARTBEAT:
                    require(payload == b"", "HEARTBEAT payload must be empty")
                    saw_hb = True
                    break
            require(saw_hb, "missing HEARTBEAT frame during quiet period")


def main() -> int:
    global HARNESS
    HARNESS = CompiledHarness()
    results: list[dict[str, Any]] = []
    ok = True
    try:
        for name, fn in CASES.items():
            started = time.monotonic()
            try:
                fn()
                results.append(
                    {"name": name, "ok": True, "durationMs": round((time.monotonic() - started) * 1000.0, 1)}
                )
            except Exception as exc:
                ok = False
                results.append(
                    {
                        "name": name,
                        "ok": False,
                        "error": str(exc),
                        "durationMs": round((time.monotonic() - started) * 1000.0, 1),
                    }
                )
    finally:
        HARNESS.close()
        HARNESS = None

    print(json.dumps({"ok": ok, "schema": "dev.xenoid.streamer-contract/v1", "cases": results}, indent=2))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
