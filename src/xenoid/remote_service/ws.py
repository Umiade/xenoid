# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import socket
import ssl
import struct
import threading
import time
from typing import Any, Callable, Mapping, Optional, Sequence

from ..config import InstanceError
from ..device_identity import IdentityError, RegenerationJournal
from ..snapshots import SnapshotError, SnapshotStore
from .auth import AccessGrant, ServiceError
from .constants import (
    WS_GUID,
    WS_MAX_CONTROL_FRAME_PAYLOAD,
    WS_MAX_CONTROL_MESSAGE_BYTES,
    WS_PROTOCOL_VERSION,
    WS_STREAM_AUTH_REVALIDATE_SECONDS,
    WS_STREAM_IDLE_TIMEOUT_SECONDS,
    WS_STREAM_IO_TIMEOUT_SECONDS,
    WS_TOKEN_PROTOCOL_PREFIX,
    XNDS_HEADER_BYTES,
    XNDS_MAGIC,
    XNDS_MAX_PAYLOAD_BYTES,
    XNDS_VALID_FRAME_TYPES,
    _LINUX_KEYCODES,
    _pkg_attr,
)
from .mcp_policy import (
    _parse_allowlisted_query,
    _parse_query_int,
    _parse_strict_int,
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


def run_promoted_websocket_stream(
    handler: Any,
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
        handler.send_response(101, "Switching Protocols")
        handler.send_header("Upgrade", "websocket")
        handler.send_header("Connection", "Upgrade")
        handler.send_header("Sec-WebSocket-Accept", accept_key)
        handler.send_header("Sec-WebSocket-Protocol", WS_PROTOCOL_VERSION)
        handler.send_header("Cache-Control", "no-store")
        for name, value in handler._origin_headers().items():
            handler.send_header(name, value)
        handler.end_headers()
        handler.wfile.flush()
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
    prefetch = _drain_rfile_prefetch(handler.rfile, handler.connection)
    io_timeout = min(
        WS_STREAM_IO_TIMEOUT_SECONDS, WS_STREAM_AUTH_REVALIDATE_SECONDS
    )
    try:
        handler.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        upstream_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass
    try:
        handler.connection.settimeout(io_timeout)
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
                    fresh = handler.xserver.application.access.authenticate_digest(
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
            handler.connection.sendall(_ws_encode_frame(opcode, payload, fin=True))

    def send_ws_close(code: int, reason: str = "") -> None:
        with send_lock:
            if close_sent["done"]:
                return
            close_sent["done"] = True
            try:
                handler.connection.sendall(_ws_encode_close(code, reason))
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
            if not isinstance(handler.connection, ssl.SSLSocket):
                try:
                    handler.connection.shutdown(socket.SHUT_RD)
                except OSError:
                    pass

    pump = threading.Thread(
        target=pump_upstream,
        name=f"xenoid-ws-pump-{instance}",
        daemon=True,
    )
    pump.start()
    read_message_fn = _pkg_attr("_ws_read_message", _ws_read_message)
    try:
        while not stop_event.is_set():
            message = read_message_fn(
                handler.connection,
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
