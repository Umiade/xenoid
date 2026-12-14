# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import secrets
import socket
import ssl
import stat
import sys
import threading
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Mapping, Optional
from urllib.parse import urlsplit

from ..daemon_client import PROXY_MAX_SOURCE_BYTES
from .application import ServiceApplication
from .auth import AccessGrant, RateLimiter, ServiceError
from .constants import (
    DEFAULT_MAX_CONCURRENCY,
    DEFAULT_MAX_STREAMS,
    DEFAULT_REQUESTS_PER_MINUTE,
    MAX_APK_UPLOAD_BYTES,
    MAX_CAMERA_PHOTO_UPLOAD_BYTES,
    MAX_CAMERA_VIDEO_UPLOAD_BYTES,
    MAX_PROXY_JSON_BYTES,
    MAX_REQUEST_BYTES,
    SUPPORTED_PROTOCOL_VERSIONS,
    UPLOAD_CHUNK_BYTES,
    WEB_UI_CSP,
    _HOST_RE,
    _WEB_ASSET_MAX_BYTES,
    _WEB_ASSET_ROOT,
    _WEB_ASSETS,
    _pkg_attr,
)
from .mcp_policy import (
    _parse_allowlisted_query,
    _parse_query_int,
    _parse_screenshot_query,
    _rpc_error,
    _unlink_quiet,
)
from .ws import (
    _parse_stream_query,
    _ws_accept_key,
    _ws_extract_token_protocol,
    run_promoted_websocket_stream,
)


def _read_static_web_asset(path_key: str) -> tuple[bytes, str]:
    web_assets = _pkg_attr("_WEB_ASSETS", _WEB_ASSETS)
    spec = web_assets.get(path_key)
    if spec is None:
        raise ServiceError("endpoint_not_found", http_status=404)
    filename, content_type = spec
    asset_root = _pkg_attr("_WEB_ASSET_ROOT", _WEB_ASSET_ROOT)
    asset_path = asset_root / filename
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
        rate_limiter_cls = _pkg_attr("RateLimiter", RateLimiter)
        handler_cls = _pkg_attr("XenoidRequestHandler", XenoidRequestHandler)
        self.application = application
        self.settings = settings
        self.capacity = threading.BoundedSemaphore(max_concurrency)
        self.max_streams = max_streams
        self.stream_capacity = threading.BoundedSemaphore(max_streams)
        self._active_streams = 0
        self.requests_per_minute = requests_per_minute
        self.rate_limiter = rate_limiter_cls(requests_per_minute)
        self.auth_limiter = rate_limiter_cls(requests_per_minute)
        self.inbound_limiter = rate_limiter_cls(
            min(100000, requests_per_minute * max_concurrency),
            max_principals=1,
        )
        connection_limit = min(
            100000,
            requests_per_minute * max(2, max_concurrency),
        )
        self.connection_limiter = rate_limiter_cls(
            connection_limit,
            max_principals=1,
        )
        self.connection_ip_limiter = rate_limiter_cls(requests_per_minute)
        self.connection_loopback_limiter = rate_limiter_cls(connection_limit)
        self.max_connections_per_principal = max(1, max_concurrency // 2)
        self.max_loopback_connections = max_concurrency
        self._active_connections: dict[str, int] = {}
        self._request_principals: dict[int, str] = {}
        self._active_connections_lock = threading.Lock()
        self.tls_context: Optional[ssl.SSLContext] = None
        self.address_family = socket.AF_INET6 if ":" in address[0] else socket.AF_INET
        super().__init__(address, handler_cls)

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
        run_promoted_websocket_stream(
            self,
            grant=grant,
            token_digest=token_digest,
            instance=instance,
            runtime=runtime,
            initial_query=initial_query,
            accept_key=accept_key,
        )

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

            web_assets = _pkg_attr("_WEB_ASSETS", _WEB_ASSETS)
            if raw_path in web_assets:
                if not self.xserver.settings.enable_web_ui:
                    self._send_empty(404)
                    return
                if parsed.query:
                    raise ServiceError("query_not_allowed", http_status=400)
                read_asset = _pkg_attr("_read_static_web_asset", _read_static_web_asset)
                payload, content_type = read_asset(raw_path)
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


def _is_loopback_bind(bind: str) -> bool:
    return bind in {"127.0.0.1", "::1", "localhost"}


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
    norm_origin = _pkg_attr("_normalize_origin", _normalize_origin)
    norm_host = _pkg_attr("_normalize_allowed_host", _normalize_allowed_host)
    origins = frozenset(norm_origin(value) for value in allowed_origins)
    hosts = frozenset(norm_host(value) for value in allowed_hosts)
    if not hosts:
        raise ServiceError("allowed_host_required")
    settings_cls = _pkg_attr("HTTPSettings", HTTPSettings)
    server_cls = _pkg_attr("XenoidHTTPServer", XenoidHTTPServer)
    settings = settings_cls(
        allowed_origins=origins,
        allowed_hosts=hosts,
        max_request_bytes=max_request_bytes,
        request_timeout_seconds=request_timeout_seconds,
        verbose=verbose,
        enable_web_ui=bool(enable_web_ui),
    )
    return server_cls(
        (bind, port),
        application,
        settings,
        max_concurrency=max_concurrency,
        requests_per_minute=requests_per_minute,
        max_streams=max_streams,
    )
