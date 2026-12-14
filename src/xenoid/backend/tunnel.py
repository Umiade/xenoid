# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

from pathlib import Path
from contextlib import contextmanager
import ctypes
import ctypes.util
import fcntl
import json
import os
import re
import secrets
import selectors
import signal
import stat
import struct
import subprocess
from urllib.parse import urlparse
from dataclasses import dataclass
from typing import Any, Iterator, Mapping, Optional

from ..config import InstanceError

from ._constants import (
    _ADB_TUNNEL_CONNECT_PROBE_TIMEOUT_SECONDS,
    _ADB_TUNNEL_LOCK_NAME,
    _ADB_TUNNEL_LOCK_TIMEOUT_SECONDS,
    _ADB_TUNNEL_MAX_RECORD_BYTES,
    _ADB_TUNNEL_POLL_INTERVAL_SECONDS,
    _ADB_TUNNEL_RECORD_KEYS,
    _ADB_TUNNEL_RECORD_NAME,
    _ADB_TUNNEL_SCHEMA,
    _ADB_TUNNEL_STARTUP_TIMEOUT_SECONDS,
    _ADB_TUNNEL_STOP_TIMEOUT_SECONDS,
    _PROCESS_START_PATTERN,
    _SHA256_PATTERN,
    _SSH_HOST_PATTERN,
    _SSH_USER_PATTERN,
    _UUID4_PATTERN,
    _pkg,
)


_DARWIN_PROCESS_LIBS: Optional[tuple[Any, Any]] = None


@dataclass(frozen=True)
class _ProcessIdentity:
    pid: int
    uid: int
    start_id: str
    argv: tuple[str, ...]


def _parse_ssh_docker_endpoint(endpoint: str) -> tuple[str, str, Optional[int]]:
    """Validate an ssh:// Docker endpoint and return (canonical, ssh_target, ssh_port)."""
    if (
        not isinstance(endpoint, str)
        or not endpoint.startswith("ssh://")
        or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in endpoint)
    ):
        raise InstanceError(
            "adb_tunnel_endpoint_invalid",
            "SSH Docker engine endpoint is invalid",
        )
    parsed = urlparse(endpoint)
    try:
        port = parsed.port
    except ValueError as exc:
        raise InstanceError(
            "adb_tunnel_endpoint_invalid",
            "SSH Docker engine port is invalid",
        ) from exc
    if (
        parsed.scheme != "ssh"
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or parsed.path not in {"", "/"}
        or parsed.netloc.endswith(":")
    ):
        raise InstanceError(
            "adb_tunnel_endpoint_invalid",
            "SSH Docker engine endpoint contains unsupported components or credentials",
        )
    hostname = parsed.hostname or ""
    if (
        not hostname
        or len(hostname) > 255
        or hostname.startswith("-")
        or _SSH_HOST_PATTERN.fullmatch(hostname) is None
    ):
        raise InstanceError(
            "adb_tunnel_endpoint_invalid",
            "SSH Docker engine hostname is invalid",
        )
    username = parsed.username
    if username is not None and (
        not username
        or len(username) > 128
        or username.startswith("-")
        or _SSH_USER_PATTERN.fullmatch(username) is None
    ):
        raise InstanceError(
            "adb_tunnel_endpoint_invalid",
            "SSH Docker engine username is invalid",
        )
    if port is not None and not (1 <= port <= 65535):
        raise InstanceError(
            "adb_tunnel_endpoint_invalid",
            "SSH Docker engine port is out of range",
        )
    host_display = f"[{hostname}]" if ":" in hostname else hostname
    user_prefix = f"{username}@" if username is not None else ""
    port_suffix = f":{port}" if port is not None else ""
    canonical = f"ssh://{user_prefix}{host_display}{port_suffix}"
    ssh_target = f"{username}@{hostname}" if username is not None else hostname
    return canonical, ssh_target, port


def _build_adb_tunnel_ssh_argv(
    *,
    ssh_bin: str,
    ssh_target: str,
    ssh_port: Optional[int],
    host_adb_port: int,
) -> list[str]:
    """Build the exact nonsecret SSH argv for an instance-scoped loopback ADB forward."""
    forward_spec = f"127.0.0.1:{host_adb_port}:127.0.0.1:{host_adb_port}"
    argv = [
        ssh_bin,
        "-N",
        "-T",
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=accept-new",
        "-o",
        "ExitOnForwardFailure=yes",
        "-o",
        "ControlMaster=no",
        "-o",
        "ControlPath=none",
        "-o",
        "ControlPersist=no",
        "-o",
        "ServerAliveInterval=15",
        "-o",
        "ServerAliveCountMax=3",
        "-o",
        "ConnectTimeout=10",
        "-L",
        forward_spec,
    ]
    if ssh_port is not None:
        argv.extend(["-p", str(ssh_port)])
    argv.extend(["--", ssh_target])
    return argv


def _pid_exists(pid: int) -> bool:
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 1:
        return False
    try:
        _pkg().os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _load_darwin_process_libs() -> Optional[tuple[Any, Any]]:
    global _DARWIN_PROCESS_LIBS
    if _DARWIN_PROCESS_LIBS is not None:
        return _DARWIN_PROCESS_LIBS
    try:
        libc_name = ctypes.util.find_library("c")
        if not libc_name:
            return None
        libc = ctypes.CDLL(libc_name, use_errno=True)
        libc.sysctl.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint,
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_size_t),
            ctypes.c_void_p,
            ctypes.c_size_t,
        ]
        libc.sysctl.restype = ctypes.c_int
        libproc = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
        libproc.proc_pidinfo.argtypes = [
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_uint64,
            ctypes.c_void_p,
            ctypes.c_int,
        ]
        libproc.proc_pidinfo.restype = ctypes.c_int
        _DARWIN_PROCESS_LIBS = (libc, libproc)
        return _DARWIN_PROCESS_LIBS
    except OSError:
        return None


def _inspect_live_process_darwin(pid: int) -> Optional[_ProcessIdentity]:
    libs = _pkg()._load_darwin_process_libs()
    if libs is None:
        return None
    libc, libproc = libs
    bsd_size = 136
    proc_pidtbsdinfo = 3
    szomb = 5
    buf = ctypes.create_string_buffer(bsd_size)
    if libproc.proc_pidinfo(pid, proc_pidtbsdinfo, 0, buf, bsd_size) != bsd_size:
        return None
    _, status, _, observed_pid, _, uid, _, ruid = struct.unpack_from("<8I", buf.raw, 0)
    if observed_pid != pid or status == szomb or uid != ruid:
        return None
    start_sec, start_usec = struct.unpack_from("<2Q", buf.raw, 120)

    ctl_kern = 1
    kern_procargs2 = 49
    mib = (ctypes.c_int * 3)(ctl_kern, kern_procargs2, pid)
    raw: Optional[bytes] = None
    for _ in range(2):
        size = ctypes.c_size_t(0)
        if libc.sysctl(mib, 3, None, ctypes.byref(size), None, 0) != 0 or size.value < 4:
            return None
        alloc = min(size.value + 4096, 1024 * 1024)
        arg_buf = ctypes.create_string_buffer(alloc)
        out_size = ctypes.c_size_t(alloc)
        if libc.sysctl(mib, 3, arg_buf, ctypes.byref(out_size), None, 0) == 0:
            raw = arg_buf.raw[: out_size.value]
            break
    if raw is None or len(raw) < 4:
        return None
    argc = struct.unpack_from("=i", raw, 0)[0]
    if argc <= 0 or argc > 4096:
        return None
    pos = raw.find(b"\x00", 4)
    if pos == -1:
        return None
    while pos < len(raw) and raw[pos] == 0:
        pos += 1
    argv: list[str] = []
    for _ in range(argc):
        if pos >= len(raw):
            return None
        end = raw.find(b"\x00", pos)
        if end == -1:
            return None
        argv.append(raw[pos:end].decode("utf-8", errors="surrogateescape"))
        pos = end + 1

    verify_buf = ctypes.create_string_buffer(bsd_size)
    if libproc.proc_pidinfo(pid, proc_pidtbsdinfo, 0, verify_buf, bsd_size) != bsd_size:
        return None
    _, status2, _, observed_pid2, _, uid2, _, ruid2 = struct.unpack_from("<8I", verify_buf.raw, 0)
    start_sec2, start_usec2 = struct.unpack_from("<2Q", verify_buf.raw, 120)
    if (
        observed_pid2 != pid
        or status2 == szomb
        or uid2 != uid
        or ruid2 != ruid
        or start_sec2 != start_sec
        or start_usec2 != start_usec
    ):
        return None
    return _ProcessIdentity(
        pid=pid,
        uid=int(uid),
        start_id=f"darwin:{start_sec}.{start_usec:06d}",
        argv=tuple(argv),
    )


def _parse_linux_proc_stat(stat_text: str) -> Optional[tuple[str, str]]:
    rparen = stat_text.rfind(")")
    if rparen == -1:
        return None
    fields = stat_text[rparen + 1 :].split()
    if len(fields) <= 19:
        return None
    state = fields[0]
    starttime = fields[19]
    if state in {"Z", "X", "x"} or not starttime.isdigit():
        return None
    return state, starttime


def _inspect_live_process_linux(pid: int) -> Optional[_ProcessIdentity]:
    proc_dir = Path(f"/proc/{pid}")
    try:
        stat_first = _pkg()._parse_linux_proc_stat((proc_dir / "stat").read_text(encoding="ascii", errors="replace"))
        if stat_first is None:
            return None
        _, starttime = stat_first
        status_text = (proc_dir / "status").read_text(encoding="ascii", errors="replace")
        uid: Optional[int] = None
        for line in status_text.splitlines():
            if line.startswith("Uid:"):
                parts = line.split()
                if len(parts) >= 3 and parts[1].isdigit() and parts[2].isdigit():
                    real_uid = int(parts[1])
                    eff_uid = int(parts[2])
                    if real_uid != eff_uid:
                        return None
                    uid = eff_uid
                break
        if uid is None:
            return None
        raw_cmdline = (proc_dir / "cmdline").read_bytes()
        if not raw_cmdline:
            return None
        if raw_cmdline.endswith(b"\x00"):
            raw_cmdline = raw_cmdline[:-1]
        argv = tuple(
            item.decode("utf-8", errors="surrogateescape")
            for item in raw_cmdline.split(b"\x00")
        )
        if not argv or not argv[0]:
            return None
        stat_second = _pkg()._parse_linux_proc_stat((proc_dir / "stat").read_text(encoding="ascii", errors="replace"))
        if stat_second is None or stat_second[1] != starttime:
            return None
        return _ProcessIdentity(
            pid=pid,
            uid=uid,
            start_id=f"linux:{starttime}",
            argv=argv,
        )
    except OSError:
        return None


def _inspect_live_process(pid: int) -> Optional[_ProcessIdentity]:
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 1:
        return None
    if _pkg().sys.platform == "darwin":
        return _pkg()._inspect_live_process_darwin(pid)
    if _pkg().sys.platform.startswith("linux"):
        return _pkg()._inspect_live_process_linux(pid)
    return None


def _tcp_loopback_port_listening(
    port: int,
    *,
    timeout: float = _ADB_TUNNEL_CONNECT_PROBE_TIMEOUT_SECONDS,
) -> bool:
    probe_timeout = max(0.05, float(timeout))
    try:
        with _pkg().socket.create_connection(("127.0.0.1", port), timeout=probe_timeout):
            return True
    except OSError:
        return False


def _tcp_loopback_port_available(port: int) -> bool:
    if _pkg()._tcp_loopback_port_listening(port, timeout=0.2):
        return False
    sock = _pkg().socket.socket(_pkg().socket.AF_INET, _pkg().socket.SOCK_STREAM)
    try:
        sock.setsockopt(_pkg().socket.SOL_SOCKET, _pkg().socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", port))
        return True
    except OSError:
        return False
    finally:
        sock.close()


def _reap_child_nohang(pid: int, start_id: str) -> None:
    key = (pid, start_id)
    with _pkg()._LOCAL_SPAWNED_TUNNELS_LOCK:
        if key not in _pkg()._LOCAL_SPAWNED_TUNNELS:
            return
    try:
        reaped_pid, _ = _pkg().os.waitpid(pid, _pkg().os.WNOHANG)
    except ChildProcessError:
        with _pkg()._LOCAL_SPAWNED_TUNNELS_LOCK:
            _pkg()._LOCAL_SPAWNED_TUNNELS.discard(key)
        return
    except OSError:
        return
    if reaped_pid == pid:
        with _pkg()._LOCAL_SPAWNED_TUNNELS_LOCK:
            _pkg()._LOCAL_SPAWNED_TUNNELS.discard(key)


def _strict_json_object(payload: bytes) -> dict[str, Any]:
    def exact_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, value in pairs:
            if key in out:
                raise ValueError("duplicate JSON key")
            out[key] = value
        return out

    parsed = json.loads(payload.decode("utf-8"), object_pairs_hook=exact_object)
    if not isinstance(parsed, dict):
        raise ValueError("JSON root must be an object")
    return parsed


class TunnelMixin:
    def _cleanup_adb_runtime_links(self) -> None:
        """Best-effort cleanup of instance-owned host ADB forward and transport."""
        adb_bin = _pkg().which("adb")
        if adb_bin is None or Path(adb_bin).name != "adb":
            return
        for args in (
            [adb_bin, "-s", self.adb_target, "forward", "--remove", f"tcp:{self.lease.host_daemon_port}"],
            [adb_bin, "disconnect", self.adb_target],
        ):
            try:
                _pkg().subprocess.run(
                    args,
                    stdin=_pkg().subprocess.DEVNULL,
                    stdout=_pkg().subprocess.DEVNULL,
                    stderr=_pkg().subprocess.DEVNULL,
                    timeout=3,
                    check=False,
                )
            except Exception:
                pass

    @property
    def adb_target(self) -> str:
        return f"127.0.0.1:{self.lease.host_adb_port}"

    def _open_adb_tunnel_state_dir(self, *, create: bool) -> Optional[int]:
        self.ensure_instance_lease()
        root = self.context.state_root
        if not _pkg().os.path.lexists(root):
            if not create:
                return None
            parent = root.parent
            if _pkg().os.path.lexists(parent):
                try:
                    parent_info = parent.lstat()
                except OSError as exc:
                    raise InstanceError(
                        "adb_tunnel_state_invalid",
                        "instance state parent directory is unsafe",
                    ) from exc
                if (
                    not stat.S_ISDIR(parent_info.st_mode)
                    or stat.S_ISLNK(parent_info.st_mode)
                    or parent_info.st_uid != _pkg().os.getuid()
                ):
                    raise InstanceError(
                        "adb_tunnel_state_invalid",
                        "instance state parent directory is unsafe",
                    )
            try:
                root.mkdir(parents=True, exist_ok=True, mode=0o700)
                _pkg().os.chmod(root, 0o700)
            except OSError as exc:
                raise InstanceError(
                    "adb_tunnel_state_invalid",
                    "instance state directory could not be created safely",
                ) from exc
        uid = _pkg().os.getuid()
        try:
            info = root.lstat()
        except OSError as exc:
            raise InstanceError(
                "adb_tunnel_state_invalid",
                "instance state directory is unsafe",
            ) from exc
        if (
            not stat.S_ISDIR(info.st_mode)
            or stat.S_ISLNK(info.st_mode)
            or info.st_uid != uid
            or stat.S_IMODE(info.st_mode) != 0o700
        ):
            raise InstanceError(
                "adb_tunnel_state_invalid",
                "instance state directory permissions or type are unsafe",
            )
        flags = _pkg().os.O_RDONLY | getattr(_pkg().os, "O_DIRECTORY", 0)
        flags |= getattr(_pkg().os, "O_NOFOLLOW", 0) | getattr(_pkg().os, "O_CLOEXEC", 0)
        try:
            dir_fd = _pkg().os.open(root, flags)
        except OSError as exc:
            raise InstanceError(
                "adb_tunnel_state_invalid",
                "instance state directory could not be opened safely",
            ) from exc
        try:
            opened = _pkg().os.fstat(dir_fd)
            if (
                opened.st_dev != info.st_dev
                or opened.st_ino != info.st_ino
                or not stat.S_ISDIR(opened.st_mode)
                or opened.st_uid != uid
                or stat.S_IMODE(opened.st_mode) != 0o700
            ):
                raise InstanceError(
                    "adb_tunnel_state_invalid",
                    "instance state directory changed during open",
                )
        except BaseException:
            _pkg().os.close(dir_fd)
            raise
        return dir_fd

    @contextmanager
    def _adb_tunnel_lock(
        self,
        dir_fd: int,
        *,
        timeout: float = _ADB_TUNNEL_LOCK_TIMEOUT_SECONDS,
    ) -> Iterator[None]:
        flags = _pkg().os.O_CREAT | _pkg().os.O_RDWR
        flags |= getattr(_pkg().os, "O_NOFOLLOW", 0) | getattr(_pkg().os, "O_CLOEXEC", 0)
        try:
            lock_fd = _pkg().os.open(_ADB_TUNNEL_LOCK_NAME, flags, 0o600, dir_fd=dir_fd)
        except OSError as exc:
            raise InstanceError(
                "adb_tunnel_state_invalid",
                "ADB tunnel lock file is unsafe",
            ) from exc
        locked = False
        try:
            info = _pkg().os.fstat(lock_fd)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != _pkg().os.getuid()
                or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != 0o600
            ):
                raise InstanceError(
                    "adb_tunnel_state_invalid",
                    "ADB tunnel lock file permissions or ownership are unsafe",
                )
            effective = _pkg().bounded_timeout(timeout)
            wait_limit = timeout if effective is None else effective
            deadline = _pkg().time.monotonic() + max(0.05, wait_limit)
            while True:
                try:
                    fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    locked = True
                    break
                except BlockingIOError as exc:
                    if _pkg().time.monotonic() >= deadline:
                        raise InstanceError(
                            "adb_tunnel_busy",
                            "timed out waiting for ADB tunnel state lock",
                        ) from exc
                    _pkg().time.sleep(min(0.05, max(0.0, deadline - _pkg().time.monotonic())))
            yield
        finally:
            if locked:
                try:
                    fcntl.flock(lock_fd, fcntl.LOCK_UN)
                except OSError:
                    pass
            _pkg().os.close(lock_fd)

    def _read_adb_tunnel_record(
        self,
        dir_fd: int,
    ) -> Optional[tuple[dict[str, Any], os.stat_result]]:
        uid = _pkg().os.getuid()
        try:
            linfo = _pkg().os.stat(_ADB_TUNNEL_RECORD_NAME, dir_fd=dir_fd, follow_symlinks=False)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise InstanceError(
                "adb_tunnel_state_invalid",
                "ADB tunnel metadata could not be inspected safely",
            ) from exc
        if (
            not stat.S_ISREG(linfo.st_mode)
            or stat.S_ISLNK(linfo.st_mode)
            or linfo.st_uid != uid
            or linfo.st_nlink != 1
            or stat.S_IMODE(linfo.st_mode) != 0o600
            or linfo.st_size <= 0
            or linfo.st_size > _ADB_TUNNEL_MAX_RECORD_BYTES
        ):
            raise InstanceError(
                "adb_tunnel_state_invalid",
                "ADB tunnel metadata file failed symlink/owner/mode/size checks",
            )
        flags = _pkg().os.O_RDONLY | getattr(_pkg().os, "O_NOFOLLOW", 0) | getattr(_pkg().os, "O_CLOEXEC", 0)
        try:
            fd = _pkg().os.open(_ADB_TUNNEL_RECORD_NAME, flags, dir_fd=dir_fd)
        except OSError as exc:
            raise InstanceError(
                "adb_tunnel_state_invalid",
                "ADB tunnel metadata could not be opened safely",
            ) from exc
        try:
            finfo = _pkg().os.fstat(fd)
            if (
                finfo.st_dev != linfo.st_dev
                or finfo.st_ino != linfo.st_ino
                or not stat.S_ISREG(finfo.st_mode)
                or finfo.st_uid != uid
                or finfo.st_nlink != 1
                or stat.S_IMODE(finfo.st_mode) != 0o600
                or finfo.st_size <= 0
                or finfo.st_size > _ADB_TUNNEL_MAX_RECORD_BYTES
            ):
                raise InstanceError(
                    "adb_tunnel_state_invalid",
                    "ADB tunnel metadata file changed or failed safety checks",
                )
            with _pkg().os.fdopen(fd, "rb", closefd=False) as stream:
                raw = stream.read(_ADB_TUNNEL_MAX_RECORD_BYTES + 1)
        finally:
            _pkg().os.close(fd)
        if not raw or len(raw) > _ADB_TUNNEL_MAX_RECORD_BYTES:
            raise InstanceError(
                "adb_tunnel_state_invalid",
                "ADB tunnel metadata size is invalid",
            )
        try:
            doc = _pkg()._strict_json_object(raw)
        except (UnicodeDecodeError, ValueError) as exc:
            raise InstanceError(
                "adb_tunnel_state_invalid",
                "ADB tunnel metadata JSON is invalid",
            ) from exc
        if set(doc.keys()) != _ADB_TUNNEL_RECORD_KEYS:
            raise InstanceError(
                "adb_tunnel_state_invalid",
                "ADB tunnel metadata schema keys are invalid",
            )
        if doc.get("schema") != _ADB_TUNNEL_SCHEMA:
            raise InstanceError(
                "adb_tunnel_state_invalid",
                "ADB tunnel metadata schema version is unsupported",
            )
        instance_id = doc.get("instanceId")
        if not isinstance(instance_id, str) or _UUID4_PATTERN.fullmatch(instance_id) is None:
            raise InstanceError(
                "adb_tunnel_state_invalid",
                "ADB tunnel metadata instance identity is invalid",
            )
        endpoint = doc.get("endpoint")
        if not isinstance(endpoint, str):
            raise InstanceError(
                "adb_tunnel_state_invalid",
                "ADB tunnel metadata endpoint is invalid",
            )
        try:
            canonical_endpoint, _, _ = _pkg()._parse_ssh_docker_endpoint(endpoint)
        except InstanceError as exc:
            raise InstanceError(
                "adb_tunnel_state_invalid",
                "ADB tunnel metadata endpoint is invalid",
            ) from exc
        if canonical_endpoint != endpoint:
            raise InstanceError(
                "adb_tunnel_state_invalid",
                "ADB tunnel metadata endpoint is not canonical",
            )
        host_port = doc.get("hostAdbPort")
        if (
            not isinstance(host_port, int)
            or isinstance(host_port, bool)
            or not (1 <= host_port <= 65535)
        ):
            raise InstanceError(
                "adb_tunnel_state_invalid",
                "ADB tunnel metadata port is invalid",
            )
        ssh_argv = doc.get("sshArgv")
        if (
            not isinstance(ssh_argv, list)
            or not (2 <= len(ssh_argv) <= 64)
            or not all(
                isinstance(item, str)
                and bool(item)
                and len(item) <= 1024
                and "\x00" not in item
                for item in ssh_argv
            )
        ):
            raise InstanceError(
                "adb_tunnel_state_invalid",
                "ADB tunnel metadata SSH argv is invalid",
            )
        pid = doc.get("pid")
        process_uid = doc.get("processUid")
        process_start = doc.get("processStart")
        if (
            not isinstance(pid, int)
            or isinstance(pid, bool)
            or pid <= 1
            or not isinstance(process_uid, int)
            or isinstance(process_uid, bool)
            or process_uid < 0
            or not isinstance(process_start, str)
            or not (1 <= len(process_start) <= 64)
            or _PROCESS_START_PATTERN.fullmatch(process_start) is None
        ):
            raise InstanceError(
                "adb_tunnel_state_invalid",
                "ADB tunnel metadata process fields are invalid",
            )
        return doc, finfo

    def _write_adb_tunnel_record(self, dir_fd: int, record: Mapping[str, Any]) -> None:
        uid = _pkg().os.getuid()
        try:
            existing = _pkg().os.stat(_ADB_TUNNEL_RECORD_NAME, dir_fd=dir_fd, follow_symlinks=False)
        except FileNotFoundError:
            existing = None
        except OSError as exc:
            raise InstanceError(
                "adb_tunnel_state_invalid",
                "ADB tunnel metadata destination is unsafe",
            ) from exc
        if existing is not None and (
            not stat.S_ISREG(existing.st_mode)
            or stat.S_ISLNK(existing.st_mode)
            or existing.st_uid != uid
            or existing.st_nlink != 1
            or stat.S_IMODE(existing.st_mode) != 0o600
        ):
            raise InstanceError(
                "adb_tunnel_state_invalid",
                "refusing to overwrite unsafe ADB tunnel metadata path",
            )
        payload = (
            json.dumps(record, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
            + "\n"
        ).encode("ascii")
        if not payload or len(payload) > _ADB_TUNNEL_MAX_RECORD_BYTES:
            raise InstanceError(
                "adb_tunnel_state_invalid",
                "ADB tunnel metadata exceeds size limit",
            )
        tmp_name = f".{_ADB_TUNNEL_RECORD_NAME}.{secrets.token_hex(12)}.tmp"
        flags = _pkg().os.O_WRONLY | _pkg().os.O_CREAT | _pkg().os.O_EXCL
        flags |= getattr(_pkg().os, "O_NOFOLLOW", 0) | getattr(_pkg().os, "O_CLOEXEC", 0)
        fd = _pkg().os.open(tmp_name, flags, 0o600, dir_fd=dir_fd)
        try:
            _pkg().os.fchmod(fd, 0o600)
            with _pkg().os.fdopen(fd, "wb", closefd=True) as stream:
                stream.write(payload)
                stream.flush()
                _pkg().os.fsync(stream.fileno())
            try:
                existing_after = _pkg().os.stat(_ADB_TUNNEL_RECORD_NAME, dir_fd=dir_fd, follow_symlinks=False)
            except FileNotFoundError:
                existing_after = None
            if existing_after is not None and (
                not stat.S_ISREG(existing_after.st_mode)
                or stat.S_ISLNK(existing_after.st_mode)
                or existing_after.st_uid != uid
                or existing_after.st_nlink != 1
                or stat.S_IMODE(existing_after.st_mode) != 0o600
            ):
                raise InstanceError(
                    "adb_tunnel_state_invalid",
                    "ADB tunnel metadata destination became unsafe during write",
                )
            _pkg().os.replace(tmp_name, _ADB_TUNNEL_RECORD_NAME, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            _pkg().os.fsync(dir_fd)
        except BaseException:
            try:
                _pkg().os.unlink(tmp_name, dir_fd=dir_fd)
            except FileNotFoundError:
                pass
            raise

    def _unlink_adb_tunnel_record(self, dir_fd: int, expected_stat: os.stat_result) -> None:
        try:
            current = _pkg().os.stat(_ADB_TUNNEL_RECORD_NAME, dir_fd=dir_fd, follow_symlinks=False)
        except FileNotFoundError:
            return
        except OSError as exc:
            raise InstanceError(
                "adb_tunnel_state_invalid",
                "ADB tunnel metadata could not be verified before removal",
            ) from exc
        if (
            current.st_dev != expected_stat.st_dev
            or current.st_ino != expected_stat.st_ino
            or not stat.S_ISREG(current.st_mode)
            or stat.S_ISLNK(current.st_mode)
            or current.st_uid != _pkg().os.getuid()
        ):
            raise InstanceError(
                "adb_tunnel_state_invalid",
                "ADB tunnel metadata changed before removal",
            )
        _pkg().os.unlink(_ADB_TUNNEL_RECORD_NAME, dir_fd=dir_fd)
        _pkg().os.fsync(dir_fd)

    def _spawn_adb_tunnel_process(self, ssh_argv: list[str]) -> subprocess.Popen[bytes]:
        return _pkg().subprocess.Popen(
            ssh_argv,
            stdin=_pkg().subprocess.DEVNULL,
            stdout=_pkg().subprocess.DEVNULL,
            stderr=_pkg().subprocess.DEVNULL,
            start_new_session=True,
            close_fds=True,
            env=self.docker_env(),
        )

    def _inspect_adb_tunnel_process(self, pid: int) -> Optional[_ProcessIdentity]:
        return _pkg()._inspect_live_process(pid)

    def _adb_tunnel_pid_exists(self, pid: int) -> bool:
        return _pkg()._pid_exists(pid)

    def _adb_tunnel_port_listening(
        self,
        port: int,
        *,
        timeout: float = _ADB_TUNNEL_CONNECT_PROBE_TIMEOUT_SECONDS,
    ) -> bool:
        return _pkg()._tcp_loopback_port_listening(port, timeout=timeout)

    def _adb_tunnel_port_available(self, port: int) -> bool:
        return _pkg()._tcp_loopback_port_available(port)

    def _process_matches_adb_tunnel_record(
        self,
        identity: Optional[_ProcessIdentity],
        record: Mapping[str, Any],
        expected_argv: list[str],
    ) -> bool:
        return (
            identity is not None
            and identity.pid == record["pid"]
            and identity.uid == record["processUid"]
            and identity.uid == _pkg().os.getuid()
            and identity.start_id == record["processStart"]
            and list(identity.argv) == expected_argv
        )

    def _signal_verified_adb_tunnel(
        self,
        pid: int,
        sig: int,
        record: Mapping[str, Any],
        expected_argv: list[str],
    ) -> bool:
        identity = self._inspect_adb_tunnel_process(pid)
        if not self._process_matches_adb_tunnel_record(identity, record, expected_argv):
            return False
        try:
            _pkg().os.kill(pid, sig)
            return True
        except ProcessLookupError:
            return False
        except PermissionError as exc:
            raise InstanceError(
                "adb_tunnel_stop_failed",
                "permission denied signaling owned SSH ADB tunnel",
            ) from exc

    def ensure_adb_tunnel(
        self,
        *,
        timeout: float = _ADB_TUNNEL_STARTUP_TIMEOUT_SECONDS,
    ) -> dict[str, Any]:
        """Ensure an instance-owned local loopback SSH forward exists for ssh:// Docker contexts."""
        self.ensure_instance_lease()
        configured_context = (self.cfg.docker_context or "").strip()
        endpoint = self.docker_endpoint_host()
        if not endpoint:
            if configured_context:
                raise InstanceError(
                    "adb_tunnel_endpoint_unavailable",
                    "configured Docker context endpoint is unavailable",
                )
            return {"ok": True, "required": False, "transport": "local"}
        if endpoint.startswith("unix://"):
            return {"ok": True, "required": False, "transport": "local"}
        if endpoint.startswith("tcp://"):
            raise InstanceError(
                "resource_conflict",
                "remote Docker contexts must use ssh://",
            )
        if not endpoint.startswith("ssh://"):
            raise InstanceError(
                "adb_tunnel_endpoint_invalid",
                "unsupported Docker context endpoint scheme for ADB transport",
            )
        port = self.lease.host_adb_port
        if not isinstance(port, int) or isinstance(port, bool) or not (1 <= port <= 65535):
            raise InstanceError("adb_port_conflict", "invalid lease host ADB port")
        if self.context.instance_name != "default" and port == 5555:
            raise InstanceError(
                "adb_port_conflict",
                "non-default instance cannot target default ADB port 5555",
            )
        canonical_endpoint, ssh_target, ssh_port = _pkg()._parse_ssh_docker_endpoint(endpoint)
        ssh_bin = _pkg().which("ssh")
        if ssh_bin is None:
            raise InstanceError(
                "adb_tunnel_unavailable",
                "ssh binary is not available on host",
            )
        expected_argv = _pkg()._build_adb_tunnel_ssh_argv(
            ssh_bin=ssh_bin,
            ssh_target=ssh_target,
            ssh_port=ssh_port,
            host_adb_port=port,
        )
        dir_fd = self._open_adb_tunnel_state_dir(create=True)
        assert dir_fd is not None
        try:
            with self._adb_tunnel_lock(dir_fd):
                loaded = self._read_adb_tunnel_record(dir_fd)
                if loaded is not None:
                    record, _ = loaded
                    if record["instanceId"] != self.context.instance_id:
                        raise InstanceError(
                            "adb_tunnel_ownership_mismatch",
                            "ADB tunnel metadata belongs to a different instance",
                        )
                    if record["endpoint"] != canonical_endpoint:
                        raise InstanceError(
                            "adb_tunnel_endpoint_conflict",
                            "ADB tunnel metadata is bound to a different SSH endpoint",
                        )
                    if record["hostAdbPort"] != port:
                        raise InstanceError(
                            "adb_tunnel_port_conflict",
                            "ADB tunnel metadata is bound to a different ADB port",
                        )
                    if record["sshArgv"] != expected_argv:
                        raise InstanceError(
                            "adb_tunnel_argv_mismatch",
                            "ADB tunnel metadata SSH command does not match expected tunnel",
                        )
                    if record["processUid"] != _pkg().os.getuid():
                        raise InstanceError(
                            "adb_tunnel_ownership_mismatch",
                            "ADB tunnel metadata process owner does not match current user",
                        )
                    pid = int(record["pid"])
                    identity = self._inspect_adb_tunnel_process(pid)
                    if self._process_matches_adb_tunnel_record(identity, record, expected_argv):
                        if not self._adb_tunnel_port_listening(port):
                            raise InstanceError(
                                "adb_tunnel_not_listening",
                                "recorded SSH ADB tunnel process is not listening on the lease port",
                            )
                        return {
                            "ok": True,
                            "required": True,
                            "transport": "ssh-forward",
                            "reused": True,
                            "pid": pid,
                            "endpoint": canonical_endpoint,
                            "hostAdbPort": port,
                        }
                    if identity is None:
                        start_id = str(record.get("processStart") or "")
                        with _pkg()._LOCAL_SPAWNED_TUNNELS_LOCK:
                            owned_local = (pid, start_id) in _pkg()._LOCAL_SPAWNED_TUNNELS
                        if owned_local:
                            _pkg()._reap_child_nohang(pid, start_id)
                    if identity is not None or self._adb_tunnel_pid_exists(pid):
                        raise InstanceError(
                            "adb_tunnel_pid_mismatch",
                            "recorded ADB tunnel PID belongs to an unrelated process",
                        )
                    raise InstanceError(
                        "adb_tunnel_stale",
                        "recorded SSH ADB tunnel process is no longer running",
                    )

                if not self._adb_tunnel_port_available(port):
                    raise InstanceError(
                        "adb_port_conflict",
                        f"local ADB port 127.0.0.1:{port} is already in use",
                    )
                try:
                    proc = self._spawn_adb_tunnel_process(expected_argv)
                except OSError as exc:
                    raise InstanceError(
                        "adb_tunnel_start_failed",
                        "failed to start SSH ADB tunnel process",
                    ) from exc
                try:
                    effective = _pkg().bounded_timeout(timeout)
                    wait_limit = timeout if effective is None else effective
                    deadline = _pkg().time.monotonic() + max(0.05, wait_limit)
                    while True:
                        rc = proc.poll()
                        if rc is not None:
                            try:
                                proc.wait(timeout=1)
                            except subprocess.TimeoutExpired:
                                pass
                            raise InstanceError(
                                "adb_tunnel_start_failed",
                                f"SSH ADB tunnel exited during startup (code {rc})",
                            )
                        remaining = deadline - _pkg().time.monotonic()
                        if remaining <= 0:
                            raise InstanceError(
                                "adb_tunnel_start_timeout",
                                "timed out waiting for SSH ADB tunnel listener",
                            )
                        probe_budget = min(_ADB_TUNNEL_CONNECT_PROBE_TIMEOUT_SECONDS, remaining)
                        if self._adb_tunnel_port_listening(port, timeout=probe_budget):
                            rc_after = proc.poll()
                            if rc_after is not None:
                                raise InstanceError(
                                    "adb_tunnel_start_failed",
                                    f"SSH ADB tunnel exited before readiness (code {rc_after})",
                                )
                            identity = self._inspect_adb_tunnel_process(proc.pid)
                            if (
                                identity is None
                                or identity.uid != _pkg().os.getuid()
                                or list(identity.argv) != expected_argv
                            ):
                                raise InstanceError(
                                    "adb_tunnel_start_failed",
                                    "started SSH ADB tunnel failed process identity verification",
                                )
                            if proc.poll() is not None:
                                raise InstanceError(
                                    "adb_tunnel_start_failed",
                                    "SSH ADB tunnel exited before metadata commit",
                                )
                            record = {
                                "schema": _ADB_TUNNEL_SCHEMA,
                                "instanceId": self.context.instance_id,
                                "endpoint": canonical_endpoint,
                                "hostAdbPort": port,
                                "sshArgv": list(expected_argv),
                                "pid": int(proc.pid),
                                "processUid": int(identity.uid),
                                "processStart": identity.start_id,
                            }
                            self._write_adb_tunnel_record(dir_fd, record)
                            with _pkg()._LOCAL_SPAWNED_TUNNELS_LOCK:
                                _pkg()._LOCAL_SPAWNED_TUNNELS.add((int(proc.pid), identity.start_id))
                            return {
                                "ok": True,
                                "required": True,
                                "transport": "ssh-forward",
                                "reused": False,
                                "pid": int(proc.pid),
                                "endpoint": canonical_endpoint,
                                "hostAdbPort": port,
                            }
                        _pkg().time.sleep(min(_ADB_TUNNEL_POLL_INTERVAL_SECONDS, max(0.0, deadline - _pkg().time.monotonic())))
                except BaseException:
                    if proc.poll() is None:
                        try:
                            proc.terminate()
                        except OSError:
                            pass
                        try:
                            proc.wait(timeout=2)
                        except subprocess.TimeoutExpired:
                            try:
                                proc.kill()
                            except OSError:
                                pass
                            try:
                                proc.wait(timeout=2)
                            except subprocess.TimeoutExpired:
                                pass
                    raise
        finally:
            _pkg().os.close(dir_fd)

    def close_adb_tunnel(
        self,
        *,
        timeout: float = _ADB_TUNNEL_STOP_TIMEOUT_SECONDS,
    ) -> dict[str, Any]:
        """Close this instance's verified SSH ADB tunnel without signaling unrelated PIDs."""
        self.ensure_instance_lease()
        dir_fd = self._open_adb_tunnel_state_dir(create=False)
        if dir_fd is None:
            return {"ok": True, "closed": False, "present": False}
        try:
            try:
                _pkg().os.stat(_ADB_TUNNEL_RECORD_NAME, dir_fd=dir_fd, follow_symlinks=False)
            except FileNotFoundError:
                return {"ok": True, "closed": False, "present": False}
            with self._adb_tunnel_lock(dir_fd):
                loaded = self._read_adb_tunnel_record(dir_fd)
                if loaded is None:
                    return {"ok": True, "closed": False, "present": False}
                record, record_stat = loaded
                if record["instanceId"] != self.context.instance_id:
                    raise InstanceError(
                        "adb_tunnel_ownership_mismatch",
                        "ADB tunnel metadata belongs to a different instance",
                    )
                if record["hostAdbPort"] != self.lease.host_adb_port:
                    raise InstanceError(
                        "adb_tunnel_port_conflict",
                        "ADB tunnel metadata port does not match instance lease",
                    )
                if record["processUid"] != _pkg().os.getuid():
                    raise InstanceError(
                        "adb_tunnel_ownership_mismatch",
                        "ADB tunnel metadata process owner does not match current user",
                    )
                _, ssh_target, ssh_port = _pkg()._parse_ssh_docker_endpoint(record["endpoint"])
                expected_record_argv = _pkg()._build_adb_tunnel_ssh_argv(
                    ssh_bin=str(record["sshArgv"][0]),
                    ssh_target=ssh_target,
                    ssh_port=ssh_port,
                    host_adb_port=int(record["hostAdbPort"]),
                )
                if record["sshArgv"] != expected_record_argv:
                    raise InstanceError(
                        "adb_tunnel_argv_mismatch",
                        "ADB tunnel metadata SSH command is invalid",
                    )
                pid = int(record["pid"])
                identity = self._inspect_adb_tunnel_process(pid)
                if not self._process_matches_adb_tunnel_record(identity, record, expected_record_argv):
                    pid_reused = identity is not None or self._adb_tunnel_pid_exists(pid)
                    self._unlink_adb_tunnel_record(dir_fd, record_stat)
                    return {
                        "ok": True,
                        "closed": False,
                        "present": True,
                        "pidReused": pid_reused,
                        "stale": not pid_reused,
                        "recordRemoved": True,
                    }

                effective = _pkg().bounded_timeout(timeout)
                wait_limit = timeout if effective is None else effective
                deadline = _pkg().time.monotonic() + max(0.2, wait_limit)
                term_deadline = min(deadline, _pkg().time.monotonic() + min(3.0, max(0.1, wait_limit * 0.6)))
                signaled = self._signal_verified_adb_tunnel(
                    pid,
                    signal.SIGTERM,
                    record,
                    expected_record_argv,
                )
                process_start = str(record["processStart"])
                if signaled:
                    _pkg()._reap_child_nohang(pid, process_start)
                while signaled and _pkg().time.monotonic() < term_deadline:
                    _pkg()._reap_child_nohang(pid, process_start)
                    current = self._inspect_adb_tunnel_process(pid)
                    if not self._process_matches_adb_tunnel_record(current, record, expected_record_argv):
                        signaled = False
                        break
                    _pkg().time.sleep(min(_ADB_TUNNEL_POLL_INTERVAL_SECONDS, max(0.0, term_deadline - _pkg().time.monotonic())))
                if signaled:
                    kill_sent = self._signal_verified_adb_tunnel(
                        pid,
                        signal.SIGKILL,
                        record,
                        expected_record_argv,
                    )
                    if kill_sent:
                        _pkg()._reap_child_nohang(pid, process_start)
                    while kill_sent and _pkg().time.monotonic() < deadline:
                        _pkg()._reap_child_nohang(pid, process_start)
                        current = self._inspect_adb_tunnel_process(pid)
                        if not self._process_matches_adb_tunnel_record(current, record, expected_record_argv):
                            kill_sent = False
                            break
                        _pkg().time.sleep(min(_ADB_TUNNEL_POLL_INTERVAL_SECONDS, max(0.0, deadline - _pkg().time.monotonic())))
                    if kill_sent:
                        _pkg()._reap_child_nohang(pid, process_start)
                        final = self._inspect_adb_tunnel_process(pid)
                        if self._process_matches_adb_tunnel_record(final, record, expected_record_argv):
                            raise InstanceError(
                                "adb_tunnel_stop_failed",
                                "failed to stop owned SSH ADB tunnel process",
                            )
                with _pkg()._LOCAL_SPAWNED_TUNNELS_LOCK:
                    _pkg()._LOCAL_SPAWNED_TUNNELS.discard((pid, process_start))
                self._unlink_adb_tunnel_record(dir_fd, record_stat)
                return {
                    "ok": True,
                    "closed": True,
                    "present": True,
                    "pid": pid,
                    "recordRemoved": True,
                }
        finally:
            _pkg().os.close(dir_fd)

    def verify_adb_instance_target(
        self,
        *,
        require_booted: bool = True,
        timeout: float = 20.0,
    ) -> dict[str, Any]:
        """Prove via owned container inspection and a read-only random challenge that ADB reaches this instance."""
        if self.context.instance_name != "default" and self.lease.host_adb_port == 5555:
            raise InstanceError(
                "adb_port_conflict",
                "non-default instance cannot target default ADB port 5555",
            )
        container, err = self._owned_container_record(timeout=min(15, max(1, int(timeout))))
        if not isinstance(container, dict) or not self._container_has_lease_owner(container):
            raise InstanceError("runtime_unavailable", err or "owned container is unavailable")
        state = container.get("State")
        if not isinstance(state, dict) or state.get("Running") is not True:
            raise InstanceError("runtime_unavailable", "owned container is not running")
        container_id = str(container.get("Id") or "")
        if _SHA256_PATTERN.fullmatch(container_id) is None:
            raise InstanceError("runtime_unavailable", "owned container ID is invalid")
        ports = (container.get("NetworkSettings") or {}).get("Ports")
        bindings = ports.get(f"{self.lease.android_adb_port}/tcp") if isinstance(ports, dict) else None
        if not isinstance(bindings, list) or not any(
            isinstance(item, dict)
            and item.get("HostIp") == "127.0.0.1"
            and str(item.get("HostPort") or "") == str(self.lease.host_adb_port)
            for item in bindings
        ):
            raise InstanceError("adb_port_conflict", "owned container ADB port binding does not match lease")
        adb = _pkg().which("adb")
        if adb is None:
            raise InstanceError("adb_unavailable", "adb binary is not available on host")
        tunnel = self.ensure_adb_tunnel(timeout=min(15.0, max(1.0, timeout)))
        target = self.adb_target
        _pkg().run([adb, "connect", target], timeout=10, env=self.docker_env())
        adb_state = _pkg().run([adb, "-s", target, "get-state"], timeout=10, env=self.docker_env())
        if adb_state.returncode != 0 or (adb_state.stdout or "").strip() != "device":
            raise InstanceError("runtime_unavailable", f"no live adb device at {target}")

        nonce = secrets.token_hex(16)
        holder = _pkg().subprocess.Popen(
            [
                *self.docker_base_cmd(),
                "exec",
                "-i",
                container_id,
                "sh",
                "-c",
                'printf "%s|%s\\n" "$$" "$(readlink /proc/self/ns/net)"; IFS= read -r _ || true',
                "xenoid-adb-challenge",
                nonce,
            ],
            stdin=_pkg().subprocess.PIPE,
            stdout=_pkg().subprocess.PIPE,
            stderr=_pkg().subprocess.PIPE,
            text=True,
            bufsize=1,
            env=self.docker_env(),
        )
        selector = selectors.DefaultSelector()
        try:
            if holder.stdout is None:
                raise InstanceError("adb_instance_mismatch", "challenge holder stdout unavailable")
            selector.register(holder.stdout, selectors.EVENT_READ)
            deadline = _pkg().time.monotonic() + min(10.0, max(1.0, timeout))
            header = ""
            while _pkg().time.monotonic() < deadline and not header:
                for key, _ in selector.select(max(0.05, min(0.5, deadline - _pkg().time.monotonic()))):
                    header = key.fileobj.readline()
                    if header:
                        break
                if not header and holder.poll() is not None:
                    break
            pid_text, sep, expected_netns = header.strip().partition("|")
            if (
                not sep
                or not pid_text.isdigit()
                or int(pid_text) <= 1
                or re.fullmatch(r"net:\[[0-9]+\]", expected_netns) is None
            ):
                raise InstanceError("adb_instance_mismatch", "failed to stage read-only container challenge")
            probe = _pkg().run(
                [
                    adb,
                    "-s",
                    target,
                    "shell",
                    f"tr '\\0' ' ' < /proc/{pid_text}/cmdline; printf '\\nNET=%s\\n' \"$(readlink /proc/self/ns/net)\"",
                ],
                timeout=10,
                env=self.docker_env(),
            )
            lines = [line.strip() for line in (probe.stdout or "").replace("\r", "").splitlines() if line.strip()]
            cmdline_ok = any(nonce in line for line in lines)
            netns_ok = f"NET={expected_netns}" in lines
            if probe.returncode != 0 or not cmdline_ok or not netns_ok:
                raise InstanceError(
                    "adb_instance_mismatch",
                    "ADB connection did not verify against owned container challenge",
                )
        finally:
            selector.close()
            if holder.stdin is not None:
                try:
                    holder.stdin.close()
                except OSError:
                    pass
            try:
                holder.wait(timeout=5)
            except subprocess.TimeoutExpired:
                holder.kill()
                holder.wait()

        if require_booted:
            boot = _pkg().run(
                [adb, "-s", target, "shell", "getprop", "sys.boot_completed"],
                timeout=10,
                env=self.docker_env(),
            )
            if boot.returncode != 0 or (boot.stdout or "").strip() != "1":
                raise InstanceError("runtime_unavailable", "owned container has not completed Android boot")
        return {
            "ok": True,
            "adbTarget": target,
            "containerId": container_id,
            "instanceName": self.context.instance_name,
            "instanceId": self.context.instance_id,
            "netns": expected_netns,
            "adbTransport": tunnel["transport"],
        }
